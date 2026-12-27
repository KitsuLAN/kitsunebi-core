# Чтение и обновление файлов через Kitsunebi на C++17

[Выборочная проверка локальных данных через KNP1](../PAIRS.md).

[Диагностика, план установки, компоненты и пакетные диапазоны](../INSTALL.md).

Откройте одну `Client::Session` на доверенные корень, размер и контекст
доступа. Передайте её обработчикам loopback и одному фоновому заданию.
Для новой версии создайте новую сессию. Старые `client.read` и
`client.download` используют отдельный кеш и не участвуют в этом обмене.

| Сценарий | Вызов |
|---|---|
| Клиент запросил байты | `read(offset, length)` |
| Целого старого файла нет | `download(stagedPath, progress)` |
| Есть предыдущий файл с теми же смещениями | `repair(oldPath, stagedPath, budget, progress)` |
| Приложение знает смещение данных в локальном кеше или другой версии | `import_range(targetOffset, data, length, budget)` |
| Нужно заранее загрузить дерево | `prepare_import(budget)` |

[Как открыть B с частичным кешем A после перезапуска](../REUSE.md) — session_from, поиск перемещённых групп и замеры.

## 1. Собрать SDK

Минимальная ревизия для всех примеров — `8c35586` (включает `d8e9e2a`).
Из каталога `kitsunebi-core/http` выполните

```sh
cargo build --locked --release -p kitsunebi-http-ffi
```

Подключите [заголовки и библиотеку одной сборки](README.md#сборка).
У старой библиотеки тоже ABI v1, но в ней отсутствуют новые символы.
Нужны C++17, исключения и поддержка потоков. Для CMake добавьте
`find_package(Threads REQUIRED)` и свяжите цель с `Threads::Threads`.
Базовый URL задаётся без /v1. HTTP допустим на loopback, для удалённого
узла используйте HTTPS. Строки и пути SDK передаются в UTF-8.

Примеры ниже составляют одну единицу трансляции. Сетевые вызовы и
ожидание фонового задания выполняйте вне потока интерфейса.

```cpp
#include <kitsunebi.hpp>
#include <algorithm>
#include <atomic>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

using Session = kitsunebi::Client::Session;
using Shared = std::shared_ptr<Session>;
constexpr uint64_t MiB = 1ULL << 20;
constexpr uint64_t treeBudget = 128 * MiB;

Shared openPublic(kitsunebi::Client& client, const kn_blob& blob) {
    return std::make_shared<Session>(client.session(blob, 128 * MiB));
}
```

Создайте `kitsunebi::Client client(base, cacheDir)`. Возьмите `file.blob`
из проверенного `client.release(issuer, ns, name, minimum)` либо корень
и размер из другого доверенного каталога. Сохраняйте максимальный sequence
для каждой тройки issuer, ns, name, включая `e.result.sequence` при
KN_WITHDRAWN. При отзыве остановите выдачу, снимите паузу с отменой и
исключите переключение VFS на отозванную версию.

128 МиБ в openPublic — пример дискового бюджета на объект. При нуле
остаётся кеш в памяти на 128 групп. Для полного покрытия на диске нужно
`ceil(size / 16384) × 18440` байт. При меньшем бюджете старые группы могут
вытесняться. Отдельно резервируйте место под готовый файл и ограничивайте
суммарный кеш приложения. Каталог кеша должен быть закрыт для других
пользователей. Данные в нём лежат открытым текстом.

## 2. Обслужить запрос клиента

Вход функции — уже разобранный непустой диапазон [start, end).
У HTTP Range правая граница включена. Сначала ограничьте её размером
файла, затем прибавьте единицу с проверкой переполнения. Для запросов
свыше 1 МиБ вызывайте функцию порциями и отдавайте их последовательно.

```cpp
std::vector<uint8_t> readWindow(const Shared& s, uint64_t size,
                              uint64_t start, uint64_t end,
                              const std::string& passport = {}) {
    if (start >= end || end > size || end - start > KN_MAX_READ)
        throw std::out_of_range("invalid read range");
    const auto requested = end - start;
    const auto window = std::max<uint64_t>(requested, 64 * 1024);
    const auto count = std::min(window, size - start);
    auto bytes = s->read(start, static_cast<size_t>(count), passport);
    bytes.resize(static_cast<size_t>(requested));
    return bytes;
}
```

В примере выбрано окно 64 КиБ. Для режима без предвыборки подставьте
`requested` вместо `window`. SDK округлит сетевое чтение до групп Bao по
16 КиБ. В ответе loopback укажите Content-Range и Content-Length для
запроса клиента. Лишние байты окна остаются в кеше SDK. Не добавляйте их
в HTTP-ответ. Считайте выданные клиенту байты отдельно от stats().read_bytes.

## 3. Запустить фон и дождаться завершения

```cpp
struct Job {
    Shared session;
    std::shared_ptr<std::atomic_bool> cancelled;
    std::future<void> done;

    void cancel() {
        cancelled->store(true);
        session->pause(false);
    }
};

Job startDownload(Shared session, std::string stagedPath) {
    auto cancelled = std::make_shared<std::atomic_bool>(false);
    auto done = std::async(std::launch::async, [session, cancelled, stagedPath] {
        session->download(stagedPath, [cancelled](uint64_t, uint64_t) {
            return !cancelled->load();
        });
    });
    return {session, cancelled, std::move(done)};
}
```

Сохраните `auto job = startDownload(session, stagedPath);` в объекте задания.
Пока оно работает, вызывайте `readWindow(session, size, start, end)` из
обработчиков loopback. Для паузы вызовите `session->pause(true)`, для
продолжения — `session->pause(false)`. Текущий сетевой ответ завершится.
Срочные чтения обслуживаются до следующего фонового диапазона.

При остановке вызовите `job.cancel()`, затем в рабочем потоке
`job.done.get()` ровно один раз. Отмена проверяется между окнами и может
опоздать к последней проверке. После отмены не активируйте результат даже
при успешном завершении. Не уничтожайте незавершённый future на UI-потоке,
его деструктор может ждать. Не оставляйте задание на паузе при выходе.

SDK проверяет длину и BLAKE3, затем атомарно заменяет **один** файл.
Используйте собственный путь подготовки для каждой версии. Переключение
VFS выполняйте после успеха всех заданий, повторной проверки актуальности
релиза и завершения старых чтений. Приложение разбирает свои форматы,
назначает приоритеты и выбирает момент переключения.

## 4. Обновить существующий файл или импортировать кандидатов

Вместо download можно запустить следующую функцию в том же рабочем потоке.
Не запускайте две сборки в один путь.

```cpp
void update(const Shared& next, const std::string& oldPath,
            const std::string& stagedPath, const kitsunebi::Progress& progress) {
    if (oldPath.empty() || next->outboard_len() > treeBudget) {
        next->download(stagedPath, progress);
        return;
    }
    const auto report = next->repair(oldPath, stagedPath, treeBudget, progress);
    // accepted_bytes и rejected_bytes учитывают только локальных кандидатов.
    (void)report;
}

kn_import_report offer(const Shared& next, uint64_t targetOffset,
                       const std::vector<uint8_t>& candidate) {
    return next->import_range(targetOffset, candidate.data(),
                              candidate.size(), treeBudget);
}
```

Передайте пустой oldPath при отсутствии старой версии. Ремонт проверяет
совпадающие смещения окнами до 1 МиБ и докачивает пробелы. Для перемещённых
данных прочитайте кандидата сами и передайте его в offer по смещению
**новой** версии. Начало кратно 16 КиБ. Передавайте полные группы или
точный хвост до конца объекта. Не дополняйте хвост нулями. Проверьте
`rejected_bytes` даже после успешного вызова. Для завершения после импорта
вызовите download на той же сессии. Импортируйте ближе к моменту чтения,
если весь набор кандидатов не помещается в кеш.

treeBudget ограничивает память под дерево отдельно от дискового кеша.
Для объекта 17 150 305 273 байта дерево занимает 66 993 344 байта.
При большом числе файлов ограничьте число одновременно живущих сессий с деревом.
Для первых чтений меню дерево не требуется. Загрузить его заранее можно
через `next->prepare_import(treeBudget)`. [Замеры и методика](../README.md#стоимость-метаданных).

## 5. Закрытые объекты

```cpp
Shared openPrivate(kitsunebi::Client& client, const kn_blob& blob,
                   const kitsunebi::Access& access) {
    return std::make_shared<Session>(client.session(blob, 128 * MiB, &access));
}

void privateDownload(const Shared& s, const std::string& path,
                     const kitsunebi::Progress& progress,
                     const std::string& currentPassport) {
    s->download(path, progress, currentPassport);
}
```

Задайте поля Access в порядке issuer, owner, ns, scope, passport. При смене
контекста откройте новую сессию. Передавайте актуальный паспорт последним
аргументом read, download, repair, prepare_import и import_range. Сессия
паспорт не хранит. Не записывайте его в журнал или кеш. Каждый закрытый
вызов проверяет доступ у узла, даже если локальные данные уже проверены.
При 401/403 прекратите выдачу и обработайте отказ на уровне приложения.
Не переходите на публичный доступ или прямое чтение кеша.

## 6. Проверить интеграцию

Перехватывайте `kitsunebi::Error` в рабочих потоках и вокруг future.get().
Код доступен через `e.result.code`, HTTP-статус через `e.result.http_status`.

| Событие | Действие приложения |
|---|---|
| KN_CANCELLED | Завершить задание без переключения VFS |
| KN_HTTP, KN_TRANSPORT | Проверить статус, повторять только временные ошибки с задержкой |
| KN_INTEGRITY | Не выдавать результат операции, проверить доверенные метаданные и источник |
| KN_LIMIT, KN_INVALID | Проверить бюджет, границы и выравнивание импортируемых групп |
| KN_IO | Проверить место, права и открытые файлы, оставить прежнюю установку |

Из каталога http запустите `cargo test --locked --workspace` и
`sh ffi/tests/run.sh`. Для проверки адаптера отключите предвыборку.
На публичном объекте прочитайте [0, 65536), затем [16384, 32768).
Во втором вызове `stats().data_bytes` не должен вырасти. Проверьте,
что во время паузы выдаётся хвост, а при отмене старая версия остаётся
активной. Для ремонта измените одну полную группу в копии файла.
При пустом кеше ожидается 16 КиБ данных verified плюс метаданные и
доказательство. Сравните data_bytes, response_bytes, repeated_bytes,
hit_groups и queue_ns до и после операции. Время очереди включает паузу.
