# Kitsunebi HTTP для C11 и C++17

[Контейнер KNF1, прямой HTTP и проверка наличия KNH1](../PACK.md)

[Очередь загрузки KNB1 для Rust, C11 и C++17](../UPLOAD_QUEUE.md)

[Нагрузочная проверка C++17 и восстановление журнала после SIGKILL](STRESS.md).

[Паритет Rust, C и C++17, выбор набора и собственный транспорт](PARITY.md).

[Подготовка и проверка обновлений KNM1, KND1 и KBI1](PUBLISHER.md).

[Управление роем, полномочия и TCP с TLS](SWARM.md).

[Хранители и распределённое восстановление](KEEPERS.md).

[Каталог, LAN, переносимая доставка, рой, восстановление KNE1 и покрытие API](COVERAGE.md).

[Шифрование вложений и собственные службы восстановления](CONFIDENTIAL.md).

[Хранилище, смена устройства и восстановление доступа](VAULT.md).

[Заголовок C](include/kitsunebi.h) определяет ABI v1. [Обёртка C++17](include/kitsunebi.hpp)
использует тот же ABI и требует поддержки исключений. Вызовы синхронные.
Для интерфейса Pagucha запускайте их в рабочем потоке.

[Планирование и исполнение доставки, C11 и C++17](DELIVERY.md).

[Приватные снимки, ветви, история и обработка конфликтов](../SNAPSHOTS.md) доступны с версии 0.2.0.

[Пакетная передача мелких объектов](../BATCH.md) доступна с версии 0.3.0.

[Подписки на события ветви через SSE](../EVENTS.md) доступны с версии 0.4.0.

[Работа с сессиями на C++17](SESSION.md) охватывает loopback, фоновую загрузку, импорт и ремонт файлов.

## Сборка

Из каталога `http` выполните

```sh
cargo build --release --locked -p kitsunebi-http-ffi
cargo test --locked --workspace
sh ffi/tests/run.sh
```

Библиотеки Rust `cdylib` и `staticlib` находятся в `target/release` либо в настроенном
каталоге Cargo. Для теста нужны C11, C++17, Python 3 и локальные сокеты.
Сценарий компилирует [C](tests/client.c) и [C++](tests/client.cpp) с динамической
библиотекой и проверяет их на контрольном примере v1 через HTTP на loopback.
Python используется только при проверке.

## Установка SDK через CMake

```sh
cmake -S ffi -B target/sdk -DKITSUNEBI_FEATURES=all
cmake --build target/sdk
cmake --install target/sdk --prefix "$PWD/target/prefix"
```

В приложении укажите префикс через CMAKE_PREFIX_PATH и подключите
`find_package(Kitsunebi 0.4 CONFIG REQUIRED)`. Цели `Kitsunebi::http`
и `Kitsunebi::http_static` передают заголовки и макросы опций.
[Руководство по поставке](SDK.md) описывает компоненты, проверку
возможностей через kn_sdk_query и сборку архива с CPack.

## Пример C++

```cpp
#include <kitsunebi.hpp>
#include <atomic>

void fetch(const std::string& base, const std::string& issuer,
           const std::string& destination, uint64_t minimum,
           const std::atomic<bool>& cancelled) {
    kitsunebi::Client client(base);
    auto release = client.release(issuer, "pagucha:demo", "demo", minimum);
    for (const auto& file : release.files) {
        if (file.path != "demo.txt") continue;
        client.download(file.blob, destination, [&](uint64_t, uint64_t) {
            return !cancelled.load();
        });
        return;
    }
    throw std::runtime_error("demo.txt missing");
}
```

Храните максимальный принятый номер для тройки издатель, пространство и имя.
Номер успешного ответа доступен в `Manifest::sequence`, номер отзыва в
`Error::result.sequence` при `KN_WITHDRAWN`. Передавайте это значение как
minimum при следующей проверке. Для вложенных манифестов используйте
`client.manifest(hash)` с адресом из `includes`. Приложение ограничивает
глубину и исключает циклы. Путь назначения задавайте самостоятельно.

## Память и ошибки

- Перед первым вызовом C сравните `kn_abi_version()` и `KN_ABI_VERSION`.
  Для каждой операции проверяйте `kn_result.code`. Код HTTP доступен в
  `http_status` при `KN_HTTP`. В C++ поля сохранены в `kitsunebi::Error::result`.
- C передаёт строки UTF-8 с завершающим нулём. Память входов должна оставаться
  доступной весь вызов. Представления `kn_text` принадлежат манифесту и задаются
  указателем и длиной в байтах. Скопируйте нужные данные до `kn_manifest_free`.
  `kn_blob` и `kn_hash` копируются по значению. Клиент освободите через
  `kn_client_free`. В C++ клиент допускает перемещение, манифест владеет копиями.
- `kn_read` заполняет буфер вызывающей стороны длиной до 1 МиБ.
  `kn_download` вызывает функцию прогресса на том же потоке между запросами.
  Ноль отменяет загрузку с `KN_CANCELLED`. Обёртка повторно выбрасывает
  исключение обработчика после возврата из Rust. В C запрещены выход через
  longjmp и освобождение активного клиента из обработчика.
- Для закрытого файла передайте `kn_access` или `kitsunebi::Access`.
  Нулевой указатель означает публичный доступ. Не сохраняйте паспорт в логах.
  Дисковый кеш включается вторым аргументом клиента. Учитывайте
  [изоляцию кеша, проверку прав и ограничения HTTP](../README.md).

## Параллельное скачивание

Пересоберите библиотеку с дополнительной функцией ABI v1. В C11
передайте адреса доверенных зеркал и место для отчёта. Используйте
размер и хеш публичного файла из проверенного манифеста.

```c
const char *urls[] = {"https://mirror.example.org"};
kn_parallel_report report;
kn_result result = kn_download_parallel(client, &blob, urls, 1, "file.bin",
                                        NULL, NULL, &report);
if (result.code == KN_OK) {
    for (uint32_t i = 0; i < report.source_count; ++i)
        printf("%u: %llu\n", i, (unsigned long long)report.sources[i].unique_bytes);
}
```

В C++17 метод возвращает отчёт по значению.

```cpp
auto report = client.download_parallel(blob, "file.bin", {"https://mirror.example.org"});
for (const auto& source : report.sources)
    std::cout << source.unique_bytes << '\n';
```

При ошибке или отмене C оставляет отчёт без изменений, C++ выбрасывает
исключение. Основной узел идёт первым, затем до семи зеркал. Для отмены
верните ноль из обработчика прогресса. [Значения счётчиков и ограничения](../README.md#к46-параллельное-скачивание-публичного-файла).

## Общая сессия C++17

```cpp
// client создан с каталогом кеша, blob получен из проверенного манифеста.
auto session = client.session(blob, 128ULL << 20);
auto background = std::async(std::launch::async, [&] {
    session.download(destination, [&](auto, auto) { return !cancel.load(); });
});
auto bytes = session.read(16384, 4096); // смещение и длина
background.get();
auto report = session.stats();
```

Подключите `<future>` и `<atomic>`, задайте `std::atomic_bool cancel{false}`
и путь destination. Для паузы вызовите `session.pause(true)`, для продолжения
или обработки выставленного флага отмены — `session.pause(false)`.
При закрытом доступе передайте &access третьим аргументом client.session,
затем актуальный паспорт третьим аргументом read и download.
В C используйте kn_session_new, kn_session_read, kn_session_download,
kn_session_pause, kn_session_stats и kn_session_free. Освобождайте сессию
после завершения всех вызовов. Новые символы требуют пересборки библиотеки.
[Лимиты, доступ и счётчики](../README.md#сессия-объекта-для-чтения-во-время-загрузки).

## Обновление из локальной копии

```cpp
auto next = client.session(newBlob, 0);
constexpr uint64_t budget = 128ULL << 20;
if (next.outboard_len() <= budget) {
    auto report = next.repair(installedPath, installedPath, budget, progress);
    // report.accepted_bytes и report.rejected_bytes относятся к старому файлу.
} else {
    next.download(installedPath, progress);
}
```

Для произвольного источника используйте
`next.import_range(targetOffset, data, length, budget)`. Буфер должен
оставаться доступным и неизменным до возврата. Передавайте целые группы
по 16 КиБ и точный хвост. Для предварительного получения метаданных есть
`next.prepare_import(budget)`. В закрытом режиме передавайте паспорт
последним аргументом каждой операции импорта или ремонта. В C доступны
kn_session_outboard_len, kn_session_prepare_import, kn_session_import_range,
kn_session_repair. Для новых символов пересоберите библиотеку.
[Методика замеров и ограничения](../README.md#стоимость-метаданных).

### Локальная поставка SDK и отключённый шаблон Actions

Из каталога `http` запустите `cmake -P ffi/ci/package.cmake`. Скрипт собирает
полный SDK, создаёт архив и SHA-256 в `target/sdk-package`, проверяет сумму,
распаковывает архив и запускает четыре теста C11 и C++17 с обоими видами
линковки. Для работы нужны локальные инструменты из [SDK.md](SDK.md).
При заполненном кэше Cargo можно задать `CARGO_NET_OFFLINE=true`.

[Шаблон Actions](ci/sdk.yml.disabled) хранится вне `.github/workflows`.
GitHub его не запускает. Чтобы в будущем включить ручную сборку, скопируйте
шаблон в `.github/workflows/sdk.yml` в корне репозитория и добавьте его
в основную ветку. Единственный триггер — `workflow_dispatch`. Вручную
выбирается одна платформа. Успешная сборка сохраняет архив и SHA-256
на три дня. Публикация релиза и запись в репозиторий не предусмотрены.
