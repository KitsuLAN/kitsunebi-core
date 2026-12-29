# Планирование и исполнение доставки из C11 и C++17

[Заголовок C](include/kitsunebi.h) и [обёртка C++17](include/kitsunebi.hpp) дополняют ABI v1. Макрос `KN_DELIVERY_API` равен 1 в новом заголовке. Для вызова новых символов пересоберите и поставляйте библиотеку вместе с заголовками. Макрос проверяет только заголовок. Существующие структуры и версия ABI сохранены. Клиенты C11 и C++17 из прежнего набора тестов с заголовками 744c403 проверены с новой библиотекой.

## Доставка набора

Этап 46 открывает [глобальный планировщик и исполнители этапов 43–45](../GLOBAL.md) через C11 и C++17. Макрос `KN_HAS_DELIVERY_SET` равен 1. Новые символы требуют обновлённой библиотеки. Номер ABI остаётся 1 и сам по себе не подтверждает наличие этих символов. Четыре прежних клиента из `c806d4f` собраны с заголовками той ревизии и проверены с новой библиотекой на loopback.

[Запускаемый пример C++17](examples/global.cpp) включён в `sh ffi/tests/run.sh`. У двух публичных объектов разные корни и общий номер потребителя. Для второго объекта заявлен отсутствующий локальный файл. Первоначальный план требует 21 байт по сети. После первого шага исполнитель меняет один маршрут и использует оставшиеся 11 байт. При лимите 32 байта тест получает оба объекта и сверяет содержимое.

| Режим `mode` | Исполнение | Обязательные параметры сверх общих лимитов |
|---|---|---|
| `KN_SET_SERIAL` | По одному шагу в вызывающем потоке | Нет |
| `KN_SET_PARALLEL` | Несколько объектов с общим резервом | `workers > 0` |
| `KN_SET_ADAPTIVE` | Параллельное исполнение с пересчётом ещё не начатых целей | `workers`, `every_steps`, `max_updates` положительны |

Поля `network`, `buffer` и `temporary` заданы в байтах. Нулевой бюджет запрещает расход. Оплаченные метаданные включены в сетевой бюджет. `max_states` ограничивает поиск и должен быть положительным. `KN_GOAL_LAUNCH` минимизирует оценку времени до готовности, `KN_GOAL_COMPLETE` — время завершения.

Для каждого уникального `target` плана создайте отдельную привязку `kn_delivery_binding`. Передавайте разные публичные HTTP-сессии, одну ревизию и индивидуальные `kn_delivery_config`. Сессии, пути, диапазоны, планы установки и токены должны жить до возврата из вызова. В C++17 `DeliveryPlan::bind` копирует настройки вместе с заимствованными указателями.

```cpp
std::vector<kn_delivery_binding> bindings{
    DeliveryPlan::bind(first, a), DeliveryPlan::bind(second, b)
};
kn_delivery_set_options options{};
options.goal = KN_GOAL_LAUNCH;
options.mode = KN_SET_ADAPTIVE;
options.network = approved_bytes;
options.buffer = 4 << 20;
options.temporary = 512 << 20;
options.max_states = 50000;
options.workers = 4;
options.every_steps = 8;
options.max_updates = 12;
auto preview = plan.preview_set(queue, bindings, options);
if (!preview.summary().feasible) return;
DeliverySetReport result;
plan.execute_set(queue, bindings, options, result, write_target, tokens);
```

В C вызывайте `kn_delivery_set_preview` и `kn_delivery_set_execute`. Предварительная оценка использует бюджеты и цель без запуска потоков. При `KN_OK` проверяйте `feasible`. Если `has_minimum` установлен, `minimum_network` даёт минимальный бюджет, иначе просмотрите цели через `kn_delivery_set_blocked_get`. Исполнение повторно рассчитывает выбор в пределах переданных лимитов.

Обработчик получает цель, срез с абсолютным смещением, указатель и длину. В параллельных режимах вызовы сериализованы, но могут приходить из разных рабочих потоков. Контекст должен допускать такую передачу. Если данные нужны после возврата, скопируйте их. Исключения C++ перехватываются до границы ABI и повторно выбрасываются после присоединения потоков и сохранения отчёта.

* `summary()` и `route(i)` показывают исходный выбор. Смотрите `charged` для суммарного расхода. Пиковые резервы исполнения собираются в параллельных режимах.
* `step(i)` и `detail(i)` возвращают шаг и подробный отчёт в порядке завершения. Проверяйте статусы всех получателей. `detail(i)` создаёт независимую копию. В C освобождайте её через `kn_delivery_report_free`, а весь отчёт — через `kn_delivery_set_report_free`, включая ненулевой результат при ошибке. Индексы начинаются с нуля.
* Для адаптивного режима `sample(i)` соответствует шагу с тем же индексом. Длительности измерений заданы в наносекундах, прогнозы времени — в микросекундах. `update(i)` показывает размер пересчитанной части и изменение сетевого резерва. Итоговый расход уже включает метаданные, повторно складывать вложенные расходы не нужно.
* Токен действует на номер потребителя во всём наборе. При повторе создайте свежий токен, перепроверьте промежуточные данные и учтите предыдущие расходы. [Тест C++17](tests/delivery.cpp) показывает отмену, повтор и сохранение отчёта при исключении. [Тест C11](tests/delivery.c) проверяет отказ до загрузки и независимое владение отчётами.

## История доставки

С этапа 47 доступен макрос `KN_HAS_DELIVERY_HISTORY`. ABI v1 и прежние
структуры сохранены. Для новых функций требуется обновлённая библиотека.
[Полный пример](examples/history.cpp) запускается через `sh ffi/tests/run.sh`.

```cpp
DeliveryHistory history(profile_directory, 3600);
auto preview = plan.preview_set_with_history(history, queue, bindings, options);
if (!preview.summary().feasible) return;
DeliverySetReport result;
plan.execute_set_with_history(history, queue, bindings, options, result, write_target, tokens);
const auto profiles = history.save();
```

В C11 вызовите `kn_delivery_history_open` с путём UTF-8 и TTL в секундах.
Передайте полученный указатель первым аргументом
`kn_delivery_set_preview_with_history` и `kn_delivery_set_execute_with_history`.
Остальные параметры и владение отчётом совпадают с обычными вызовами.
В режиме KN_SET_ADAPTIVE исполнитель обновляет оценки в памяти. Сохраните
их через `kn_delivery_history_save` с выходным указателем на size_t для
числа контекстов. После завершения всех вызовов освободите профиль через
`kn_delivery_history_free`. Сохранение явно вызывается приложением, в том
числе после частичного исполнения. Ошибка сохранения не отменяет доставку.
[Ограничения, TTL и измерения](../GLOBAL.md#этап-47-история-доставки).

## Журнал установки

Макрос `KN_HAS_DELIVERY_JOURNAL` и новые функции дополняют ABI v1. Для них
нужна соответствующая сборка библиотеки. [Пример C++17](examples/journal.cpp)
проходит через реальный останов процесса в `sh ffi/tests/run.sh`.

```cpp
DeliveryJournal journal(directory, revision.installation, secret);
auto work = journal.resume(desired);
auto cost = DeliveryJournal::bytes(work);
options.mode = KN_SET_ADAPTIVE;
auto preview = work.preview_set(queue, bindings, options);
if (!preview.summary().feasible || cost > approved_disk) return;
options.network = preview.summary().network;
DeliverySetReport report;
journal.stage(work, queue, bindings, options, cost, report, tokens);
if (journal.resume(desired).estimate().pending == 0)
    journal.publish(queue, revision, target, destination);
```

Перед расчётом задайте разрешённый сетевой бюджет и положительные workers,
every_steps и max_updates. Для совместного использования истории вызывайте
preview_set_with_history и передайте указатель на тот же DeliveryHistory
последним параметром stage.

Из C11 откройте kn_delivery_journal_open в закрытом каталоге с отдельным
32-байтовым ключом, сохранённым приложением. kn_delivery_journal_resume
возвращает новый план. Освободите его через kn_delivery_plan_free.
kn_delivery_journal_bytes сообщает объём записи. kn_delivery_journal_stage
принимает только KN_SET_ADAPTIVE. Ненулевой отчёт освобождайте даже при
ошибке. При KN_STALE пересчитайте план. kn_delivery_journal_read принимает
выровненное смещение и точную длину группы, включая короткий хвост.
kn_delivery_journal_publish заменяет один файл после полной проверки.
После завершения вызовов используйте kn_delivery_journal_free.
[Семантика восстановления и лимиты](../JOURNAL.md).

### Компактный режим

Сборки с `KN_HAS_COMPACT_JOURNAL` предоставляют
`kn_delivery_journal_open_compact` и `kn_delivery_journal_migrate`.
В C++17 для одного объекта используйте

```cpp
DeliveryJournal journal(DeliveryJournal::Compact{}, directory, revision.installation, secret);
journal.migrate(queue, revision, target); // Повторить после прерывания переноса.
auto work = journal.resume(desired);
// Проверить бюджет и выполнить stage как выше.
journal.publish(queue, revision, target, destination);
```

Каталог и назначение должны находиться на одном томе. Успешная публикация
переименовывает промежуточный файл. После этого объект исключают из плана
журнала. [Подробности переноса](../JOURNAL.md#компактный-журнал-и-освобождение-места).

## Пример интеграции

[Полный пример C++17](examples/routed.cpp) запускается с изолированным узлом. [Тест на C](tests/delivery.c) показывает владение дескрипторами. [Тест C++17](tests/delivery.cpp) воспроизводит отмену одного назначения и повтор, исчезновение локального файла, ошибку записи и смену поколения.

Объедините требования всех потребителей в одном плане. В примере ниже `target` уже содержит доверенные корень, размер, область доступа и представление. `cfg` содержит эту цель, ревизию, скорости и бюджеты. `stage` пишет выделенный срез в промежуточный файл по абсолютному смещению.

```cpp
using namespace kitsunebi;
DeliveryPlan plan(cfg.revision, {
    {target, 0,    16384, 1, 1, 0},
    {target, 4096,  1024, 2, 0, 3}
});
auto preview = plan.compare(queue, session, cfg);
auto summary = preview.summary();
if (summary.selected == SIZE_MAX) return; // inspect quote(i).rejected
auto choice = preview.quote(summary.selected);
if (choice.transfer + choice.metadata > approved_remaining) return;

DeliveryCancel cancel_second;
DeliveryReport report;
try {
    plan.execute(queue, session, cfg, report,
        [&](kn_delivery_piece piece, const uint8_t* bytes, size_t n) -> uint32_t {
            return stage(piece.consumer, piece.offset, bytes, n) ? KN_OK : KN_IO;
        }, {cancel_second.bind(2)});
} catch (const Error& e) {
    if (e.result.code == KN_LIMIT && report && report.summary().has_needed)
        show_new_cost(report.summary().charged, report.summary().needed);
    throw;
}
for (size_t i = 0; i < report.summary().consumers; ++i) {
    auto item = report.consumer(i);
    if (item.status.code != KN_OK) record_failure(item.consumer, item.status);
}
```

- `DeliveryPlan` копирует запросы и покрытие. Перегрузка с четырьмя аргументами принимает отдельную ревизию подтверждённых диапазонов. Смена выпуска, идентификатора установки или поколения даёт `KN_STALE`. Первое поколение очереди равно нулю. После `freeze()` и `resume(next)` передайте заново проверенную карту и создайте новый план.
- `estimate()` возвращает общие уникальные объёмы и базовую оценку verified. `run(i)` перечисляет серии групп. Для одной цели используйте `compare` и `execute`, для нескольких — `preview_set` и `execute_set`. Доступны публичные HTTP-сессии с одним узлом. Одновременный второй вызов маршрутизации на той же сессии даёт `KN_STALE`.
- Все четыре скорости задаются в байтах в секунду и должны быть положительными. Задержки указаны в микросекундах. Бюджеты задаются на цель в байтах. Нулевой бюджет запрещает расход. Явно задайте `network_budget` с учётом уже оплаченных `paid_metadata`. Ограничение для повторов — `max_replans`. Ноль отключает повторное планирование. `knr1` включайте после проверки возможностей выбранного узла.
- Сравнение не обращается к диску и сети. При запуске варианты рассчитываются повторно. Предварительный отчёт не фиксирует маршрут. Максимальный разрешённый расход ограничивает конфигурация запуска. Для жёсткого ограничения ценой выбранного варианта уменьшите `network_budget` до суммы оплаченных метаданных и утверждённого остатка.
- `summary.selected` у предварительного отчёта указывает на лучший вариант или равен `SIZE_MAX`. У отчёта исполнения значение всегда `SIZE_MAX`, а `quote(i)` перечисляет принятые варианты по порядку. `offer` указывает на элемент массива inputs либо равен `SIZE_MAX` для прямой сетевой доставки. Причины выбора, ограничения и стоимость описаны в [модели](../ROUTE_COST.md).
- `charged` учитывает резервы, включая неопределённые исходы. `needed` при `has_needed` показывает будущую стоимость остатка целиком. Подробности [учёта расходов](../ROUTED.md). После сбоя учитывайте прежний расход ровно один раз и заново проверяйте промежуточные файлы. Список `completed(i)` относится к обработанным группам источника. Успех записи проверяется отдельно по каждому получателю.

## Источники и время жизни

Все массивы, пути UTF-8 и дескрипторы конфигурации должны оставаться действительными до возврата из вызова. Передавайте нулевые значения для неиспользуемых полей. Используйте `kn_delivery_span` с логическим смещением и длиной. Диапазоны должны быть отсортированы по смещению, не пересекаться и покрывать целые группы, включая короткий хвост.

| Вид входа | Поля |
|---|---|
| KN_INPUT_CACHE | ranges и count для кандидатов в памяти или на диске сессии |
| KN_INPUT_LOCAL | ranges, count, путь data и путь outboard при наличии дерева |
| KN_INPUT_INSTALL | install и scratch, оценка disk_read и seeks, пустой список диапазонов |

Локальный файл открывается только при выборе этого варианта. Данные проходят проверку относительно корня цели. В C++17 `DeliveryPlan::install` создаёт заимствованное описание полного плана установки из той же сессии. Сохраняйте план и строку пути до окончания вызова. Сумма оплаченных метаданных должна покрывать все переданные планы. Изменяемые файлы назначений должны быть независимыми.

Вызовы синхронные. Запускайте их в рабочем потоке. Обработчик получает заимствованный буфер только на время вызова. Возвращайте KN_OK, KN_CANCELLED или KN_IO. Не входите повторно в ту же очередь и не вызывайте freeze из обработчика. В C++ исключение обработчика отмечает ошибку записи получателя. Обёртка сохраняет отчёт и повторно выбрасывает первое исключение после возврата из Rust. Проверяйте статусы всех получателей даже при общем успехе. До публикации сверяйте итоговый размер и BLAKE3.

`DeliveryCancel::cancel()` можно вызвать из другого потока. Токен одноразовый. Для повтора создайте новый токен и план только для оставшихся получателей. Уже начатый сетевой вызов может завершиться. Отмена одного потребителя не останавливает остальных.

В C освобождайте plan, cancel и report соответствующими функциями free после завершения всех обращений. Инициализируйте выходной указатель отчёта значением NULL. После `kn_delivery_execute` проверяйте его и освобождайте даже при ошибке. C++17 использует перемещаемые RAII-объекты и принимает отчёт по ссылке, чтобы сохранить доступ при исключении.

## Проверка и измерения

Из каталога http выполните

```sh
cargo build --locked --release -p kitsunebi-http-ffi
sh ffi/tests/run.sh
KN_ROUTING_CLIENT=cpp sh tests/routing/run.sh > /tmp/kn-cpp-routing.log
python3 tests/routing/summarize.py < /tmp/kn-cpp-routing.log > /tmp/kn-cpp.csv
```

Для последнего стенда нужен соседний kitsunebi с установленными зависимостями Mix. [Условия эксперимента](../ROUTED.md) совпадают с Rust. Измеряется вызов execute с проверкой срезов. Предварительное сравнение и запуск процесса исключены. На каждый режим приходится десять холодных проходов при каждой задержке.

| Маршрут | HTTP | Резерв, Б | Медиана 0 мс | Медиана 20 мс |
|---|---:|---:|---:|---:|
| Verified | 2 | 33 552 | 2,645 мс | 44,234 мс |
| KNR1 | 1 | 33 676 | 2,355 мс | 22,779 мс |
| С промежутком | 1 | 49 608 | 1,799 мс | 22,117 мс |
| POST вернул 404 | 3 | 33 590 | 2,847 мс | 65,118 мс |
| POST вернул 403 | 1 | 33 676 | 0,602 мс | 21,264 мс |

[Отдельная серия](../tests/routing/cpp.csv) приведена в таблице. В [первой серии](../tests/routing/cpp-loaded.csv) одновременно шла сборка SDK, и разброс времени оказался выше. В обеих сериях совпали количество обращений, резервы и объём данных. При 403 содержимое не выдавалось, резерв сохранялся. Значения времени отдельных запусков Rust и C++ не позволяют выделить накладные расходы ABI.

## Пиры в плане доставки

Соберите библиотеку с функцией bittorrent и определите KN_BITTORRENT перед
подключением заголовка. Макрос KN_HAS_DELIVERY_PEER сообщает о наличии
объявлений. Требуется новая библиотека с этой функцией. ABI v1, размеры
прежних структур и прежние вызовы сохранены.

```cpp
kn_metadata_cost cost{};
kitsunebi::DeliveryPeer peer(session, cfg.target, opts, approved_address,
                            ranges, 10000000, 2000, cost);
auto input = peer.input();
cfg.inputs = &input;
cfg.input_count = 1;
// Для цели без других уже оплаченных метаданных.
cfg.paid_metadata = cost.request_bytes + cost.response_bytes;
auto binding = kitsunebi::DeliveryPlan::bind(session, cfg);
auto preview = plan.preview_set(queue, {binding}, limits);
if (!preview.summary().feasible) return;
kitsunebi::DeliverySetReport result;
plan.execute_set(queue, {binding}, limits, result, writer);
auto stats = peer.report();
```

В C11 вызовите kn_delivery_peer_prepare, затем kn_delivery_peer_input.
Полученная структура заимствует дескриптор. Используйте её без изменений,
поле data непрозрачно. Сохраняйте дескриптор и массив входов до возврата
из вызовов. KN_ORIGIN_PEER обозначает источник, а поле transport описывает
доставку остатка по HTTP. Счётчики доступны через kn_delivery_peer_report.
Освободите дескриптор вызовом kn_delivery_peer_free.

[Правила бюджета](../GLOBAL.md#этап-49-bittorrent-в-глобальном-плане)
и [исполняемый пример](tests/peer.cpp) используют публичную раздачу по TCP.
Для стенда адрес получен у изолированного UDP-трекера и сверяется с ожидаемым.

```sh
cargo build --locked -p kitsunebi-http-ffi --features bittorrent
c++ -std=c++17 -Wall -Wextra -Werror -Iffi/include ffi/tests/peer.cpp -Ltarget/debug -Wl,-rpath,"$PWD/target/debug" -lkitsunebi_http_ffi -o target/debug/peer-test
KN_TEST_ROUTED=1 python3 ffi/tests/peer.py target/debug/peer-test
python3 ffi/tests/peer.py target/debug/peer-test
```

### Разреженный старт и цепочки обновлений

Для ограниченного набора групп используйте
[DeliveryJournal::Packed](../JOURNAL.md#knj1-packed-для-разреженного-старта).
Для [возобновления цепочки через KNJ1 Compact](../INSTALL_PLAN.md#этап-52-возобновление-цепочки-и-план-набора)
передайте публичную сессию в DeliveryJournal::plan_chain. Результат с
непустым chain_steps можно включить в набор через DeliveryPlan::install.
Примеры приведены в [journal.cpp](examples/journal.cpp) и [delta.cpp](tests/delta.cpp).
