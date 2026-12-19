# К7.4.1. Подписка на ветвь в kitsunebi-http 0.4.0

Ведущий узел Kitsunebi с К7.4 принимает GET
`/v1/ns/:ns/snapshots/:branch/events`. Передайте паспорт `snapshot:read`
для этой ветви или для всех ветвей. SDK отправляет его в заголовке Bearer.
Все четыре интерфейса используют один клиент Rust. Для Python пересоберите
динамическую библиотеку 0.4.0. Версия C ABI остаётся 1.

## Сохранение позиции

Приложение хранит номер последней применённой ревизии отдельно для каждого
узла, издателя, пространства и ветви. При открытии подписки передайте его
как `after`. Без номера первым событием будет текущий снимок, если он есть.
Значение 0 запрашивает историю с начала. Сетевой запрос начинается при
первом `poll`. Вызовы блокируют поток, выполняйте их вне интерфейса.

1. Получите событие через `poll`. Тайм-аут означает, что готового события
   пока нет. Продолжайте вызывать `poll`, в том числе во время переподключения.
2. Для обычного события проверьте и примените снимок. Файлы запрашиваются
   отдельно. При `reset` синхронизируйте состояние целиком. Если снимок
   отсутствует, ветвь пуста и номер равен 0. Сохраните локальные несданные
   правки отдельно перед заменой рабочего дерева.
3. Сохраните состояние и курсор согласованно, затем вызовите `ack(revision)`.
   До подтверждения каждый вызов возвращает то же событие. Ошибочный номер
   отклоняется. Для повтора после сбоя обработчик должен быть идемпотентным.

Например, при обрыве во время второй ревизии после подтверждения первой
клиент снова отправит `Last-Event-ID: 1`. При отставании более чем на 100
ревизий, пропуске истории или опережающем курсоре сервер присылает `reset`.
Для аудита прочитайте также [историю](SNAPSHOTS.md). Курсор подписки живёт
в памяти. После перезапуска загрузите его из хранилища приложения.

## Python

В примере `apply_and_save` применяет событие и сохраняет его номер.
`request_new_passport` получает новый паспорт у издателя для той же ветви.

```python
from kitsunebi_http import Error

with client.subscribe(ns, passport, "main", after=saved_revision) as stream:
    while not stop.is_set():
        try:
            event = stream.poll(timeout_ms=250)
        except Error as exc:
            if exc.http_status != 401:
                raise
            stream.renew(request_new_passport())
            continue
        if event is not None:
            apply_and_save(event.snapshot, event.reset, event.revision)
            stream.ack(event.revision)
```

## Rust

```rust
let mut stream = client.subscribe(ns, passport, "main", saved_revision)?;
while !stopping() {
    if let Some(event) = stream.poll(std::time::Duration::from_millis(250))? {
        apply_and_save(&event)?;
        stream.ack(event.revision())?;
    }
}
```

## C++17

```cpp
auto stream = client.subscribe(ns, passport, "main", saved_revision);
while (!stopping()) {
    if (auto event = stream.poll(250)) {
        apply_and_save(*event);
        stream.ack(event->revision());
    }
}
```

## C ABI v1

```c
kn_subscription *stream = NULL;
kn_result r = kn_subscribe(client, ns, passport, "main", saved_revision, &stream);
while (r.code == KN_OK && !stopping()) {
    kn_event event;
    r = kn_subscription_poll(stream, 250, &event);
    if (r.code != KN_OK) break;
    if (event.kind == KN_EVENT_TIMEOUT) continue;
    if (!apply_and_save(&event)) break;
    r = kn_subscription_ack(stream, event.snapshot.revision);
}
kn_subscription_free(stream);
```

В C значение `KN_HEAD` означает отсутствие начальной позиции. При пустом
`KN_EVENT_RESET` структура снимка заполнена нулями. Текущую позицию можно
получить через `kn_subscription_cursor`, в Python через свойство `cursor`,
в Rust и C++ через `cursor()`.

## Ошибки и остановка

- При разрыве, сетевой ошибке или HTTP 408, 429, 500, 502, 503, 504 следующий
  запрос выполняется автоматически во время опроса подписки. Задержка растёт
  от 250 мс до 30 с и сбрасывается после подтверждения. Сетевые ошибки могут
  проявляться длительным отсутствием событий.
- При отказе в доступе автоматические повторы прекращаются. Если издатель
  разрешил продление, вызовите `renew` или `kn_subscription_renew` после
  ошибки. Не повторяйте отказ с тем же паспортом. При ошибке целостности
  остановите обработку и проверьте источник. Максимальный размер кадра 16 КиБ.
- Одна подписка использует один поток чтения без растущей очереди. Закройте
  её между вызовами через Drop, деструктор C++, `close()` или
  `kn_subscription_free`. Не освобождайте дескриптор параллельно с вызовом.
  Фоновое чтение завершится на следующем кадре, обычно в течение 15 секунд.
  Для защиты от зависания чтения соединение ограничено 120 секундами,
  затем клиент возобновляет поток с подтверждённой позиции.
- [Тесты обрывов](tests/events.rs) используют локальный HTTP-сервер.
  [Сквозная проверка](tests/leader/run.exs) выполняет код четырёх языков
  на настоящем ведущем узле.
