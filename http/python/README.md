# kitsunebi-http для Python

Синхронный интерфейс к [C ABI v1](../ffi/README.md) для Python 3.10+.
Для вызовов используется стандартный ctypes. Проверку подписей, диапазонов
Bao и итогового BLAKE3, кеш и докачку выполняет библиотека Rust.

[Приватные снимки, ветви, история и обработка конфликтов](../SNAPSHOTS.md) доступны с версии 0.2.0.

[Пакетная передача мелких объектов](../BATCH.md) доступна с версии 0.3.0.

[Подписки на события ветви через SSE](../EVENTS.md) доступны с версии 0.4.0.

## Установка

Из каталога `http` в активном виртуальном окружении выполните

```sh
cargo build --release --locked -p kitsunebi-http-ffi
python -m pip install ./python
# macOS
export KITSUNEBI_HTTP_LIBRARY="$PWD/target/release/libkitsunebi_http_ffi.dylib"
# Linux
# export KITSUNEBI_HTTP_LIBRARY="$PWD/target/release/libkitsunebi_http_ffi.so"
python -m unittest discover -s python/tests -v
```

Wheel содержит только код Python. Поставляйте динамическую библиотеку для
нужной ОС и архитектуры отдельно. Укажите абсолютный путь к доверенной
библиотеке в окружении или передайте `library=Path(...)` в Client. Путь
из манифеста или ответа сервера использовать нельзя. Тесты запускают
локальный HTTP-сервер с подписанным контрольным примером v1.

## Публичный релиз

```python
from pathlib import Path
from kitsunebi_http import Client, Code, Error

def fetch(base, issuer, minimum, destination: Path, remember):
    with Client(base, cache=destination.parent / ".kitsunebi-cache") as client:
        try:
            release = client.release(issuer, "pagucha:demo", "demo", minimum)
        except Error as exc:
            if exc.code == Code.WITHDRAWN:
                remember(exc.sequence)
            raise
        remember(release.sequence)
        file = next(f for f in release.files if f.path == "demo.txt")
        client.download(file.blob, destination)
```

Получите ожидаемый issuer независимо от сервера. Для каждой тройки издатель,
пространство и имя храните максимальный номер указателя, включая отзыв.
Функция remember в примере сохраняет этот максимум, minimum передаёт его
в следующий вызов. При первом обращении передайте 0. Повтор с тем же номером
допустим. Вложенные манифесты открываются через `client.manifest(root)`
для адресов из `release.includes`. Глубину и циклы контролирует приложение.

## Закрытый файл

```python
from kitsunebi_http import Access, Blob, Client

def read_header(base, issuer, owner, namespace, scope, passport, digest_hex, size):
    blob = Blob(bytes.fromhex(digest_hex), size)
    access = Access(issuer, owner, namespace, scope, passport)
    with Client(base) as client:
        return client.read(blob, 0, min(size, 4096), access=access)
```

Берите размер и 32-байтный корень из доверенных метаданных. За один вызов
read доступно до 1 МиБ. Для закрытой загрузки передайте тот же access в download.
Берегите паспорт и каталог кеша. Кеш опционален и содержит незашифрованные
данные. Подробнее о [правах, таймаутах и повторе запросов](../README.md).

## Поведение клиента

- Для параллельной работы создавайте отдельные клиенты. Операции блокируют
  вызывающий поток. Закрывайте клиент через with или close(). Скопированные
  манифесты доступны после закрытия.
- Путь назначения задаёт приложение. Успешная загрузка заменяет файл.
  Обработчик `progress(done, total)` вызывается до начала и после каждого блока.
  Верните False для отмены с `Code.CANCELLED`. Исключение из обработчика
  вернётся в Python после остановки загрузки. Повторите вызов с тем же
  кешем, чтобы использовать ранее проверенные блоки.
- Ошибки ABI представлены `Error` с полями code, http_status и sequence.
  Ошибки аргументов Python вызывают ValueError или TypeError. Повторный
  вход в занятый клиент и работа после закрытия вызывают RuntimeError.

## Параллельное скачивание

Для публичного файла из проверенного манифеста укажите до семи доверенных
зеркал. Нужна сборка библиотеки с функцией `kn_download_parallel`.

```python
report = client.download_parallel(blob, "file.bin", ["https://mirror.example.org"])
for source in report.sources:
    print(source.unique_bytes, source.requests, source.failed)
print(report.duplicate_bytes)
```

Первым идёт основной узел. Следом идут зеркала в переданном порядке.
Для отмены верните `False` из `progress(done, total)`. Исключения из
обработчика возвращаются в вызывающий код. При ошибке отчёт не выдаётся.
[Значения счётчиков и ограничения](../README.md#к46-параллельное-скачивание-публичного-файла).
