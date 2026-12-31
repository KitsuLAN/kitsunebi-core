# Kitsunebi SDK для C11 и C++17

## Подключение готового пакета

Распакуйте архив для вашей ОС и архитектуры. Каталог с подкаталогами
`include`, `lib` и `share` служит префиксом установки. Для использования
готового пакета достаточно CMake от 3.21 и компилятора C11 либо C++17.
Обёртка C++ требует исключений. Rust нужен только для сборки самого SDK.

```cmake
cmake_minimum_required(VERSION 3.21)
project(example LANGUAGES CXX)
find_package(Kitsunebi 0.4 CONFIG REQUIRED COMPONENTS recovery swarm-tcp)
add_executable(example main.cpp)
target_compile_features(example PRIVATE cxx_std_17)
target_link_libraries(example PRIVATE Kitsunebi::http)
```

```cpp
#include <kitsunebi.hpp>
#include <iostream>

int main() {
    const auto sdk = kitsunebi::sdk_info();
    if (!sdk.supports(KN_FEATURE_RECOVERY | KN_FEATURE_SWARM_TCP))
        return 1;
    std::cout << sdk.version << '\n';
}
```

```sh
cmake -S . -B build -DCMAKE_PREFIX_PATH="$prefix"
cmake --build build
```

Для базового набора опустите COMPONENTS. Список доступных компонентов
находится в Kitsunebi_FEATURES. Обязательный компонент, которого нет в
пакете, останавливает конфигурацию. Необязательные можно перечислить
в OPTIONAL_COMPONENTS и проверять через Kitsunebi_<компонент>_FOUND.
Обе цели автоматически передают приложению заголовки и макросы сборки.

* `Kitsunebi::http` подключает динамическую библиотеку. Включите её
  в поставку приложения и настройте путь загрузчика при установке
  приложения. На macOS идентификатор начинается с @rpath. Подпись пакета
  локальная, для распространения приложения используйте собственную подпись.
* `Kitsunebi::http_static` подключает статическую библиотеку вместе с
  системными зависимостями, которые сообщил rustc. Выбирайте одну цель
  на приложение. Системные библиотеки могут оставаться динамическими.

Для проверки установки используйте входящий в пакет проект. Он собирает
четыре исполняемых файла для обоих языков и обоих способов линковки.

```sh
cmake -S "$prefix/share/Kitsunebi/examples/cmake" -B check-sdk -DCMAKE_PREFIX_PATH="$prefix"
cmake --build check-sdk
ctest --test-dir check-sdk --output-on-failure
```

## Проверка возможностей при запуске

```c
#include <kitsunebi.h>
#include <stdio.h>

int main(void) {
    kn_sdk_info sdk;
    if (kn_abi_version() != KN_ABI_VERSION || kn_sdk_query(&sdk).code != KN_OK)
        return 1;
    if (sdk.abi_version != KN_ABI_VERSION || sdk.api_revision < KN_API_REVISION)
        return 2;
    printf("%.*s\n", (int)sdk.version.len, sdk.version.data);
    return (sdk.features & KN_FEATURE_VAULT) ? 0 : 3;
}
```

kn_sdk_query работает локально без клиента. Строка version задаётся
длиной и принадлежит библиотеке до выгрузки. ABI 1 задаёт двоичный
контракт. API revision 1 обозначает первый набор с kn_sdk_query.
Версия 0.4.0 также встречается у ранних сборок без этого символа.
При ручной загрузке старых библиотек сначала найдите kn_sdk_query через
dlsym. Отсутствие символа означает неизвестный набор возможностей.
При обычной линковке поставляйте согласованную библиотеку вместе с
приложением. Отсутствующие символы могут остановить загрузчик до main.

В C++ supports проверяет версию ABI, минимальную ревизию API и все
запрошенные биты. Для проверки только версии используйте supports(0).
Неизвестные биты игнорируйте. Поддержка удалённым узлом конкретных
маршрутов определяется отдельно при обращении к узлу.

| Компонент | Макрос заголовка | Бит kn_sdk_info.features |
|---|---|---|
| http2 | KN_HTTP2 | KN_FEATURE_HTTP2 |
| wss | KN_WSS | KN_FEATURE_WSS |
| bittorrent | KN_BITTORRENT | KN_FEATURE_BITTORRENT |
| recovery | KN_RECOVERY | KN_FEATURE_RECOVERY |
| lan-pair | KN_LAN_PAIR | KN_FEATURE_LAN_PAIR |
| swarm-tcp | KN_SWARM_TCP | KN_FEATURE_SWARM_TCP |
| confidential | KN_CONFIDENTIAL | KN_FEATURE_CONFIDENTIAL |
| vault | KN_VAULT | KN_FEATURE_VAULT |
| keychain | KN_VAULT на macOS | KN_FEATURE_KEYCHAIN |

## Сборка из исходников

Выполните из каталога http. Используйте нативную сборку Linux или macOS,
Rust от 1.85 с Cargo, компилятор C и CMake от 3.21. Для примеров нужен
также C++17. На macOS используются install_name_tool и codesign.

```sh
cmake -S ffi -B target/sdk -DKITSUNEBI_FEATURES=all
cmake --build target/sdk
cmake --install target/sdk --prefix "$PWD/target/prefix"
(cd target/sdk && cpack -G TGZ)
```

Без параметра KITSUNEBI_FEATURES собирается базовый SDK. Для выбора
компонентов передайте, например, `-DKITSUNEBI_FEATURES='swarm-tcp;vault'`.
swarm-tcp включает recovery, lan-pair включает http2, vault включает
confidential и добавляет keychain на macOS. Отдельно выбирать keychain
при сборке не требуется. Профиль Cargo всегда release, зависимости
зафиксированы Cargo.lock. Параметр KITSUNEBI_CARGO_TARGET_DIR позволяет
повторно использовать кэш Cargo. Для одновременных сборок разных наборов
выберите разные каталоги. Для переносимости используйте относительные
GNUInstallDirs. Архив и файл SHA-256 создаются в каталоге запуска CPack.

Проверка из исходников через `sh ffi/tests/sdk.sh` собирает и переносит
полную, базовую и swarm-tcp установки, проверяет обязательные компоненты
и запускает примеры. Лицензия приведена в файле LICENSE.

Для Windows x64 предусмотрена экспериментальная сборка с MSVC, нативным
Rust x86_64-pc-windows-msvc и генератором Visual Studio x64. Для сборки
и установки добавьте `--config Release`, для CPack используйте `-C Release`.
При динамической линковке скопируйте DLL из lib рядом с исполняемым файлом.
Цель Kitsunebi::http использует импортную библиотеку .dll.lib, а
Kitsunebi::http_static использует отдельную статическую .lib.
