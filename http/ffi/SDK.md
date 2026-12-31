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
| swarm-tcp с общественным архивом | KN_SWARM_TCP | KN_FEATURE_COMMUNITY_ARCHIVE |
| swarm-tcp с автономным хранением | KN_SWARM_TCP | KN_FEATURE_ARCHIVE_PERMIT |
| swarm-tcp с продлением кампании | KN_SWARM_TCP | KN_FEATURE_RENEWAL |
| swarm-tcp с обнаружением LAN | KN_SWARM_TCP | KN_FEATURE_LAN_DISCOVERY |
| recovery с deliver_resilient | KN_RECOVERY | KN_FEATURE_RESILIENT |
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

## Единый план доставки

Для публичного объекта с доверенными BLAKE3 и размером используйте
`PortablePlan::deliver_resilient`. Нужны компонент recovery и бит
`KN_FEATURE_RESILIENT`. Прежний `deliver` сохраняет старые приоритеты.
Форматы данных и ABI v1 не изменены. В C функция называется
`kn_assembly_deliver_resilient`, в Rust — `Assembly::deliver_resilient`.

Пример одного прохода C++17. Вызывающее приложение создаёт Assembly
один раз. При неполном результате сохраните её и повторите проход после
подключения новых источников. Публикация проверяет размер и хеш файла.

```cpp
#include <kitsunebi.hpp>

kn_resilient_outcome attempt(kitsunebi::Assembly& job,
    const kitsunebi::Client::Session& cdn,
    const kitsunebi::Client::Session& lan,
    const std::string& media,
    const std::vector<std::string>& lanes,
    const std::vector<const kitsunebi::Assembly*>& packed) {
    kitsunebi::PortablePlan plan;
    plan.remote_reads = 32;
    plan.remote_bytes = 16ULL << 20;
    plan.add(cdn, KN_ROUTE_HTTP);
    plan.add(lan, KN_ROUTE_LAN);
    plan.media = {media};
    auto result = plan.deliver_resilient(job, lanes, packed);
    if (!result.delivery.missing_bytes) job.publish();
    return result;
}
```

* Вызывающая сторона проверяет актуальность выпуска и явно разрешает каждый
  источник. Передавайте только публичные сессии того же объекта. Нельзя
  передавать приватную сессию или помечать HTTP как KN_ROUTE_LOCAL.
  Для локальных callback приложение гарантирует отсутствие сетевого ввода.
  Ответы 401 и 403 и ошибка Withdrawn останавливают проход.
* После необязательного кэша KNX2 проверяются кэши сессий, локальные
  источники, HTTP с настроенными зеркалами, LAN и подготовленные TCP-пиры.
  Внутри категории сохраняется порядок добавления. Для CDN используйте
  Client::with_mirrors и with_recovery, для LAN — сессию PairedNode.
  Для пира добавьте plan.add_peer(session, peer) с компонентом bittorrent.
  Подготовка пира может заранее запросить доказательства. Сессии и пиры
  должны оставаться живыми до конца прохода. Флаг urgent влияет на очередь
  KNX2. Порядок перечисленных источников в этом режиме постоянный.
* После отказа SDK копирует проверенные группы текущего окна из горячего
  кэша сессии в сборку. Следующий источник получает только оставшиеся
  интервалы. Конкурентное вытеснение до копирования может вызвать повтор.
  Непроверенные части групп не сохраняются. Учитывайте failed_routes
  и last_error даже при успешной сборке.
* Передайте суммарно до четырёх дорожек KNE1 в виде файлов или открытых
  упакованных сборок KNJ1, в том числе частичных. Выдачу групп от хранителей
  и выбор доверенных контактов приложение организует до вызова. Затем SDK
  проверяет подключённые каталоги KNT1. Если появились новые данные и
  остались пропуски, SDK ещё раз пробует восстановление. Подключать диски
  или открывать сетевые соединения с неизвестными участниками он не будет.
* remote_reads и remote_bytes ограничивают логические чтения сессий и пиров.
  Неудачные чтения резервируют весь запрошенный диапазон. Внутренние
  повторы зеркал, служебные байты, подготовка доказательств и KNX2
  учитываются отдельно. При нулевом бюджете доступны кэш, локальные
  источники, восстановление и носители. При передаче relay его очередь
  обновляется только после локальных попыток восстановления.
* В delivery.media_bytes учитывается вклад KNT1, в recovery.restored_bytes
  — вклад KNE1 за оба прохода. Диагностика недостаточных полос относится
  к последней попытке KNE1. Итоговый остаток берите из delivery.missing_bytes.
  Сборка не публикуется автоматически. Для продолжения после перезапуска
  используйте Assembly::resume с упакованным журналом и checkpoint.

## Продление участия в рое

Нужны swarm-tcp и KN_FEATURE_RENEWAL. В Rust используйте
Permissions::sign_renewal, Gossip::renew и Gossip::term. В C11 доступны
kn_swarm_sign_renewal, kn_gossip_renew и поле term в kn_gossip_inspect.
Входной массив kn_bytes заимствуется только на время вызова.
Для C++17 пример показывает две стороны процедуры.

```cpp
// На стороне управляющего. parent и acl относятся к одной ревизии.
auto signed_term = kitsunebi::Gossip::sign_renewal(parent, manager, acl,
                                                   opens, expires);
// signed_term.first содержит запись. signed_term.second передайте
// независимо через доверенный канал как ожидаемый хеш.

// На остановленном участнике с актуальным каталогом того же выпуска.
std::vector<kitsunebi::Gossip::Update> missing{revocation, renewal};
gossip.renew(exchange, routes, missing, trusted_head);
auto tip = gossip.tip();
```

Обновите exchange.policy.now до текущего времени. Последняя запись
обязательно открывает действующий новый срок. Пересоздайте SwarmNode
после обновления. Профиль и проверенные журналы остаются прежними.
[Условия продления и порядок восстановления](../HOME.md#возврат-после-длительной-изоляции)

## Общественный архив

Проверьте KN_FEATURE_COMMUNITY_ARCHIVE. Для C11 используйте
kn_archive_campaign_new и kn_gossip_options.restricted = KN_COMMUNITY_ARCHIVE.
Функция kn_swarm_archive_decision принимает массив kn_bytes с голосами от
kn_swarm_sign_change либо kn_swarm_sign_archive_renewal. Для продления
передайте в kn_gossip_renew хеш собранного решения. Статистика проверки
носителей доступна в JSON kn_node_peers. ABI v1 сохранён.

Фрагмент C++17 для [стенда](tests/swarm.cpp). В рабочей системе каждый
управляющий подписывает предложение отдельно на своей машине.

```cpp
Campaign years(Campaign::CommunityArchive{}, schedule, {&a, &b});
Gossip archive(years, e, ar, state, 3600, keys, council,
               Gossip::Governance::CommunityArchive);
auto parent = archive.tip().head;
auto first = Gossip::sign_change(parent, ka, nextCouncil);
auto second = Gossip::sign_change(parent, kb, nextCouncil);
auto decision = Gossip::archive_decision({first, second});
archive.apply(e, ar, decision.first);
```

[Правила совета, сроки, ограничения и восстановление](../COMMUNITY_ARCHIVE.md).

### Автономное хранение KAH1

Используйте KN_FEATURE_ARCHIVE_PERMIT. В C11 вызовите kn_archive_sign_permit
у издателя, kn_archive_view и kn_archive_preserved_release у хранителя.
Освободите отдельное представление через kn_catalog_free. Представления
используют общий каталог на диске с одним писателем. В Rust этим вызовам
соответствуют Catalog::sign_archive_permit, archive_view и preserved_release
с опцией recovery. Для C и C++ нужна опция swarm-tcp.

```cpp
// У издателя, после проверки имени, номера и корня выпуска
auto permit = Gossip::sign_archive_permit(issuer, "demo", pin.release_seq,
                                          pin.root, 2051222400);
// У хранителя, после импорта подписанных контактов
auto view = Gossip::archive_view(catalog, permit);
auto release = Gossip::preserved_release(view, policy);
PublicExchange offline(view, policy, objectsDir, 65536);
```

Сохраните view на всё время жизни offline. Используйте offline в архивной
сессии Gossip. Вызов view.inspect(policy) по-прежнему возвращает KN_STALE
при просроченных контактах. Хеш, ревизию и срок можно проверить через
release.manifest, release.seq и release.until без получения адресов серверов.
[Пример с переводом часов](tests/swarm.cpp) · [Настройка и ограничения](../COMMUNITY_ARCHIVE.md#kah1)
