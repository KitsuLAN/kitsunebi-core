// SPDX-License-Identifier: AGPL-3.0-or-later
#include <kitsunebi.hpp>
#include <iostream>

int main() try {
    auto sdk = kitsunebi::sdk_info();
    if (!sdk.supports(0)) return 1;
    std::cout << "Kitsunebi " << sdk.version << " features=0x" << std::hex << sdk.features << '\n';
#ifdef KN_RECOVERY
    if (!sdk.supports(KN_FEATURE_RECOVERY)) return 2;
    uint64_t bytes = 0;
    if (kn_recovery_encoded_bytes(1024, &bytes).code != KN_OK || !bytes) return 3;
#endif
#ifdef KN_CONFIDENTIAL
    if (!sdk.supports(KN_FEATURE_CONFIDENTIAL)) return 4;
    if (kitsunebi::Attachment::stored_size(731) != 747) return 5;
#endif
    kitsunebi::GetWindow window(1);
    auto slot = window.acquire(1000);
    return slot.remaining_ns ? 0 : 6;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 7;
}
