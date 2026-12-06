// 0x01 ECRECOVER via libsecp256k1.
#include <cstring>

#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include "crypto/keccak.hpp"
#include "precompiles/precompiles_internal.hpp"

namespace guillotine::precompiles::detail {
namespace {

// secp256k1 group order n, big-endian.
constexpr uint8_t kSecpN[32] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48,
                                0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41};

// 1 <= x < n for a 32-byte big-endian x.
inline bool in_scalar_range(const uint8_t x[32]) noexcept {
    bool nonzero = false;
    for (int i = 0; i < 32; ++i) nonzero |= x[i] != 0;
    return nonzero && std::memcmp(x, kSecpN, 32) < 0;
}

} // namespace

void run_ecrecover(Bytes in, Out& out) noexcept {
    uint8_t padded[128];
    const uint8_t* buf = in.data();
    if (in.size() < sizeof padded) {
        if (!in.empty()) std::memcpy(padded, buf, in.size());
        std::memset(padded + in.size(), 0, sizeof padded - in.size());
        buf = padded;
    }
    const uint8_t* hash = buf;
    const uint8_t* v = buf + 32;
    const uint8_t* rs = buf + 64;
    for (int i = 0; i < 31; ++i)
        if (v[i] != 0) return;
    if (v[31] != 27 && v[31] != 28) return;
    if (!in_scalar_range(rs) || !in_scalar_range(rs + 32)) return;

    // secp256k1_context_static supports every non-signing operation and needs no initialization.
    const secp256k1_context* ctx = secp256k1_context_static;
    secp256k1_ecdsa_recoverable_signature sig;
    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &sig, rs, v[31] - 27)) return;
    secp256k1_pubkey pub;
    if (!secp256k1_ecdsa_recover(ctx, &pub, &sig, hash)) return;
    uint8_t ser[65];
    size_t ser_len = sizeof(ser);
    if (!secp256k1_ec_pubkey_serialize(ctx, ser, &ser_len, &pub, SECP256K1_EC_UNCOMPRESSED)) return;
    uint8_t digest[32];
    keccak256_64(ser + 1, digest);
    out.assign(32, 0);
    std::memcpy(out.data() + 12, digest + 12, 20);
}

} // namespace guillotine::precompiles::detail
