// 0x100 P256VERIFY (EIP-7951) via OpenSSL's EC_POINT API (nistz256 assembly on x86_64).
#include <cstring>

// The low-level EC API allows reusing a validated curve group and key container.
#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/ecdsa.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>

#include "precompiles/precompiles_internal.hpp"

namespace guillotine::precompiles::detail {
namespace {

// secp256r1 field prime p and group order n, big-endian.
constexpr uint8_t kP256P[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
                                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
constexpr uint8_t kP256N[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
                                0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
                                0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};

inline bool is_zero32(const uint8_t* x) noexcept {
    uint8_t acc = 0;
    for (int i = 0; i < 32; ++i) acc |= x[i];
    return acc == 0;
}
inline bool lt32(const uint8_t* a, const uint8_t* b) noexcept { return std::memcmp(a, b, 32) < 0; }

struct Verifier {
    EC_KEY* key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EC_GROUP* group = key ? EC_KEY_get0_group(key) : nullptr;
    EC_POINT* point = group ? EC_POINT_new(group) : nullptr;
    BN_CTX* ctx = BN_CTX_new();
    ECDSA_SIG* signature = ECDSA_SIG_new();

    ~Verifier() {
        ECDSA_SIG_free(signature);
        BN_CTX_free(ctx);
        EC_POINT_free(point);
        EC_KEY_free(key);
    }

    bool verify(const uint8_t* hash, const uint8_t* rb, const uint8_t* sb, const uint8_t* qx, const uint8_t* qy) {
        if (!signature || !ctx || !point) return false;
        BN_CTX_start(ctx);
        BIGNUM* x = BN_CTX_get(ctx);
        BIGNUM* y = BN_CTX_get(ctx);
        // The affine setter checks the curve equation. P-256 has cofactor one,
        // and the caller has already rejected noncanonical coordinates.
        bool ok = y && BN_bin2bn(qx, 32, x) && BN_bin2bn(qy, 32, y) &&
                  EC_POINT_set_affine_coordinates(group, point, x, y, ctx) && EC_KEY_set_public_key(key, point);
        BN_CTX_end(ctx);
        if (ok) {
            BIGNUM* r = BN_bin2bn(rb, 32, nullptr);
            BIGNUM* s = BN_bin2bn(sb, 32, nullptr);
            if (r && s && ECDSA_SIG_set0(signature, r, s)) {
                ok = ECDSA_do_verify(hash, 32, signature, key) == 1;
            } else {
                BN_free(r);
                BN_free(s);
                ok = false;
            }
        }
        if (!ok) ERR_clear_error();
        return ok;
    }
};

} // namespace

void run_p256verify(Bytes in, Out& out) noexcept {
    if (in.size() != 160) return;
    const uint8_t* p = in.data();
    const uint8_t *h = p, *r = p + 32, *s = p + 64, *qx = p + 96, *qy = p + 128;
    if (is_zero32(r) || !lt32(r, kP256N)) return;
    if (is_zero32(s) || !lt32(s, kP256N)) return;
    if (!lt32(qx, kP256P) || !lt32(qy, kP256P)) return;
    if (is_zero32(qx) && is_zero32(qy)) return;
    thread_local Verifier verifier;
    if (!verifier.verify(h, r, s, qx, qy)) return;
    out.assign(32, 0);
    out[31] = 1;
}

} // namespace guillotine::precompiles::detail
