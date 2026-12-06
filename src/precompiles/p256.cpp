// 0x100 P256VERIFY (EIP-7951) via OpenSSL's EC_POINT API (nistz256 assembly on x86_64).
#include <cstring>

#include <openssl/bn.h>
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

const EC_GROUP* group() noexcept {
    // Built once; EC_GROUP is immutable afterwards and safe to share across threads.
    static const EC_GROUP* g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    return g;
}

// Per-thread scratch: BN_CTX plus the two EC points, created on first use.
struct Scratch {
    BN_CTX* ctx = nullptr;
    EC_POINT* q = nullptr;
    EC_POINT* r = nullptr;
    Scratch() noexcept {
        if (const EC_GROUP* g = group()) {
            ctx = BN_CTX_new();
            q = EC_POINT_new(g);
            r = EC_POINT_new(g);
        }
    }
    ~Scratch() {
        EC_POINT_free(r);
        EC_POINT_free(q);
        BN_CTX_free(ctx);
    }
    bool ok() const noexcept { return ctx && q && r; }
};

// Returns true when (r, s) is a valid ECDSA signature of `h` under public key (qx, qy).
bool verify(const uint8_t* h, const uint8_t* rb, const uint8_t* sb, const uint8_t* qx, const uint8_t* qy) noexcept {
    const EC_GROUP* g = group();
    thread_local Scratch s;
    if (!g || !s.ok()) return false;
    BN_CTX_start(s.ctx);
    bool good = false;
    BIGNUM* x = BN_CTX_get(s.ctx);
    BIGNUM* y = BN_CTX_get(s.ctx);
    BIGNUM* r = BN_CTX_get(s.ctx);
    BIGNUM* sv = BN_CTX_get(s.ctx);
    BIGNUM* e = BN_CTX_get(s.ctx);
    BIGNUM* w = BN_CTX_get(s.ctx);
    BIGNUM* u1 = BN_CTX_get(s.ctx);
    BIGNUM* u2 = BN_CTX_get(s.ctx);
    const BIGNUM* n = EC_GROUP_get0_order(g);
    do {
        if (!u2 || !n) break;
        if (!BN_bin2bn(qx, 32, x) || !BN_bin2bn(qy, 32, y) || !BN_bin2bn(rb, 32, r) || !BN_bin2bn(sb, 32, sv) ||
            !BN_bin2bn(h, 32, e))
            break;
        // Fails when (x, y) is not on the curve.
        if (!EC_POINT_set_affine_coordinates(g, s.q, x, y, s.ctx)) break;
        if (EC_POINT_is_on_curve(g, s.q, s.ctx) != 1) break;
        if (!BN_mod_inverse(w, sv, n, s.ctx)) break;
        if (!BN_mod_mul(u1, e, w, n, s.ctx) || !BN_mod_mul(u2, r, w, n, s.ctx)) break;
        if (!EC_POINT_mul(g, s.r, u1, s.q, u2, s.ctx)) break;
        if (EC_POINT_is_at_infinity(g, s.r)) break;
        if (!EC_POINT_get_affine_coordinates(g, s.r, x, nullptr, s.ctx)) break;
        if (!BN_nnmod(x, x, n, s.ctx)) break;
        good = BN_cmp(x, r) == 0;
    } while (false);
    BN_CTX_end(s.ctx);
    if (!good) ERR_clear_error(); // drop queued errors from rejected points
    return good;
}

} // namespace

void run_p256verify(Bytes in, Out& out) noexcept {
    if (in.size() != 160) return;
    const uint8_t* p = in.data();
    const uint8_t *h = p, *r = p + 32, *s = p + 64, *qx = p + 96, *qy = p + 128;
    if (is_zero32(r) || !lt32(r, kP256N)) return;
    if (is_zero32(s) || !lt32(s, kP256N)) return;
    if (!lt32(qx, kP256P) || !lt32(qy, kP256P)) return;
    if (is_zero32(qx) && is_zero32(qy)) return;
    if (!verify(h, r, s, qx, qy)) return;
    out.assign(32, 0);
    out[31] = 1;
}

} // namespace guillotine::precompiles::detail
