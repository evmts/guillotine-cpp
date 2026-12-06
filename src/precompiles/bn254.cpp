// 0x06 ECADD, 0x07 ECMUL, 0x08 ECPAIRING on alt_bn128 (EIP-196/197, repriced by EIP-1108) via mcl.
#include <cstring>
#include <vector>

// libmcl.a is built with the default 384-bit Fp / 256-bit Fr storage; BN254 runs within it.
#include <mcl/bn_c384_256.h>

#include "precompiles/precompiles_internal.hpp"

namespace guillotine::precompiles::detail {
namespace {

// alt_bn128 base field prime p, big-endian.
constexpr uint8_t kBnP[32] = {0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45,
                              0xb6, 0x81, 0x81, 0x58, 0x5d, 0x97, 0x81, 0x6a, 0x91, 0x68, 0x71,
                              0xca, 0x8d, 0x3c, 0x20, 0x8c, 0x16, 0xd8, 0x7c, 0xfd, 0x47};

bool init_mcl() noexcept {
    // Function-local static: initialized exactly once, thread-safe.
    static const bool ok = [] {
        if (mclBn_init(MCL_BN_SNARK1, MCLBN_COMPILED_TIME_VAR) != 0) return false;
        mclBn_verifyOrderG1(0); // cofactor 1: on-curve implies in-subgroup
        mclBn_verifyOrderG2(1); // EIP-197 requires the G2 subgroup check
        return true;
    }();
    return ok;
}

inline bool is_zero(const uint8_t* p, size_t n) noexcept {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

// Strict field element decode: rejects values >= p.
inline bool read_fp(mclBnFp& f, const uint8_t* be) noexcept {
    if (std::memcmp(be, kBnP, 32) >= 0) return false;
    return mclBnFp_setBigEndianMod(&f, be, 32) == 0;
}

inline void write_fp(uint8_t* be, const mclBnFp& f) noexcept {
    uint8_t le[48] = {};
    const size_t n = mclBnFp_getLittleEndian(le, sizeof(le), &f);
    for (size_t i = 0; i < 32; ++i) be[31 - i] = i < n ? le[i] : 0;
}

// 64-byte (x, y) affine point; (0, 0) is the point at infinity.
bool read_g1(mclBnG1& p, const uint8_t* in) noexcept {
    if (is_zero(in, 64)) {
        mclBnG1_clear(&p);
        return true;
    }
    if (!read_fp(p.x, in) || !read_fp(p.y, in + 32)) return false;
    mclBnFp_setInt32(&p.z, 1);
    return mclBnG1_isValid(&p) == 1;
}

// 128-byte G2 point encoded as (x_imag, x_real, y_imag, y_real).
bool read_g2(mclBnG2& q, const uint8_t* in) noexcept {
    if (is_zero(in, 128)) {
        mclBnG2_clear(&q);
        return true;
    }
    if (!read_fp(q.x.d[1], in) || !read_fp(q.x.d[0], in + 32) || !read_fp(q.y.d[1], in + 64) ||
        !read_fp(q.y.d[0], in + 96))
        return false;
    mclBnFp_setInt32(&q.z.d[0], 1);
    mclBnFp_clear(&q.z.d[1]);
    return mclBnG2_isValid(&q) == 1; // on curve and order r (verifyOrderG2 is on)
}

void write_g1(Out& out, const mclBnG1& p) noexcept {
    out.assign(64, 0);
    if (mclBnG1_isZero(&p)) return;
    mclBnG1 n;
    mclBnG1_normalize(&n, &p);
    write_fp(out.data(), n.x);
    write_fp(out.data() + 32, n.y);
}

} // namespace

bool run_bn254_add(Bytes in, Out& out) noexcept {
    if (!init_mcl()) return false;
    uint8_t buf[128] = {};
    if (!in.empty()) std::memcpy(buf, in.data(), in.size() < 128 ? in.size() : 128);
    mclBnG1 a, b, r;
    if (!read_g1(a, buf) || !read_g1(b, buf + 64)) return false;
    mclBnG1_add(&r, &a, &b);
    write_g1(out, r);
    return true;
}

bool run_bn254_mul(Bytes in, Out& out) noexcept {
    if (!init_mcl()) return false;
    uint8_t buf[96] = {};
    if (!in.empty()) std::memcpy(buf, in.data(), in.size() < 96 ? in.size() : 96);
    mclBnG1 p, r;
    if (!read_g1(p, buf)) return false;
    // Valid points have order r, so reducing the scalar mod r is exact.
    mclBnFr s;
    if (mclBnFr_setBigEndianMod(&s, buf + 64, 32) != 0) return false;
    mclBnG1_mul(&r, &p, &s);
    write_g1(out, r);
    return true;
}

bool run_bn254_pairing(Bytes in, Out& out) noexcept {
    if (!init_mcl()) return false;
    const size_t k = in.size() / 192;
    thread_local std::vector<mclBnG1> ps;
    thread_local std::vector<mclBnG2> qs;
    size_t pairs = 0;
    for (size_t i = 0; i < k; ++i) {
        const uint8_t* pair = in.data() + 192 * i;
        // Decode directly into the inputs of the shared Miller loop. Even
        // when one point is infinity the other must pass subgroup validation.
        if (pairs == ps.size()) {
            ps.emplace_back();
            qs.emplace_back();
        }
        if (!read_g1(ps[pairs], pair) || !read_g2(qs[pairs], pair + 64)) return false;
        if (!mclBnG1_isZero(&ps[pairs]) && !mclBnG2_isZero(&qs[pairs])) ++pairs;
    }
    bool one = true;
    if (pairs != 0) {
        mclBnGT f, e;
        mclBn_millerLoopVec(&f, ps.data(), qs.data(), pairs);
        mclBn_finalExp(&e, &f);
        one = mclBnGT_isOne(&e) == 1;
    }
    out.assign(32, 0);
    out[31] = one ? 1 : 0;
    return true;
}

} // namespace guillotine::precompiles::detail
