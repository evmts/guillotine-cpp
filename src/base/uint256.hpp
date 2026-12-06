// 256-bit unsigned integer: four little-endian 64-bit limbs.
//
// All EVM word arithmetic lives here: carry-chain add/sub, schoolbook multiply,
// Knuth Algorithm D division with 64-bit fast paths, exact 257-bit ADDMOD and
// 512-bit MULMOD, and branch-light signed helpers.
#pragma once
#include <bit>
#include <cstdint>
#include <cstring>

namespace guillotine {

using u128 = unsigned __int128;

struct uint256 {
    uint64_t w[4];

    constexpr uint256() noexcept : w{0, 0, 0, 0} {}
    constexpr uint256(uint64_t a) noexcept : w{a, 0, 0, 0} {} // NOLINT(google-explicit-constructor)
    constexpr uint256(uint64_t a, uint64_t b, uint64_t c, uint64_t d) noexcept : w{a, b, c, d} {}

    constexpr bool operator==(const uint256& o) const noexcept {
        return ((w[0] ^ o.w[0]) | (w[1] ^ o.w[1]) | (w[2] ^ o.w[2]) | (w[3] ^ o.w[3])) == 0;
    }
    constexpr bool is_zero() const noexcept { return (w[0] | w[1] | w[2] | w[3]) == 0; }
    constexpr bool fits_u64() const noexcept { return (w[1] | w[2] | w[3]) == 0; }
    constexpr bool negative() const noexcept { return (w[3] >> 63) != 0; }

    // Big-endian 32-byte conversions.
    static uint256 from_be(const uint8_t* p) noexcept {
        uint64_t a, b, c, d;
        std::memcpy(&a, p, 8);
        std::memcpy(&b, p + 8, 8);
        std::memcpy(&c, p + 16, 8);
        std::memcpy(&d, p + 24, 8);
        return {__builtin_bswap64(d), __builtin_bswap64(c), __builtin_bswap64(b), __builtin_bswap64(a)};
    }
    // Big-endian load of `n` <= 32 bytes, right-aligned (the PUSHn encoding).
    static uint256 from_be_partial(const uint8_t* p, size_t n) noexcept {
        uint8_t buf[32] = {};
        std::memcpy(buf + (32 - n), p, n);
        return from_be(buf);
    }
    void to_be(uint8_t* p) const noexcept {
        const uint64_t a = __builtin_bswap64(w[3]), b = __builtin_bswap64(w[2]);
        const uint64_t c = __builtin_bswap64(w[1]), d = __builtin_bswap64(w[0]);
        std::memcpy(p, &a, 8);
        std::memcpy(p + 8, &b, 8);
        std::memcpy(p + 16, &c, 8);
        std::memcpy(p + 24, &d, 8);
    }
};

static_assert(sizeof(uint256) == 32);

// Loads a word limb by limb into registers. Stack slots are written as four 8-byte stores;
// re-reading one with a single 32-byte load right afterwards cannot be store-forwarded and
// stalls. The barrier keeps the compiler from merging these loads into a vector load.
[[gnu::always_inline]] inline uint256 load_scalar(const uint256& x) noexcept {
    uint64_t a = x.w[0], b = x.w[1], c = x.w[2], d = x.w[3];
#if defined(__GNUC__) && (defined(__x86_64__) || defined(__aarch64__))
    __asm__("" : "+r"(a), "+r"(b), "+r"(c), "+r"(d));
#endif
    return {a, b, c, d};
}

// ---------------------------------------------------------------- add / sub

[[gnu::always_inline]] inline uint256 add(const uint256& a, const uint256& b) noexcept {
    unsigned long long c = 0;
    uint256 r;
    r.w[0] = __builtin_addcll(a.w[0], b.w[0], c, &c);
    r.w[1] = __builtin_addcll(a.w[1], b.w[1], c, &c);
    r.w[2] = __builtin_addcll(a.w[2], b.w[2], c, &c);
    r.w[3] = __builtin_addcll(a.w[3], b.w[3], c, &c);
    return r;
}

[[gnu::always_inline]] inline uint256 add_carry(const uint256& a, const uint256& b, uint64_t& carry) noexcept {
    unsigned long long c = 0;
    uint256 r;
    r.w[0] = __builtin_addcll(a.w[0], b.w[0], c, &c);
    r.w[1] = __builtin_addcll(a.w[1], b.w[1], c, &c);
    r.w[2] = __builtin_addcll(a.w[2], b.w[2], c, &c);
    r.w[3] = __builtin_addcll(a.w[3], b.w[3], c, &c);
    carry = c;
    return r;
}

[[gnu::always_inline]] inline uint256 sub(const uint256& a, const uint256& b) noexcept {
    unsigned long long c = 0;
    uint256 r;
    r.w[0] = __builtin_subcll(a.w[0], b.w[0], c, &c);
    r.w[1] = __builtin_subcll(a.w[1], b.w[1], c, &c);
    r.w[2] = __builtin_subcll(a.w[2], b.w[2], c, &c);
    r.w[3] = __builtin_subcll(a.w[3], b.w[3], c, &c);
    return r;
}

[[gnu::always_inline]] inline uint256 sub_borrow(const uint256& a, const uint256& b, uint64_t& borrow) noexcept {
    unsigned long long c = 0;
    uint256 r;
    r.w[0] = __builtin_subcll(a.w[0], b.w[0], c, &c);
    r.w[1] = __builtin_subcll(a.w[1], b.w[1], c, &c);
    r.w[2] = __builtin_subcll(a.w[2], b.w[2], c, &c);
    r.w[3] = __builtin_subcll(a.w[3], b.w[3], c, &c);
    borrow = c;
    return r;
}

[[gnu::always_inline]] inline uint256 neg(const uint256& a) noexcept { return sub(uint256{}, a); }

// ---------------------------------------------------------------- compare

[[gnu::always_inline]] inline bool lt(const uint256& a, const uint256& b) noexcept {
    uint64_t borrow;
    (void)sub_borrow(a, b, borrow);
    return borrow != 0;
}
[[gnu::always_inline]] inline bool gt(const uint256& a, const uint256& b) noexcept { return lt(b, a); }
[[gnu::always_inline]] inline bool le(const uint256& a, const uint256& b) noexcept { return !lt(b, a); }
// Signed less-than without a branch: the unsigned comparison is right when the signs agree
// and inverted when they differ.
[[gnu::always_inline]] inline bool slt(const uint256& a, const uint256& b) noexcept {
    return lt(a, b) != (((a.w[3] ^ b.w[3]) >> 63) != 0);
}
[[gnu::always_inline]] inline bool sgt(const uint256& a, const uint256& b) noexcept { return slt(b, a); }

// ---------------------------------------------------------------- bitwise

[[gnu::always_inline]] inline uint256 bit_and(const uint256& a, const uint256& b) noexcept {
    return {a.w[0] & b.w[0], a.w[1] & b.w[1], a.w[2] & b.w[2], a.w[3] & b.w[3]};
}
[[gnu::always_inline]] inline uint256 bit_or(const uint256& a, const uint256& b) noexcept {
    return {a.w[0] | b.w[0], a.w[1] | b.w[1], a.w[2] | b.w[2], a.w[3] | b.w[3]};
}
[[gnu::always_inline]] inline uint256 bit_xor(const uint256& a, const uint256& b) noexcept {
    return {a.w[0] ^ b.w[0], a.w[1] ^ b.w[1], a.w[2] ^ b.w[2], a.w[3] ^ b.w[3]};
}
[[gnu::always_inline]] inline uint256 bit_not(const uint256& a) noexcept { return {~a.w[0], ~a.w[1], ~a.w[2], ~a.w[3]}; }

// Number of leading zero bits (256 for zero).
[[gnu::always_inline]] inline unsigned clz(const uint256& a) noexcept {
    if (a.w[3] != 0) return static_cast<unsigned>(std::countl_zero(a.w[3]));
    if (a.w[2] != 0) return 64 + static_cast<unsigned>(std::countl_zero(a.w[2]));
    if (a.w[1] != 0) return 128 + static_cast<unsigned>(std::countl_zero(a.w[1]));
    return 192 + static_cast<unsigned>(std::countl_zero(a.w[0]));
}

// Number of significant bytes (0 for zero).
[[gnu::always_inline]] inline unsigned byte_length(const uint256& a) noexcept { return (256 - clz(a) + 7) / 8; }

// ---------------------------------------------------------------- shifts

// Shifts stay in registers: a bit shift across the four limbs, then two conditional
// limb moves (by two limbs, by one limb) selected with masks. No branch and no memory
// round trip depends on the shift amount.

// Logical left shift by s < 256.
[[gnu::always_inline]] inline uint256 shl_small(const uint256& a, unsigned s) noexcept {
    const unsigned bits = s & 63, inv = 63 - bits;
    const uint64_t b0 = a.w[0] << bits;
    const uint64_t b1 = (a.w[1] << bits) | ((a.w[0] >> 1) >> inv);
    const uint64_t b2 = (a.w[2] << bits) | ((a.w[1] >> 1) >> inv);
    const uint64_t b3 = (a.w[3] << bits) | ((a.w[2] >> 1) >> inv);
    const uint64_t m2 = 0 - static_cast<uint64_t>((s >> 7) & 1); // move up two limbs
    const uint64_t m1 = 0 - static_cast<uint64_t>((s >> 6) & 1); // move up one limb
    const uint64_t c0 = b0 & ~m2;
    const uint64_t c1 = b1 & ~m2;
    const uint64_t c2 = (b0 & m2) | (b2 & ~m2);
    const uint64_t c3 = (b1 & m2) | (b3 & ~m2);
    return {c0 & ~m1, (c0 & m1) | (c1 & ~m1), (c1 & m1) | (c2 & ~m1), (c2 & m1) | (c3 & ~m1)};
}

// Right shift by s < 256, filling vacated bits with `fill` (0, or all ones for a negative SAR).
[[gnu::always_inline]] inline uint256 shr_fill(const uint256& a, unsigned s, uint64_t fill) noexcept {
    const unsigned bits = s & 63, inv = 63 - bits;
    const uint64_t b0 = (a.w[0] >> bits) | ((a.w[1] << 1) << inv);
    const uint64_t b1 = (a.w[1] >> bits) | ((a.w[2] << 1) << inv);
    const uint64_t b2 = (a.w[2] >> bits) | ((a.w[3] << 1) << inv);
    const uint64_t b3 = (a.w[3] >> bits) | ((fill << 1) << inv);
    const uint64_t m2 = 0 - static_cast<uint64_t>((s >> 7) & 1); // move down two limbs
    const uint64_t m1 = 0 - static_cast<uint64_t>((s >> 6) & 1); // move down one limb
    const uint64_t c0 = (b2 & m2) | (b0 & ~m2);
    const uint64_t c1 = (b3 & m2) | (b1 & ~m2);
    const uint64_t c2 = (fill & m2) | (b2 & ~m2);
    const uint64_t c3 = (fill & m2) | (b3 & ~m2);
    return {(c1 & m1) | (c0 & ~m1), (c2 & m1) | (c1 & ~m1), (c3 & m1) | (c2 & ~m1), (fill & m1) | (c3 & ~m1)};
}

// Logical right shift by s < 256.
[[gnu::always_inline]] inline uint256 shr_small(const uint256& a, unsigned s) noexcept { return shr_fill(a, s, 0); }

[[gnu::always_inline]] inline uint256 shl(const uint256& shift, const uint256& a) noexcept {
    if (!shift.fits_u64() || shift.w[0] >= 256) [[unlikely]] return {};
    const unsigned s = static_cast<unsigned>(shift.w[0]);
    if (s < 64 && a.fits_u64()) {
        const u128 v = static_cast<u128>(a.w[0]) << s;
        return {static_cast<uint64_t>(v), static_cast<uint64_t>(v >> 64), 0, 0};
    }
    return shl_small(a, s);
}
[[gnu::always_inline]] inline uint256 shr(const uint256& shift, const uint256& a) noexcept {
    if (!shift.fits_u64() || shift.w[0] >= 256) [[unlikely]] return {};
    return shr_small(a, static_cast<unsigned>(shift.w[0]));
}
[[gnu::always_inline]] inline uint256 sar(const uint256& shift, const uint256& a) noexcept {
    const uint64_t sign = static_cast<uint64_t>(static_cast<int64_t>(a.w[3]) >> 63); // all ones when negative
    if (!shift.fits_u64() || shift.w[0] >= 256) [[unlikely]] return {sign, sign, sign, sign};
    return shr_fill(a, static_cast<unsigned>(shift.w[0]), sign);
}

// BYTE: the i-th byte of x counted from the most significant end; 0 when i >= 32.
[[gnu::always_inline]] inline uint256 byte_at(const uint256& i, const uint256& x) noexcept {
    if (!i.fits_u64() || i.w[0] >= 32) return {};
    const unsigned k = 31 - static_cast<unsigned>(i.w[0]);
    return {(x.w[k / 8] >> (8 * (k % 8))) & 0xff};
}

// SIGNEXTEND: extends the sign bit of byte b (0 = least significant) of x.
[[gnu::always_inline]] inline uint256 signextend(const uint256& b, const uint256& x) noexcept {
    if (!b.fits_u64() || b.w[0] >= 31) return x;
    const unsigned bit = static_cast<unsigned>(b.w[0]) * 8 + 7;
    const unsigned limb = bit / 64, off = bit % 64;
    const uint64_t sign = static_cast<uint64_t>(0) - ((x.w[limb] >> off) & 1); // all ones when the sign bit is set
    const uint64_t keep = (off == 63) ? ~0ULL : ((1ULL << (off + 1)) - 1);
    uint256 r;
    for (unsigned i = 0; i < 4; ++i) {
        const uint64_t m = i < limb ? ~0ULL : (i == limb ? keep : 0);
        r.w[i] = (x.w[i] & m) | (sign & ~m);
    }
    return r;
}

// ---------------------------------------------------------------- multiply

[[gnu::always_inline]] inline uint256 mul(const uint256& a, const uint256& b) noexcept {
    if (a.fits_u64() && b.fits_u64()) {
        const u128 p = static_cast<u128>(a.w[0]) * b.w[0];
        return {static_cast<uint64_t>(p), static_cast<uint64_t>(p >> 64), 0, 0};
    }
    // Column-wise schoolbook product truncated to 256 bits: six full and four low products.
    const u128 p00 = static_cast<u128>(a.w[0]) * b.w[0];
    const u128 p01 = static_cast<u128>(a.w[0]) * b.w[1];
    const u128 p10 = static_cast<u128>(a.w[1]) * b.w[0];
    const u128 p02 = static_cast<u128>(a.w[0]) * b.w[2];
    const u128 p11 = static_cast<u128>(a.w[1]) * b.w[1];
    const u128 p20 = static_cast<u128>(a.w[2]) * b.w[0];
    const auto lo = [](u128 x) { return static_cast<uint64_t>(x); };
    const auto hi = [](u128 x) { return static_cast<uint64_t>(x >> 64); };
    const u128 c1 = static_cast<u128>(hi(p00)) + lo(p01) + lo(p10);
    const u128 c2 = static_cast<u128>(hi(c1)) + hi(p01) + hi(p10) + lo(p02) + lo(p11) + lo(p20);
    const uint64_t r3 = hi(c2) + hi(p02) + hi(p11) + hi(p20) + a.w[0] * b.w[3] + a.w[1] * b.w[2] + a.w[2] * b.w[1] +
                        a.w[3] * b.w[0];
    return {lo(p00), lo(c1), lo(c2), r3};
}

// Full 256x256 -> 512-bit product, little-endian limbs.
inline void mul_wide(const uint256& a, const uint256& b, uint64_t out[8]) noexcept {
    for (int i = 0; i < 8; ++i) out[i] = 0;
    for (int i = 0; i < 4; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 4; ++j) {
            const u128 t = static_cast<u128>(a.w[i]) * b.w[j] + out[i + j] + carry;
            out[i + j] = static_cast<uint64_t>(t);
            carry = static_cast<uint64_t>(t >> 64);
        }
        out[i + 4] = carry;
    }
}

// ---------------------------------------------------------------- division

namespace detail {

// (hi:lo) / d with hi < d: a 64-bit quotient and remainder.
[[gnu::always_inline]] inline uint64_t div_2by1(uint64_t hi, uint64_t lo, uint64_t d, uint64_t& rem) noexcept {
#if defined(__x86_64__)
    uint64_t q, r;
    __asm__("divq %[d]" : "=a"(q), "=d"(r) : [d] "r"(d), "a"(lo), "d"(hi) : "cc");
    rem = r;
    return q;
#else
    const u128 n = (static_cast<u128>(hi) << 64) | lo;
    rem = static_cast<uint64_t>(n % d);
    return static_cast<uint64_t>(n / d);
#endif
}

// Reciprocal of a normalized divisor d (top bit set): floor((2^128 - 1) / d) - 2^64.
[[gnu::always_inline]] inline uint64_t reciprocal(uint64_t d) noexcept {
    uint64_t rem;
    return div_2by1(~d, ~0ULL, d, rem);
}

// (u1:u0) / d with u1 < d, for a normalized d and v = reciprocal(d): two multiplications
// instead of a hardware division (Moller-Granlund).
[[gnu::always_inline]] inline uint64_t div_2by1_recip(uint64_t u1, uint64_t u0, uint64_t d, uint64_t v,
                                                       uint64_t& rem) noexcept {
    u128 q = static_cast<u128>(v) * u1;
    q += (static_cast<u128>(u1) << 64) | u0;
    uint64_t q1 = static_cast<uint64_t>(q >> 64) + 1;
    const uint64_t q0 = static_cast<uint64_t>(q);
    uint64_t r = u0 - q1 * d;
    if (r > q0) {
        --q1;
        r += d;
    }
    if (r >= d) [[unlikely]] {
        ++q1;
        r -= d;
    }
    rem = r;
    return q1;
}

// Divides u[0..un) by the single limb whose normalized form is dn = d << shift, with
// v = reciprocal(dn). Writes un quotient limbs and returns the remainder.
[[gnu::always_inline]] inline uint64_t divrem_by_limb(uint64_t* q, const uint64_t* u, int un, uint64_t dn, uint64_t v,
                                                       unsigned shift) noexcept {
    uint64_t rem = shift != 0 ? u[un - 1] >> (64 - shift) : 0;
    for (int i = un - 1; i >= 0; --i) {
        uint64_t limb = u[i] << shift;
        if (shift != 0 && i > 0) limb |= u[i - 1] >> (64 - shift);
        q[i] = div_2by1_recip(rem, limb, dn, v, rem);
    }
    return rem >> shift;
}

// Knuth Algorithm D. Divides u[0..un) by v[0..vn) (vn >= 2, v[vn-1] != 0, un >= vn).
// Writes the quotient to q[0..un-vn] and the remainder to r[0..vn).
inline void knuth_d(uint64_t* q, uint64_t* r, const uint64_t* u, int un, const uint64_t* v, int vn) noexcept {
    uint64_t vnorm[4];
    uint64_t unorm[9];
    const int s = std::countl_zero(v[vn - 1]);
    // The loops below run two to eight times: keep them scalar (vectorized versions with
    // masked stores are far slower at these lengths).
    if (s != 0) {
#pragma clang loop vectorize(disable) interleave(disable)
        for (int i = vn - 1; i > 0; --i) vnorm[i] = (v[i] << s) | (v[i - 1] >> (64 - s));
        vnorm[0] = v[0] << s;
        unorm[un] = u[un - 1] >> (64 - s);
#pragma clang loop vectorize(disable) interleave(disable)
        for (int i = un - 1; i > 0; --i) unorm[i] = (u[i] << s) | (u[i - 1] >> (64 - s));
        unorm[0] = u[0] << s;
    } else {
#pragma clang loop vectorize(disable) interleave(disable)
        for (int i = 0; i < vn; ++i) vnorm[i] = v[i];
#pragma clang loop vectorize(disable) interleave(disable)
        for (int i = 0; i < un; ++i) unorm[i] = u[i];
        unorm[un] = 0;
    }

    const uint64_t vh = vnorm[vn - 1], vl = vnorm[vn - 2];
    // With several quotient digits to produce, one hardware division buys a reciprocal that
    // turns every digit estimate into two multiplications.
    const bool use_recip = un - vn >= 1;
    const uint64_t recip = use_recip ? reciprocal(vh) : 0;
    for (int j = un - vn; j >= 0; --j) {
        // Estimate the quotient digit from the top two dividend limbs.
        const uint64_t u2 = unorm[j + vn], u1 = unorm[j + vn - 1], u0 = unorm[j + vn - 2];
        uint64_t qhat, rhat;
        bool rhat_overflow = false;
        if (u2 >= vh) {
            qhat = ~0ULL;
            const u128 rr = static_cast<u128>(u1) + vh; // rhat = u2:u1 - qhat*vh with u2 == vh
            rhat = static_cast<uint64_t>(rr);
            rhat_overflow = (rr >> 64) != 0;
        } else if (use_recip) {
            qhat = div_2by1_recip(u2, u1, vh, recip, rhat);
        } else {
            qhat = div_2by1(u2, u1, vh, rhat);
        }
        while (!rhat_overflow) {
            const u128 lhs = static_cast<u128>(qhat) * vl;
            const u128 rhs = (static_cast<u128>(rhat) << 64) | u0;
            if (lhs <= rhs) break;
            --qhat;
            const u128 rr = static_cast<u128>(rhat) + vh;
            rhat = static_cast<uint64_t>(rr);
            rhat_overflow = (rr >> 64) != 0;
        }

        // Multiply and subtract qhat * v from the dividend window.
        uint64_t borrow = 0, carry = 0;
#pragma clang loop vectorize(disable) interleave(disable)
        for (int i = 0; i < vn; ++i) {
            const u128 p = static_cast<u128>(qhat) * vnorm[i] + carry;
            carry = static_cast<uint64_t>(p >> 64);
            const uint64_t plo = static_cast<uint64_t>(p);
            const uint64_t t = unorm[i + j];
            const uint64_t d1 = t - plo;
            const uint64_t b1 = t < plo;
            const uint64_t d2 = d1 - borrow;
            const uint64_t b2 = d1 < borrow;
            unorm[i + j] = d2;
            borrow = b1 | b2;
        }
        const uint64_t top = unorm[j + vn];
        const uint64_t d1 = top - carry;
        const uint64_t b1 = top < carry;
        const uint64_t d2 = d1 - borrow;
        const uint64_t b2 = d1 < borrow;
        unorm[j + vn] = d2;

        if (b1 | b2) [[unlikely]] {
            // The estimate was one too large: add the divisor back.
            --qhat;
            uint64_t c = 0;
#pragma clang loop vectorize(disable) interleave(disable)
            for (int i = 0; i < vn; ++i) {
                const u128 t = static_cast<u128>(unorm[i + j]) + vnorm[i] + c;
                unorm[i + j] = static_cast<uint64_t>(t);
                c = static_cast<uint64_t>(t >> 64);
            }
            unorm[j + vn] += c;
        }
        q[j] = qhat;
    }

    if (s != 0) {
#pragma clang loop vectorize(disable) interleave(disable)
        for (int i = 0; i < vn - 1; ++i) r[i] = (unorm[i] >> s) | (unorm[i + 1] << (64 - s));
        r[vn - 1] = unorm[vn - 1] >> s;
    } else {
#pragma clang loop vectorize(disable) interleave(disable)
        for (int i = 0; i < vn; ++i) r[i] = unorm[i];
    }
}

// General division of u[0..un) (un <= 8) by a nonzero 256-bit v. The caller zeroes q
// (un limbs); only the significant quotient limbs are written. r receives 4 limbs.
inline void divrem_limbs(uint64_t* q, uint64_t r[4], const uint64_t* u, int un, const uint256& v) noexcept {
    r[0] = r[1] = r[2] = r[3] = 0;
    int vn = 4;
    while (vn > 0 && v.w[vn - 1] == 0) --vn;
    while (un > 0 && u[un - 1] == 0) --un;
    if (un < vn) {
#pragma clang loop vectorize(disable) interleave(disable)
        for (int i = 0; i < un; ++i) r[i] = u[i];
        return;
    }
    if (vn == 1) {
        const uint64_t d = v.w[0];
        if (un <= 2) {
            // A top limb below the divisor contributes no quotient digit: skip its division.
            uint64_t rem = 0;
            int i = un - 1;
            if (u[i] < d) rem = u[i--];
            for (; i >= 0; --i) q[i] = div_2by1(rem, u[i], d, rem);
            r[0] = rem;
            return;
        }
        // Three or more dividend limbs: one hardware division for the reciprocal, then
        // multiplications.
        const unsigned shift = static_cast<unsigned>(std::countl_zero(d));
        const uint64_t dn = d << shift;
        r[0] = divrem_by_limb(q, u, un, dn, reciprocal(dn), shift);
        return;
    }
    knuth_d(q, r, u, un, v.w, vn);
}

} // namespace detail

struct DivResult {
    uint256 quot;
    uint256 rem;
};

// Unsigned division; the caller guarantees b != 0.
inline DivResult udivrem(const uint256& a, const uint256& b) noexcept {
    DivResult out; // zero-initialized: divrem_limbs writes only the significant limbs
    if (a.fits_u64() && b.fits_u64()) {
        out.quot.w[0] = a.w[0] / b.w[0];
        out.rem.w[0] = a.w[0] % b.w[0];
        return out;
    }
    detail::divrem_limbs(out.quot.w, out.rem.w, a.w, 4, b);
    return out;
}

// A non-zero 64-bit divisor prepared for repeated use: normalized form, reciprocal, shift.
struct LimbDivisor {
    uint64_t dn;
    uint64_t recip;
    uint64_t shift;
    static LimbDivisor make(uint64_t d) noexcept {
        const unsigned s = static_cast<unsigned>(std::countl_zero(d));
        return {d << s, detail::reciprocal(d << s), s};
    }
};

// a / d for a prepared divisor: no hardware division.
[[gnu::always_inline]] inline uint256 div_limb(const uint256& a, uint64_t dn, uint64_t recip, unsigned shift) noexcept {
    uint256 q;
    int un = 4;
    while (un > 0 && a.w[un - 1] == 0) --un;
    if (un == 0) return q;
    (void)detail::divrem_by_limb(q.w, a.w, un, dn, recip, shift);
    return q;
}

[[gnu::always_inline]] inline uint256 div(const uint256& a, const uint256& b) noexcept {
    if (b.is_zero()) [[unlikely]] return {};
    if (a.fits_u64() && b.fits_u64()) return {a.w[0] / b.w[0]};
    return udivrem(a, b).quot;
}

[[gnu::always_inline]] inline uint256 mod(const uint256& a, const uint256& b) noexcept {
    if (b.is_zero()) [[unlikely]] return {};
    if (a.fits_u64() && b.fits_u64()) return {a.w[0] % b.w[0]};
    return udivrem(a, b).rem;
}

// Conditional two's-complement negation: negates when mask is all ones, identity when zero.
[[gnu::always_inline]] inline uint256 cond_neg(const uint256& a, uint64_t mask) noexcept {
    const uint256 x{a.w[0] ^ mask, a.w[1] ^ mask, a.w[2] ^ mask, a.w[3] ^ mask};
    return add(x, uint256{mask & 1});
}

inline uint256 sdiv(const uint256& a, const uint256& b) noexcept {
    if (b.is_zero()) [[unlikely]] return {};
    const uint64_t sa = static_cast<uint64_t>(static_cast<int64_t>(a.w[3]) >> 63);
    const uint64_t sb = static_cast<uint64_t>(static_cast<int64_t>(b.w[3]) >> 63);
    const uint256 ua = cond_neg(a, sa), ub = cond_neg(b, sb);
    if (ua.fits_u64() && ub.fits_u64()) return cond_neg(uint256{ua.w[0] / ub.w[0]}, sa ^ sb);
    return cond_neg(udivrem(ua, ub).quot, sa ^ sb); // MIN / -1 wraps back to MIN
}

inline uint256 smod(const uint256& a, const uint256& b) noexcept {
    if (b.is_zero()) [[unlikely]] return {};
    const uint64_t sa = static_cast<uint64_t>(static_cast<int64_t>(a.w[3]) >> 63);
    const uint64_t sb = static_cast<uint64_t>(static_cast<int64_t>(b.w[3]) >> 63);
    const uint256 ua = cond_neg(a, sa), ub = cond_neg(b, sb);
    if (ua.fits_u64() && ub.fits_u64()) return cond_neg(uint256{ua.w[0] % ub.w[0]}, sa);
    return cond_neg(udivrem(ua, ub).rem, sa); // the result takes the dividend's sign
}

// (a + b) mod m over the exact 257-bit sum; 0 when m == 0.
inline uint256 addmod(const uint256& a, const uint256& b, const uint256& m) noexcept {
    if (m.is_zero()) [[unlikely]] return {};
    uint64_t carry;
    const uint256 s = add_carry(a, b, carry);
    if (carry == 0) {
        if (lt(s, m)) return s;
        if (s.fits_u64() && m.fits_u64()) return {s.w[0] % m.w[0]};
        return udivrem(s, m).rem;
    }
    const uint64_t u[5] = {s.w[0], s.w[1], s.w[2], s.w[3], 1};
    uint64_t q[5];
    uint256 r;
    detail::divrem_limbs(q, r.w, u, 5, m);
    return r;
}

// (a * b) mod m over the exact 512-bit product; 0 when m == 0.
inline uint256 mulmod(const uint256& a, const uint256& b, const uint256& m) noexcept {
    if (m.is_zero()) [[unlikely]] return {};
    if (a.fits_u64() && b.fits_u64() && m.fits_u64()) {
        return {static_cast<uint64_t>(static_cast<u128>(a.w[0]) * b.w[0] % m.w[0])};
    }
    uint64_t p[8];
    mul_wide(a, b, p);
    uint64_t q[8];
    uint256 r;
    detail::divrem_limbs(q, r.w, p, 8, m);
    return r;
}

// base ** exponent mod 2^256 by square-and-multiply.
inline uint256 exp(uint256 base, const uint256& exponent) noexcept {
    uint256 result{1};
    if (exponent.is_zero()) return result;
    const unsigned bits = 256 - clz(exponent);
    if (base == uint256{2}) {
        if (!exponent.fits_u64() || exponent.w[0] >= 256) return {};
        return shl_small(uint256{1}, static_cast<unsigned>(exponent.w[0]));
    }
    for (unsigned i = 0; i < bits; ++i) {
        if ((exponent.w[i / 64] >> (i % 64)) & 1) result = mul(result, base);
        if (i + 1 < bits) base = mul(base, base);
    }
    return result;
}

} // namespace guillotine
