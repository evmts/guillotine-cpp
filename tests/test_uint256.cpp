// uint256 arithmetic, checked differentially against GMP on random and edge-case operands.
#include <gmp.h>

#include "base/uint256.hpp"
#include "test_util.hpp"

using namespace guillotine;

namespace {

struct Rng {
    uint64_t s = 0x9E3779B97F4A7C15ULL;
    uint64_t next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    // Operands biased toward interesting shapes: small, sparse, all-ones, single limbs.
    uint256 word() {
        uint256 v{next(), next(), next(), next()};
        switch (next() % 8) {
        case 0: v.w[1] = v.w[2] = v.w[3] = 0; break;
        case 1: v.w[2] = v.w[3] = 0; break;
        case 2: v.w[3] = 0; break;
        case 3: v = uint256{~0ULL, ~0ULL, ~0ULL, ~0ULL}; break;
        case 4: v = uint256{next() % 4, 0, 0, next() % 2 ? 0x8000000000000000ULL : 0}; break;
        case 5: v.w[0] = 0; v.w[1] = 0; break;
        default: break;
        }
        return v;
    }
};

struct Mpz {
    mpz_t v;
    Mpz() { mpz_init(v); }
    explicit Mpz(const uint256& x) {
        mpz_init(v);
        mpz_import(v, 4, -1, 8, 0, 0, x.w);
    }
    ~Mpz() { mpz_clear(v); }
    Mpz(const Mpz&) = delete;
    uint256 low() const {
        Mpz m;
        Mpz mod;
        mpz_ui_pow_ui(mod.v, 2, 256);
        mpz_mod(m.v, v, mod.v);
        uint256 out;
        size_t count = 0;
        uint64_t limbs[5] = {};
        mpz_export(limbs, &count, -1, 8, 0, 0, m.v);
        for (int i = 0; i < 4; ++i) out.w[i] = limbs[i];
        return out;
    }
};

// Two's-complement value of x as a signed GMP integer.
void to_signed(mpz_t out, const uint256& x) {
    mpz_import(out, 4, -1, 8, 0, 0, x.w);
    if (x.negative()) {
        mpz_t m;
        mpz_init(m);
        mpz_ui_pow_ui(m, 2, 256);
        mpz_sub(out, out, m);
        mpz_clear(m);
    }
}

} // namespace

TEST_CASE(uint256_add_sub_mul_match_gmp) {
    Rng rng;
    for (int i = 0; i < 20000; ++i) {
        const uint256 a = rng.word(), b = rng.word();
        Mpz ma(a), mb(b), r;
        mpz_add(r.v, ma.v, mb.v);
        CHECK(add(a, b) == r.low());
        mpz_sub(r.v, ma.v, mb.v);
        CHECK(sub(a, b) == r.low());
        mpz_mul(r.v, ma.v, mb.v);
        CHECK(mul(a, b) == r.low());
        CHECK_EQ(lt(a, b), mpz_cmp(ma.v, mb.v) < 0);
        CHECK_EQ(gt(a, b), mpz_cmp(ma.v, mb.v) > 0);
        Mpz sa, sb;
        to_signed(sa.v, a);
        to_signed(sb.v, b);
        CHECK_EQ(slt(a, b), mpz_cmp(sa.v, sb.v) < 0);
        CHECK_EQ(sgt(a, b), mpz_cmp(sa.v, sb.v) > 0);
    }
}

TEST_CASE(uint256_div_mod_match_gmp) {
    Rng rng;
    for (int i = 0; i < 40000; ++i) {
        const uint256 a = rng.word(), b = rng.word();
        if (b.is_zero()) {
            CHECK(div(a, b).is_zero());
            CHECK(mod(a, b).is_zero());
            CHECK(sdiv(a, b).is_zero());
            CHECK(smod(a, b).is_zero());
            continue;
        }
        Mpz ma(a), mb(b), q, r;
        mpz_tdiv_qr(q.v, r.v, ma.v, mb.v);
        CHECK(div(a, b) == q.low());
        CHECK(mod(a, b) == r.low());

        Mpz sa, sb;
        to_signed(sa.v, a);
        to_signed(sb.v, b);
        mpz_tdiv_qr(q.v, r.v, sa.v, sb.v); // truncation toward zero, remainder takes the dividend's sign
        CHECK(sdiv(a, b) == q.low());
        CHECK(smod(a, b) == r.low());
    }
}

TEST_CASE(uint256_prepared_limb_division_matches_gmp) {
    Rng rng;
    for (int i = 0; i < 40000; ++i) {
        const uint256 a = rng.word();
        uint64_t d = rng.next();
        if (i % 3 == 0) d >>= rng.next() % 64; // small and unnormalized divisors
        if (d == 0) d = 1;
        const LimbDivisor prepared = LimbDivisor::make(d);
        Mpz ma(a), md(uint256{d}), q;
        mpz_tdiv_q(q.v, ma.v, md.v);
        CHECK(div_limb(a, prepared.dn, prepared.recip, static_cast<unsigned>(prepared.shift)) == q.low());
    }
}

TEST_CASE(uint256_addmod_mulmod_match_gmp) {
    Rng rng;
    for (int i = 0; i < 40000; ++i) {
        const uint256 a = rng.word(), b = rng.word(), m = rng.word();
        if (m.is_zero()) {
            CHECK(addmod(a, b, m).is_zero());
            CHECK(mulmod(a, b, m).is_zero());
            continue;
        }
        Mpz ma(a), mb(b), mm(m), r;
        mpz_add(r.v, ma.v, mb.v);
        mpz_mod(r.v, r.v, mm.v);
        CHECK(addmod(a, b, m) == r.low());
        mpz_mul(r.v, ma.v, mb.v);
        mpz_mod(r.v, r.v, mm.v);
        CHECK(mulmod(a, b, m) == r.low());
    }
}

TEST_CASE(uint256_exp_matches_gmp) {
    Rng rng;
    Mpz modulus;
    mpz_ui_pow_ui(modulus.v, 2, 256);
    for (int i = 0; i < 3000; ++i) {
        uint256 a = rng.word();
        uint256 e = rng.word();
        if (i % 3 == 0) e = uint256{rng.next() % 300};
        if (i % 7 == 0) a = uint256{2};
        Mpz ma(a), me(e), r;
        mpz_powm(r.v, ma.v, me.v, modulus.v);
        CHECK(exp(a, e) == r.low());
    }
}

TEST_CASE(uint256_shifts_match_gmp) {
    Rng rng;
    for (int i = 0; i < 20000; ++i) {
        const uint256 a = rng.word();
        const uint64_t s = rng.next() % 300;
        Mpz ma(a), r;
        mpz_mul_2exp(r.v, ma.v, s);
        CHECK(shl(uint256{s}, a) == r.low());
        mpz_fdiv_q_2exp(r.v, ma.v, s);
        CHECK(shr(uint256{s}, a) == r.low());
        Mpz sa;
        to_signed(sa.v, a);
        mpz_fdiv_q_2exp(r.v, sa.v, s); // floor division: arithmetic shift
        CHECK(sar(uint256{s}, a) == r.low());
        // A shift amount wider than 64 bits behaves like any shift >= 256.
        CHECK(shl(uint256{s, 1, 0, 0}, a).is_zero());
        CHECK(shr(uint256{s, 0, 0, 1}, a).is_zero());
    }
}

TEST_CASE(uint256_signextend_byte_clz) {
    Rng rng;
    for (int i = 0; i < 20000; ++i) {
        const uint256 x = rng.word();
        const uint64_t b = rng.next() % 40;
        // Reference SIGNEXTEND: sign bit of byte b propagated upward.
        uint256 want = x;
        if (b < 31) {
            const unsigned bit = static_cast<unsigned>(b) * 8 + 7;
            const bool neg = (x.w[bit / 64] >> (bit % 64)) & 1;
            for (unsigned k = bit + 1; k < 256; ++k) {
                if (neg) want.w[k / 64] |= 1ULL << (k % 64);
                else want.w[k / 64] &= ~(1ULL << (k % 64));
            }
        }
        CHECK(signextend(uint256{b}, x) == want);

        uint8_t be[32];
        x.to_be(be);
        CHECK(uint256::from_be(be) == x);
        const uint64_t idx = rng.next() % 40;
        CHECK(byte_at(uint256{idx}, x) == uint256{static_cast<uint64_t>(idx < 32 ? be[idx] : 0)});

        unsigned lz = 0;
        while (lz < 256 && !((x.w[(255 - lz) / 64] >> ((255 - lz) % 64)) & 1)) ++lz;
        CHECK_EQ(clz(x), lz);
    }
    const uint256 min{0, 0, 0, 0x8000000000000000ULL};
    const uint256 minus_one{~0ULL, ~0ULL, ~0ULL, ~0ULL};
    CHECK(sdiv(min, minus_one) == min); // the one overflowing signed division wraps
    CHECK(smod(min, minus_one).is_zero());
    CHECK(slt(minus_one, uint256{0}));
    CHECK(sgt(uint256{0}, minus_one));
}
