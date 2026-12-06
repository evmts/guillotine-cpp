// 0x05 MODEXP: EIP-198 (Byzantium), EIP-2565 (Berlin), EIP-7883 + EIP-7823 (Osaka). Arithmetic via GMP.
#include <cstring>

#include <gmp.h>

#include "precompiles/precompiles_internal.hpp"

namespace guillotine::precompiles::detail {
namespace {

using u128 = unsigned __int128;

inline uint64_t clamp64(u128 x) noexcept { return x > UINT64_MAX ? UINT64_MAX : static_cast<uint64_t>(x); }

// Reads a 32-byte big-endian length at `off` (zero-padded past the input), saturating at UINT64_MAX.
uint64_t read_len(Bytes in, size_t off) noexcept {
    uint8_t w[32] = {};
    if (off < in.size()) std::memcpy(w, in.data() + off, in.size() - off < 32 ? in.size() - off : 32);
    for (int i = 0; i < 24; ++i)
        if (w[i]) return UINT64_MAX;
    uint64_t v = 0;
    for (int i = 24; i < 32; ++i) v = v << 8 | w[i];
    return v;
}

// Copies `len` bytes starting at input offset `off` into `dst`, zero-filling past the end of the input.
void read_padded(Bytes in, uint64_t off, uint8_t* dst, size_t len) noexcept {
    std::memset(dst, 0, len);
    if (off >= in.size()) return;
    const size_t avail = in.size() - static_cast<size_t>(off);
    std::memcpy(dst, in.data() + off, avail < len ? avail : len);
}

// Bit length of a 32-byte big-endian value.
unsigned bit_length32(const uint8_t h[32]) noexcept {
    for (int i = 0; i < 32; ++i)
        if (h[i]) return static_cast<unsigned>((31 - i) * 8 + (32 - __builtin_clz(static_cast<unsigned>(h[i]))));
    return 0;
}

// Imports the bytes of the `len`-byte field at input offset `off` that are present in the input as a
// big-endian integer. Returns how many trailing bytes were missing: the field's value is z * 2^(8 * missing).
uint64_t import_present(mpz_t z, Bytes in, uint64_t off, uint64_t len) noexcept {
    if (len == 0 || off >= in.size()) {
        mpz_set_ui(z, 0);
        return len;
    }
    const size_t avail = in.size() - static_cast<size_t>(off);
    const size_t present = len < avail ? static_cast<size_t>(len) : avail;
    mpz_import(z, present, 1, 1, 1, 0, in.data() + off);
    return len - present;
}

struct Mpz {
    mpz_t base, exp, mod, res;
    Mpz() noexcept {
        mpz_init(base);
        mpz_init(exp);
        mpz_init(mod);
        mpz_init(res);
    }
    ~Mpz() {
        mpz_clear(base);
        mpz_clear(exp);
        mpz_clear(mod);
        mpz_clear(res);
    }
};

} // namespace

uint64_t modexp_gas(bool berlin, bool osaka, uint64_t base_len, uint64_t exp_len, uint64_t mod_len,
                    const uint8_t exp_head[32]) noexcept {
    const u128 max_len = base_len > mod_len ? base_len : mod_len;
    const unsigned head_bits = bit_length32(exp_head);
    const u128 head_part = head_bits > 0 ? head_bits - 1 : 0;
    // EELS: exponent lengths of at most 32 bytes contribute only the head's bit length.
    const u128 per_byte = osaka ? 16 : 8;
    const u128 iters_raw = exp_len <= 32 ? head_part : per_byte * (exp_len - 32) + head_part;
    const u128 iters = iters_raw < 1 ? 1 : iters_raw;

    u128 complexity;
    if (osaka) {
        const u128 words = (max_len + 7) / 8;
        complexity = max_len <= 32 ? 16 : 2 * words * words;
    } else if (berlin) {
        const u128 words = (max_len + 7) / 8;
        complexity = words * words;
    } else if (max_len <= 64) {
        complexity = max_len * max_len;
    } else if (max_len <= 1024) {
        complexity = max_len * max_len / 4 + 96 * max_len - 3072;
    } else {
        complexity = max_len * max_len / 16 + 480 * max_len - 199680;
    }
    // An exponent length that saturated (>= 2^64 - 1 bytes) costs more than any 64-bit gas limit.
    if (exp_len == UINT64_MAX && complexity != 0) return UINT64_MAX;
    // complexity < 2^130 and iters < 2^69 in the worst case: reject products that leave 128 bits.
    if (complexity != 0 && iters > static_cast<u128>(-1) / complexity) return UINT64_MAX;
    const u128 product = complexity * iters;
    if (osaka) return clamp64(product < 500 ? 500 : product);
    if (berlin) {
        const u128 g = product / 3;
        return clamp64(g < 200 ? 200 : g);
    }
    return clamp64(product / 20);
}

bool run_modexp(bool berlin, bool osaka, Bytes in, uint64_t gas_limit, uint64_t& gas_cost, Out& out) noexcept {
    const uint64_t base_len = read_len(in, 0);
    const uint64_t exp_len = read_len(in, 32);
    const uint64_t mod_len = read_len(in, 64);
    if (osaka && (base_len > 1024 || exp_len > 1024 || mod_len > 1024)) return false; // EIP-7823

    // Saturated offsets are past any real input, so they read as zero.
    const uint64_t exp_start = base_len > UINT64_MAX - 96 ? UINT64_MAX : 96 + base_len;
    uint8_t head[32] = {};
    const size_t head_len = exp_len < 32 ? static_cast<size_t>(exp_len) : 32;
    read_padded(in, exp_start, head + (32 - head_len), head_len);

    const uint64_t cost = modexp_gas(berlin, osaka, base_len, exp_len, mod_len, head);
    // UINT64_MAX means the true cost overflowed 64 bits: no gas limit can pay it.
    if (cost == UINT64_MAX || gas_limit < cost) return false;
    gas_cost = cost;

    if (mod_len == 0) return true; // covers base_len == 0 && mod_len == 0 as well
    const uint64_t mod_start = exp_len > UINT64_MAX - exp_start ? UINT64_MAX : exp_start + exp_len;

    thread_local Mpz z;
    // The modulus is materialized in full: its length is the output length, which is allocated anyway.
    const uint64_t mod_missing = import_present(z.mod, in, mod_start, mod_len);
    if (mod_missing && mpz_sgn(z.mod) != 0) mpz_mul_2exp(z.mod, z.mod, mod_missing * 8);
    out.assign(static_cast<size_t>(mod_len), 0);
    if (mpz_sgn(z.mod) == 0 || mpz_cmp_ui(z.mod, 1) == 0) return true; // result is 0

    // The modulus follows the base and exponent, so a non-zero modulus means both are fully present in
    // the input: only the modulus can carry implicit zero padding.
    import_present(z.exp, in, exp_start, exp_len);
    if (mpz_sgn(z.exp) == 0) {
        out.back() = 1; // x^0 = 1 (including 0^0), and modulus > 1
        return true;
    }
    import_present(z.base, in, 96, base_len);
    if (mpz_sgn(z.base) == 0) return true; // 0^e = 0 for e > 0
    mpz_powm(z.res, z.base, z.exp, z.mod);
    if (mpz_sgn(z.res) != 0) {
        const size_t bytes = (mpz_sizeinbase(z.res, 2) + 7) / 8;
        size_t written = 0;
        mpz_export(out.data() + (static_cast<size_t>(mod_len) - bytes), &written, 1, 1, 1, 0, z.res);
    }
    return true;
}

} // namespace guillotine::precompiles::detail
