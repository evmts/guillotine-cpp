// Precompile dispatch, fork gating, and fixed gas schedules.
#include "precompiles/precompiles.hpp"

#include <cstring>

#include "precompiles/precompiles_internal.hpp"

namespace guillotine::precompiles {
namespace {

using namespace detail;

constexpr Result kFail{false, 0};

// Address index: 1..17 for 0x01..0x11, 0x100 for P256VERIFY, 0 for anything else.
inline unsigned address_index(const uint8_t a[20]) noexcept {
    for (int i = 0; i < 18; ++i)
        if (a[i] != 0) return 0;
    return static_cast<unsigned>(a[18]) << 8 | a[19];
}

bool active(Fork fork, unsigned idx) noexcept {
    switch (idx) {
    case 0x01: case 0x02: case 0x03: case 0x04: return true;
    case 0x05: case 0x06: case 0x07: case 0x08: return fork >= Fork::Byzantium;
    case 0x09: return fork >= Fork::Istanbul;
    case 0x0a: return fork >= Fork::Cancun;
    case 0x0b: case 0x0c: case 0x0d: case 0x0e: case 0x0f: case 0x10: case 0x11: return fork >= Fork::Prague;
    case 0x100: return fork >= Fork::Osaka;
    default: return false;
    }
}

inline uint64_t sat_add(uint64_t a, uint64_t b) noexcept {
    uint64_t r;
    return __builtin_add_overflow(a, b, &r) ? UINT64_MAX : r;
}
inline uint64_t sat_mul(uint64_t a, uint64_t b) noexcept {
    uint64_t r;
    return __builtin_mul_overflow(a, b, &r) ? UINT64_MAX : r;
}
// base + per_word * ceil(len / 32), saturating.
inline uint64_t word_gas(uint64_t base, uint64_t per_word, size_t len) noexcept {
    const uint64_t words = static_cast<uint64_t>(len / 32) + (len % 32 != 0);
    return sat_add(base, sat_mul(per_word, words));
}

// EIP-2537 MSM discount tables (thousandths), k = 1..128; k > 128 uses the last entry.
constexpr uint16_t kG1Discount[128] = {
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665, 661, 658, 654,
    651, 648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604,
    603, 601, 599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576, 575, 574,
    573, 572, 570, 569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551,
    550, 549, 548, 547, 547, 546, 545, 544, 543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532,
    532, 531, 530, 529, 528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519};
constexpr uint16_t kG2Discount[128] = {
    1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717, 711, 704, 699, 693, 688, 683,
    679, 674, 670, 666, 663, 659, 655, 652, 649, 646, 643, 640, 637, 634, 632, 629, 627, 624, 622, 620, 618, 615,
    613, 611, 609, 607, 606, 604, 602, 600, 598, 597, 595, 593, 592, 590, 589, 587, 586, 584, 583, 582, 580, 579,
    578, 576, 575, 574, 573, 571, 570, 569, 568, 567, 566, 565, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554,
    553, 552, 552, 551, 550, 549, 548, 547, 546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536,
    535, 535, 534, 533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524};

inline uint64_t msm_gas(uint64_t k, uint64_t mul_cost, const uint16_t (&table)[128]) noexcept {
    const uint64_t discount = table[(k > 128 ? 128 : k) - 1];
    const unsigned __int128 g = static_cast<unsigned __int128>(k) * mul_cost * discount / 1000;
    return g > UINT64_MAX ? UINT64_MAX : static_cast<uint64_t>(g);
}

// Charges a fixed `cost`, then runs `fn`; out-of-gas and invalid input both fail.
template <class Fn>
inline Result charged(uint64_t cost, uint64_t gas_limit, Fn&& fn) noexcept {
    if (gas_limit < cost) return kFail;
    if (!fn()) return kFail;
    return {true, cost};
}

Result run_blake2f(Bytes in, uint64_t gas_limit, Out& out) noexcept {
    if (in.size() != 213) return kFail;
    const uint8_t* p = in.data();
    const uint32_t rounds = static_cast<uint32_t>(p[0]) << 24 | static_cast<uint32_t>(p[1]) << 16 |
                            static_cast<uint32_t>(p[2]) << 8 | p[3];
    if (gas_limit < rounds) return kFail;
    const uint8_t f = p[212];
    if (f > 1) return kFail;
    uint64_t h[8], m[16], t[2];
    std::memcpy(h, p + 4, 64); // little-endian host (x86_64 / arm64)
    std::memcpy(m, p + 68, 128);
    std::memcpy(t, p + 196, 16);
    blake2b_compress(rounds, h, m, t, f == 1);
    out.resize(64);
    std::memcpy(out.data(), h, 64);
    return {true, rounds};
}

Result dispatch(Fork fork, unsigned idx, std::span<const uint8_t> input, uint64_t gas_limit,
                std::vector<uint8_t>& output) noexcept {
    const bool istanbul = fork >= Fork::Istanbul;
    const size_t n = input.size();

    switch (idx) {
    case 0x01: // ECRECOVER
        if (gas_limit < 3000) return kFail;
        run_ecrecover(input, output);
        return {true, 3000};

    case 0x02: { // SHA256
        const uint64_t cost = word_gas(60, 12, n);
        if (gas_limit < cost) return kFail;
        output.resize(32);
        sha256(input.data(), n, output.data());
        return {true, cost};
    }
    case 0x03: { // RIPEMD160
        const uint64_t cost = word_gas(600, 120, n);
        if (gas_limit < cost) return kFail;
        output.assign(32, 0);
        ripemd160(input.data(), n, output.data() + 12);
        return {true, cost};
    }
    case 0x04: { // IDENTITY
        const uint64_t cost = word_gas(15, 3, n);
        if (gas_limit < cost) return kFail;
        output.assign(input.begin(), input.end());
        return {true, cost};
    }
    case 0x05: { // MODEXP
        uint64_t cost = 0;
        if (!run_modexp(fork >= Fork::Berlin, fork >= Fork::Osaka, input, gas_limit, cost, output)) return kFail;
        return {true, cost};
    }
    case 0x06:
        return charged(istanbul ? 150 : 500, gas_limit, [&] { return run_bn254_add(input, output); });
    case 0x07:
        return charged(istanbul ? 6000 : 40000, gas_limit, [&] { return run_bn254_mul(input, output); });
    case 0x08: {
        if (n % 192 != 0) return kFail;
        const uint64_t k = n / 192;
        const uint64_t cost = istanbul ? sat_add(45000, sat_mul(34000, k)) : sat_add(100000, sat_mul(80000, k));
        return charged(cost, gas_limit, [&] { return run_bn254_pairing(input, output); });
    }
    case 0x09:
        return run_blake2f(input, gas_limit, output);
    case 0x0a:
        if (n != 192) return kFail;
        return charged(50000, gas_limit, [&] { return run_point_evaluation(input, output); });
    case 0x0b:
        if (n != 256) return kFail;
        return charged(375, gas_limit, [&] { return run_bls_g1_add(input, output); });
    case 0x0c:
        if (n == 0 || n % 160 != 0) return kFail;
        return charged(msm_gas(n / 160, 12000, kG1Discount), gas_limit,
                       [&] { return run_bls_g1_msm(input, output); });
    case 0x0d:
        if (n != 512) return kFail;
        return charged(600, gas_limit, [&] { return run_bls_g2_add(input, output); });
    case 0x0e:
        if (n == 0 || n % 288 != 0) return kFail;
        return charged(msm_gas(n / 288, 22500, kG2Discount), gas_limit,
                       [&] { return run_bls_g2_msm(input, output); });
    case 0x0f: {
        if (n == 0 || n % 384 != 0) return kFail;
        const uint64_t cost = sat_add(37700, sat_mul(32600, n / 384));
        return charged(cost, gas_limit, [&] { return run_bls_pairing(input, output); });
    }
    case 0x10:
        if (n != 64) return kFail;
        return charged(5500, gas_limit, [&] { return run_bls_map_fp_to_g1(input, output); });
    case 0x11:
        if (n != 128) return kFail;
        return charged(23800, gas_limit, [&] { return run_bls_map_fp2_to_g2(input, output); });
    case 0x100:
        if (gas_limit < 6900) return kFail;
        run_p256verify(input, output);
        return {true, 6900};
    default:
        return kFail;
    }
}

} // namespace

bool is_precompile(Fork fork, const uint8_t addr[20]) noexcept { return active(fork, address_index(addr)); }

Result execute(Fork fork, const uint8_t addr[20], std::span<const uint8_t> input, uint64_t gas_limit,
               std::vector<uint8_t>& output) {
    output.clear();
    const unsigned idx = address_index(addr);
    if (!active(fork, idx)) return kFail;
    const Result r = dispatch(fork, idx, input, gas_limit, output);
    if (!r.ok) output.clear();
    return r;
}

} // namespace guillotine::precompiles
