// Precompile known-answer tests: EIP vectors, EEST vector files, gas schedules per fork, fork gating,
// out-of-gas, and malformed input. The kVectors table near the end is generated from the EEST v21 vector
// JSON files (prague/eip2537 vectors, osaka/eip7951 secp256r1_test.json, osaka/eip7883 vectors.json,
// cancun/eip4844 go_kzg_4844_verify_kzg_proof.json).
#include <cstring>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <vector>

#include "precompiles/precompiles.hpp"
#include "test_util.hpp"

using guillotine::Fork;
namespace pc = guillotine::precompiles;

namespace {

struct Addr {
    uint8_t b[20] = {};
    explicit Addr(unsigned idx) {
        b[18] = static_cast<uint8_t>(idx >> 8);
        b[19] = static_cast<uint8_t>(idx);
    }
};

struct Run {
    bool ok;
    uint64_t gas;
    std::string out; // hex
};

Run run(Fork fork, unsigned idx, const std::vector<uint8_t>& in, uint64_t gas_limit = 100'000'000) {
    std::vector<uint8_t> out{0xde, 0xad}; // execute must clear stale contents
    const Addr a(idx);
    const pc::Result r = pc::execute(fork, a.b, in, gas_limit, out);
    return {r.ok, r.gas_cost, gtest::hex(out)};
}
Run run(Fork fork, unsigned idx, std::string_view hex_in, uint64_t gas_limit = 100'000'000) {
    return run(fork, idx, gtest::unhex(hex_in), gas_limit);
}

std::string zeros(size_t bytes) { return std::string(bytes * 2, '0'); }
std::string word(uint64_t v) {
    char buf[17];
    std::snprintf(buf, sizeof buf, "%016llx", static_cast<unsigned long long>(v));
    return zeros(24) + buf;
}

constexpr Fork kAllForks[] = {Fork::Frontier, Fork::Homestead, Fork::TangerineWhistle, Fork::SpuriousDragon,
                              Fork::Byzantium, Fork::Constantinople, Fork::Petersburg, Fork::Istanbul,
                              Fork::Berlin, Fork::London, Fork::Paris, Fork::Shanghai,
                              Fork::Cancun, Fork::Prague, Fork::Osaka};

} // namespace

// ---------------------------------------------------------------- fork gating

TEST_CASE(precompile_fork_gating) {
    auto active = [](Fork f, unsigned idx) {
        const Addr a(idx);
        return pc::is_precompile(f, a.b);
    };
    for (Fork f : kAllForks) {
        for (unsigned i = 1; i <= 4; ++i) CHECK(active(f, i));
        for (unsigned i = 5; i <= 8; ++i) CHECK_EQ(active(f, i), f >= Fork::Byzantium);
        CHECK_EQ(active(f, 9), f >= Fork::Istanbul);
        CHECK_EQ(active(f, 0x0a), f >= Fork::Cancun);
        for (unsigned i = 0x0b; i <= 0x11; ++i) CHECK_EQ(active(f, i), f >= Fork::Prague);
        CHECK_EQ(active(f, 0x100), f >= Fork::Osaka);
        CHECK(!active(f, 0));
        CHECK(!active(f, 0x12));
        CHECK(!active(f, 0x101));
        CHECK(!active(f, 0x0200));
    }
    // A non-zero high byte is never a precompile.
    uint8_t a[20] = {};
    a[0] = 1;
    a[19] = 1;
    CHECK(!pc::is_precompile(Fork::Osaka, a));
    // Inactive precompiles fail through execute as well.
    CHECK(!run(Fork::Homestead, 5, "").ok);
    CHECK(!run(Fork::Prague, 0x100, "").ok);
}

// ---------------------------------------------------------------- 0x01 ECRECOVER

TEST_CASE(precompile_ecrecover) {
    const std::string hash = "18c547e4f7b0f325ad1e56f57e26c745b09a3e503d86e00e5255ff7f715d3d1c";
    const std::string r = "73b1693892219d736caba55bdb67216e485557ea6b6af75f37096c9aa6a5a75f";
    const std::string s = "eeb940b1d03b21e36b0e47e79769f095fe2ab855bd91e3a38756b7d75a9c4549";
    const std::string v28 = word(28);
    Run x = run(Fork::Frontier, 1, hash + v28 + r + s);
    CHECK(x.ok);
    CHECK_EQ(x.gas, 3000u);
    CHECK_EQ(x.out, "000000000000000000000000a94f5374fce5edbc8e2a8697c15331677e6ebf0b");
    // Trailing bytes beyond 128 are ignored.
    CHECK_EQ(run(Fork::Osaka, 1, hash + v28 + r + s + "ffff").out, x.out);
    // Wrong v recovers a different key; v outside {27, 28} returns empty output but still succeeds.
    Run v27 = run(Fork::Osaka, 1, hash + word(27) + r + s);
    CHECK(v27.ok);
    CHECK(v27.out != x.out);
    for (uint64_t bad_v : {0ull, 1ull, 26ull, 29ull}) {
        Run b = run(Fork::Osaka, 1, hash + word(bad_v) + r + s);
        CHECK(b.ok);
        CHECK_EQ(b.gas, 3000u);
        CHECK(b.out.empty());
    }
    // v with a non-zero high byte.
    CHECK(run(Fork::Osaka, 1, hash + "01" + v28.substr(2) + r + s).out.empty());
    // r = 0, s = 0, s = n, r = n are invalid; high s (n - 1) is accepted by the precompile (no EIP-2 rule).
    const std::string n = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    CHECK(run(Fork::Osaka, 1, hash + v28 + zeros(32) + s).out.empty());
    CHECK(run(Fork::Osaka, 1, hash + v28 + r + zeros(32)).out.empty());
    CHECK(run(Fork::Osaka, 1, hash + v28 + n + s).out.empty());
    CHECK(run(Fork::Osaka, 1, hash + v28 + r + n).out.empty());
    // Empty and short inputs are zero-padded: v = 0 there, so output is empty.
    Run e = run(Fork::Osaka, 1, "");
    CHECK(e.ok);
    CHECK(e.out.empty());
    CHECK(run(Fork::Osaka, 1, hash + v28 + r).out.empty());
    // Out of gas.
    CHECK(!run(Fork::Osaka, 1, hash + v28 + r + s, 2999).ok);
    CHECK(run(Fork::Osaka, 1, hash + v28 + r + s, 3000).ok);
}

// ---------------------------------------------------------------- 0x02 SHA256, 0x03 RIPEMD160, 0x04 IDENTITY

TEST_CASE(precompile_sha256) {
    Run e = run(Fork::Frontier, 2, "");
    CHECK(e.ok);
    CHECK_EQ(e.gas, 60u);
    CHECK_EQ(e.out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    Run abc = run(Fork::Osaka, 2, "616263");
    CHECK_EQ(abc.gas, 72u);
    CHECK_EQ(abc.out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    // 448-bit message (two blocks with padding): NIST FIPS 180-2 example.
    const std::string m = "6162636462636465636465666465666765666768666768696768696a68696a6b696a6b6c6a6b6c6d6b6c6d6e6c6d6e6f6d6e6f706e6f7071";
    Run two = run(Fork::Osaka, 2, m);
    CHECK_EQ(two.gas, 60u + 12 * 2);
    CHECK_EQ(two.out, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    CHECK_EQ(run(Fork::Osaka, 2, zeros(32)).gas, 72u);
    CHECK_EQ(run(Fork::Osaka, 2, zeros(33)).gas, 84u);
    CHECK(!run(Fork::Osaka, 2, "616263", 71).ok);
    CHECK(run(Fork::Osaka, 2, "616263", 72).ok);
}

TEST_CASE(precompile_ripemd160) {
    Run e = run(Fork::Frontier, 3, "");
    CHECK(e.ok);
    CHECK_EQ(e.gas, 600u);
    CHECK_EQ(e.out, "0000000000000000000000009c1185a5c5e9fc54612808977ee8f548b2258d31");
    Run abc = run(Fork::Osaka, 3, "616263");
    CHECK_EQ(abc.gas, 720u);
    CHECK_EQ(abc.out, "0000000000000000000000008eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
    // "message digest" and the 56-byte two-block case from the RIPEMD-160 reference vectors.
    CHECK_EQ(run(Fork::Osaka, 3, "6d65737361676520646967657374").out,
             "0000000000000000000000005d0689ef49d2fae572b881b123a85ffa21595f36");
    CHECK_EQ(run(Fork::Osaka, 3,
                 "6162636462636465636465666465666765666768666768696768696a68696a6b696a6b6c6a6b6c6d6b6c6d6e6c6d6e6f6d6e6f706e6f7071")
                 .out,
             "00000000000000000000000012a053384a9c0c88e405a06c27dcf49ada62eb2b");
    // 80 bytes ("1234567890" x 8): crosses the 64-byte block boundary.
    std::string a80;
    for (int i = 0; i < 8; ++i) a80 += "31323334353637383930"; // "1234567890" x 8
    CHECK_EQ(run(Fork::Osaka, 3, a80).out, "0000000000000000000000009b752e45573d4b39f4dbd3323cab82bf63326bfb");
    CHECK(!run(Fork::Osaka, 3, "616263", 719).ok);
}

TEST_CASE(precompile_identity) {
    Run e = run(Fork::Frontier, 4, "");
    CHECK(e.ok);
    CHECK_EQ(e.gas, 15u);
    CHECK(e.out.empty());
    Run x = run(Fork::Osaka, 4, "0102030405");
    CHECK_EQ(x.gas, 18u);
    CHECK_EQ(x.out, "0102030405");
    std::vector<uint8_t> big(1000);
    for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>(i * 7);
    Run b = run(Fork::Osaka, 4, big);
    CHECK_EQ(b.gas, 15u + 3 * 32);
    CHECK_EQ(b.out, gtest::hex(big));
    CHECK(!run(Fork::Osaka, 4, "0102030405", 17).ok);
}

// ---------------------------------------------------------------- 0x05 MODEXP

namespace {
std::string modexp_input(uint64_t bl, uint64_t el, uint64_t ml, const std::string& rest) {
    return word(bl) + word(el) + word(ml) + rest;
}
} // namespace

TEST_CASE(precompile_modexp_eip198_examples) {
    // EIP-198 example 1: 3^(p-1) mod p = 1 for the secp256k1 field prime p.
    const std::string ex1 = modexp_input(1, 32, 32,
                                         "03"
                                         "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"
                                         "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    const std::string one32 = zeros(31) + "01";
    Run byz = run(Fork::Byzantium, 5, ex1);
    CHECK(byz.ok);
    CHECK_EQ(byz.out, one32);
    CHECK_EQ(byz.gas, 13056u); // 32^2 * 255 / 20
    Run ber = run(Fork::Berlin, 5, ex1);
    CHECK_EQ(ber.out, one32);
    CHECK_EQ(ber.gas, 1360u); // 4^2 * 255 / 3
    Run osa = run(Fork::Osaka, 5, ex1);
    CHECK_EQ(osa.out, one32);
    CHECK_EQ(osa.gas, 4080u); // 16 * 255
    CHECK(!run(Fork::Osaka, 5, ex1, 4079).ok);
    CHECK(run(Fork::Osaka, 5, ex1, 4080).ok);

    // EIP-198 example 2: base length 0 means base 0; 0^e mod p = 0.
    const std::string ex2 = modexp_input(0, 32, 32,
                                         "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"
                                         "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    Run z = run(Fork::Byzantium, 5, ex2);
    CHECK(z.ok);
    CHECK_EQ(z.out, zeros(32));
    CHECK_EQ(z.gas, 13056u);
}

TEST_CASE(precompile_modexp_edge_cases) {
    // 2^3 mod 5 = 3; 2^2 mod 5 = 4 (EEST byzantium/eip198 cases).
    CHECK_EQ(run(Fork::Byzantium, 5, modexp_input(1, 1, 1, "020305")).out, "03");
    CHECK_EQ(run(Fork::Byzantium, 5, modexp_input(1, 1, 1, "020205")).out, "04");
    // Modulus 0 -> zeros of mod_len; modulus 1 -> 0; exponent 0 -> 1 (0^0 = 1).
    CHECK_EQ(run(Fork::Byzantium, 5, modexp_input(1, 1, 2, "02030000")).out, "0000");
    CHECK_EQ(run(Fork::Byzantium, 5, modexp_input(1, 1, 2, "02030001")).out, "0000");
    CHECK_EQ(run(Fork::Byzantium, 5, modexp_input(1, 1, 1, "000002")).out, "01");
    CHECK_EQ(run(Fork::Byzantium, 5, modexp_input(0, 0, 2, "0002")).out, "0001");
    // Missing input bytes are zero on the right: a 2-byte modulus given as "05" reads as 0x0500.
    CHECK_EQ(run(Fork::Byzantium, 5, modexp_input(1, 1, 2, "020305")).out, "0008");
    // Even modulus.
    CHECK_EQ(run(Fork::Byzantium, 5, modexp_input(1, 1, 1, "0703" "0a")).out, "03"); // 343 mod 10
    // Empty input: Byzantium costs 0, Berlin 200, Osaka 500; empty output.
    Run b0 = run(Fork::Byzantium, 5, "");
    CHECK(b0.ok);
    CHECK_EQ(b0.gas, 0u);
    CHECK(b0.out.empty());
    CHECK_EQ(run(Fork::Berlin, 5, "").gas, 200u);
    CHECK_EQ(run(Fork::Osaka, 5, "").gas, 500u);
    CHECK(!run(Fork::Osaka, 5, "", 499).ok);
    CHECK(!run(Fork::Berlin, 5, "", 199).ok);
    // mod_len == 0 with a non-zero base: empty output, gas still charged.
    Run m0 = run(Fork::Berlin, 5, modexp_input(1, 1, 0, "0203"));
    CHECK(m0.ok);
    CHECK(m0.out.empty());
    CHECK_EQ(m0.gas, 200u);
}

TEST_CASE(precompile_modexp_huge_lengths) {
    // Lengths near 2^64 and 2^256 must be priced as out of gas, never allocated.
    const std::string max_word(64, 'f');
    const std::string huge = word(UINT64_MAX);
    for (Fork f : {Fork::Byzantium, Fork::Berlin, Fork::Prague}) {
        CHECK(!run(f, 5, huge + word(1) + word(1) + "020305", UINT64_MAX).ok);
        CHECK(!run(f, 5, word(1) + word(1) + huge + "020305", UINT64_MAX).ok);
        CHECK(!run(f, 5, max_word + word(1) + word(1), UINT64_MAX).ok);
        CHECK(!run(f, 5, word(1) + word(1) + max_word, UINT64_MAX).ok);
        CHECK(!run(f, 5, word(1) + max_word + word(1) + "02", UINT64_MAX).ok);
    }
    // Huge exponent length with zero base and modulus lengths: complexity 0 -> minimum price, empty output.
    Run byz = run(Fork::Byzantium, 5, word(0) + max_word + word(0));
    CHECK(byz.ok);
    CHECK_EQ(byz.gas, 0u);
    CHECK(byz.out.empty());
    Run ber = run(Fork::Berlin, 5, word(0) + max_word + word(0));
    CHECK(ber.ok);
    CHECK_EQ(ber.gas, 200u);
    // EIP-7823: Osaka rejects any length above 1024 bytes even when the call would otherwise be free.
    for (int which = 0; which < 3; ++which) {
        uint64_t l[3] = {0, 0, 0};
        l[which] = 1025;
        CHECK(!run(Fork::Osaka, 5, modexp_input(l[0], l[1], l[2], ""), UINT64_MAX).ok);
        CHECK(run(Fork::Prague, 5, modexp_input(l[0], l[1], l[2], ""), UINT64_MAX).ok);
        l[which] = 1024;
        CHECK(run(Fork::Osaka, 5, modexp_input(l[0], l[1], l[2], ""), UINT64_MAX).ok);
    }
    CHECK(!run(Fork::Osaka, 5, max_word + word(0) + word(0), UINT64_MAX).ok);
    // EIP-7883: exponent-only 1024 bytes costs 16 * (1024 - 32) * 16 = 253952.
    Run e = run(Fork::Osaka, 5, modexp_input(0, 1024, 0, ""));
    CHECK(e.ok);
    CHECK_EQ(e.gas, 253952u);
    CHECK(!run(Fork::Osaka, 5, modexp_input(0, 1024, 0, ""), 253951).ok);
}

TEST_CASE(precompile_modexp_gas_schedules) {
    // Byzantium complexity tiers: x^2 (<= 64), x^2/4 + 96x - 3072 (<= 1024), x^2/16 + 480x - 199680.
    // base_len = mod_len = L, exponent 1 byte 0x03 (iterations 1).
    auto gas = [](Fork f, uint64_t L, const std::string& exp_hex, uint64_t el) {
        return run(f, 5, modexp_input(L, el, L, std::string(L * 2, '0') + exp_hex)).gas;
    };
    CHECK_EQ(gas(Fork::Byzantium, 64, "03", 1), 64u * 64 / 20);
    CHECK_EQ(gas(Fork::Byzantium, 100, "03", 1), (100u * 100 / 4 + 9600 - 3072) / 20);
    CHECK_EQ(gas(Fork::Byzantium, 2000, "03", 1), (2000u * 2000 / 16 + 480 * 2000 - 199680) / 20);
    // Berlin: max(200, ceil(L/8)^2 * iters / 3).
    CHECK_EQ(gas(Fork::Berlin, 64, "03", 1), 200u);
    CHECK_EQ(gas(Fork::Berlin, 256, "ff", 1), 32u * 32 * 7 / 3);
    CHECK_EQ(gas(Fork::Berlin, 256, "ffff", 2), 32u * 32 * 15 / 3);
    // Osaka: max(500, (L <= 32 ? 16 : 2 * ceil(L/8)^2) * iters).
    CHECK_EQ(gas(Fork::Osaka, 32, "ffff", 2), 500u);
    CHECK_EQ(gas(Fork::Osaka, 33, "ffff", 2), 2u * 5 * 5 * 15);
    // Exponent longer than 32 bytes: 8 (or 16 from Osaka) per extra byte plus the head's bit length - 1.
    const std::string exp40 = "01" + std::string(78, '0'); // 40 bytes, head bit length 249 -> 248
    CHECK_EQ(gas(Fork::Berlin, 64, exp40, 40), static_cast<uint64_t>(8 * 8 * (8 * 8 + 248) / 3));
    CHECK_EQ(gas(Fork::Osaka, 64, exp40, 40), static_cast<uint64_t>(2 * 8 * 8 * (16 * 8 + 248)));
    // Exponent longer than 32 bytes with a zero head: Osaka counts only the length part.
    const std::string exp33z = std::string(64, '0') + "ff";
    CHECK_EQ(gas(Fork::Osaka, 64, exp33z, 33), static_cast<uint64_t>(2 * 8 * 8 * 16));
}

// ---------------------------------------------------------------- 0x06..0x08 BN254

namespace {
const std::string kG1 = word(1) + word(2);
const std::string kG1Neg = word(1) + "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45";
const std::string kG1x2 = "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3"
                          "15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4";
// G2 generator, EVM encoding (x_imag, x_real, y_imag, y_real).
const std::string kG2 = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"
                        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"
                        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"
                        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";
const std::string kBnP = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";
const std::string kBnR = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
} // namespace

TEST_CASE(precompile_bn254_add) {
    Run x = run(Fork::Byzantium, 6, kG1 + kG1);
    CHECK(x.ok);
    CHECK_EQ(x.gas, 500u);
    CHECK_EQ(x.out, kG1x2);
    CHECK_EQ(run(Fork::Istanbul, 6, kG1 + kG1).gas, 150u);
    // P + O = P, O + O = O, P + (-P) = O, empty input = O + O.
    CHECK_EQ(run(Fork::Osaka, 6, kG1 + zeros(64)).out, kG1);
    CHECK_EQ(run(Fork::Osaka, 6, zeros(64) + kG1).out, kG1);
    CHECK_EQ(run(Fork::Osaka, 6, "").out, zeros(64));
    CHECK_EQ(run(Fork::Osaka, 6, kG1 + kG1Neg).out, zeros(64));
    // Short input is zero-padded: just G1 -> G1 + O. Extra trailing bytes are ignored.
    CHECK_EQ(run(Fork::Osaka, 6, kG1).out, kG1);
    CHECK_EQ(run(Fork::Osaka, 6, kG1 + kG1 + "ffff").out, kG1x2);
    // Invalid: point not on curve, coordinate >= p.
    CHECK(!run(Fork::Osaka, 6, word(1) + word(3) + kG1).ok);
    CHECK(!run(Fork::Osaka, 6, kBnP + word(2) + kG1).ok);
    CHECK(!run(Fork::Osaka, 6, kG1 + word(1) + kBnP).ok);
    // Out of gas.
    CHECK(!run(Fork::Istanbul, 6, kG1 + kG1, 149).ok);
    CHECK(!run(Fork::Byzantium, 6, kG1 + kG1, 499).ok);
}

TEST_CASE(precompile_bn254_mul) {
    Run x = run(Fork::Byzantium, 7, kG1 + word(2));
    CHECK(x.ok);
    CHECK_EQ(x.gas, 40000u);
    CHECK_EQ(x.out, kG1x2);
    CHECK_EQ(run(Fork::Istanbul, 7, kG1 + word(2)).gas, 6000u);
    // Scalars are taken mod r: r * G = O, (r + 2) * G = 2G, 0 * G = O, k * O = O.
    CHECK_EQ(run(Fork::Osaka, 7, kG1 + kBnR).out, zeros(64));
    CHECK_EQ(run(Fork::Osaka, 7, kG1 + "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000003").out, kG1x2);
    CHECK_EQ(run(Fork::Osaka, 7, kG1 + word(0)).out, zeros(64));
    CHECK_EQ(run(Fork::Osaka, 7, zeros(64) + word(7)).out, zeros(64));
    // (r - 1) * G = -G.
    CHECK_EQ(run(Fork::Osaka, 7, kG1 + "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000").out, kG1Neg);
    // Max scalar 2^256 - 1 is valid input.
    CHECK(run(Fork::Osaka, 7, kG1 + std::string(64, 'f')).ok);
    // Truncated scalar is right-padded: "02" -> 2 * 2^248.
    CHECK(run(Fork::Osaka, 7, kG1 + "02").ok);
    CHECK(!run(Fork::Osaka, 7, word(1) + word(3) + word(2)).ok);
    CHECK(!run(Fork::Osaka, 7, kBnP + word(2) + word(2)).ok);
    CHECK(!run(Fork::Istanbul, 7, kG1 + word(2), 5999).ok);
}

TEST_CASE(precompile_bn254_pairing) {
    const std::string one = zeros(31) + "01", zero = zeros(32);
    // Empty input: product of zero pairings is 1.
    Run e = run(Fork::Byzantium, 8, "");
    CHECK(e.ok);
    CHECK_EQ(e.out, one);
    CHECK_EQ(e.gas, 100000u);
    CHECK_EQ(run(Fork::Istanbul, 8, "").gas, 45000u);
    // e(G1, G2) != 1; e(G1, G2) * e(-G1, G2) = 1; e(2G1, G2) * e(-G1, G2)^2 = 1.
    Run single = run(Fork::Istanbul, 8, kG1 + kG2);
    CHECK(single.ok);
    CHECK_EQ(single.out, zero);
    CHECK_EQ(single.gas, 45000u + 34000);
    Run two = run(Fork::Byzantium, 8, kG1 + kG2 + kG1Neg + kG2);
    CHECK_EQ(two.out, one);
    CHECK_EQ(two.gas, 100000u + 2 * 80000);
    CHECK_EQ(run(Fork::Osaka, 8, kG1x2 + kG2 + kG1Neg + kG2 + kG1Neg + kG2).out, one);
    CHECK_EQ(run(Fork::Osaka, 8, kG1x2 + kG2 + kG1Neg + kG2).out, zero);
    // EEST stZeroKnowledge ecpairing_two_point_match_3: e(G1, 2*G2') * e(-2G1, G2) = 1 with a non-generator G2.
    const std::string match3 =
        "0000000000000000000000000000000000000000000000000000000000000001"
        "0000000000000000000000000000000000000000000000000000000000000002"
        "203e205db4f19b37b60121b83a7333706db86431c6d835849957ed8c3928ad79"
        "27dc7234fd11d3e8c36c59277c3e6f149d5cd3cfa9a62aee49f8130962b4b3b9"
        "195e8aa5b7827463722b8c153931579d3505566b4edf48d498e185f0509de152"
        "04bb53b8977e5f92a0bc372742c4830944a59b4fe6b1c0466e2a6dad122b5d2e"
        "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3"
        "1a76dae6d3272396d0cbe61fced2bc532edac647851e3ac53ce1cc9c7e645a83" +
        kG2;
    CHECK_EQ(run(Fork::Osaka, 8, match3).out, one);
    // Points at infinity contribute 1.
    CHECK_EQ(run(Fork::Osaka, 8, zeros(64) + kG2).out, one);
    CHECK_EQ(run(Fork::Osaka, 8, kG1 + zeros(128)).out, one);
    // Invalid length, invalid G1, G2 coordinate >= p, G2 not on curve.
    CHECK(!run(Fork::Osaka, 8, kG1 + kG2 + "00").ok);
    CHECK(!run(Fork::Osaka, 8, (kG1 + kG2).substr(2)).ok);
    CHECK(!run(Fork::Osaka, 8, word(1) + word(3) + kG2).ok);
    CHECK(!run(Fork::Osaka, 8, kG1 + kBnP + kG2.substr(64)).ok);
    CHECK(!run(Fork::Osaka, 8, kG1 + kG2.substr(0, 192) + word(1)).ok);
    // An invalid G1 point is rejected even when paired with G2 = O.
    CHECK(!run(Fork::Osaka, 8, word(1) + word(3) + zeros(128)).ok);
    // Out of gas.
    CHECK(!run(Fork::Istanbul, 8, kG1 + kG2, 78999).ok);
}

TEST_CASE(precompile_bn254_g2_subgroup) {
    // EEST stZeroKnowledge ecpairing_one_point_not_in_subgroup: G1 = O and a G2 point that is on the twist
    // curve but outside the order-r subgroup. The subgroup check applies even when paired with infinity.
    const std::string g2_bad = zeros(32) + word(8) +
                               "00d3270b7da683f988d3889abcdad9776ecd45abaca689f1118c3fd33404b439"
                               "2588360d269af2cd3e0803839ea274c2b8f062a6308e8da85fd774c26f1bcb87";
    CHECK(!run(Fork::Osaka, 8, zeros(64) + g2_bad).ok);
    CHECK(!run(Fork::Osaka, 8, kG1 + g2_bad).ok);
    // ecpairing_perturb_g2_by_one: the G2 generator with x_imag + 1 is off the curve.
    std::string perturbed = kG2;
    perturbed[63] = '3';
    CHECK(!run(Fork::Osaka, 8, zeros(64) + perturbed).ok);
}

// ---------------------------------------------------------------- 0x09 BLAKE2F (EIP-152 test vectors)

namespace {
// h (BLAKE2b-512 IV with the parameter block folded in), m = "abc" zero-padded, t = (3, 0).
const std::string kBlakeBody =
    "48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f"
    "79217e1319cde05b" +
    std::string("616263") + std::string(125 * 2, '0') + "03" + std::string(15 * 2, '0');
} // namespace

TEST_CASE(precompile_blake2f) {
    // Vector 0-3: bad lengths and bad final flag.
    CHECK(!run(Fork::Istanbul, 9, "").ok);
    CHECK(!run(Fork::Istanbul, 9, "00000c" + kBlakeBody + "01").ok);   // 212 bytes
    CHECK(!run(Fork::Istanbul, 9, "0000000c" + kBlakeBody + "0100").ok); // 214 bytes
    CHECK(!run(Fork::Istanbul, 9, "0000000c" + kBlakeBody + "02").ok);   // final flag 2
    // Vector 4: 0 rounds.
    Run v4 = run(Fork::Istanbul, 9, "00000000" + kBlakeBody + "01");
    CHECK(v4.ok);
    CHECK_EQ(v4.gas, 0u);
    CHECK_EQ(v4.out, "08c9bcf367e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d282e6ad7f520e511f6c3e2b8c68059b"
                     "9442be0454267ce079217e1319cde05b");
    // Vector 5: 12 rounds = BLAKE2b-512("abc").
    Run v5 = run(Fork::Istanbul, 9, "0000000c" + kBlakeBody + "01");
    CHECK_EQ(v5.gas, 12u);
    CHECK_EQ(v5.out, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc95"
                     "18d38aa8dbf1925ab92386edd4009923");
    // Vector 6: final flag 0.
    CHECK_EQ(run(Fork::Istanbul, 9, "0000000c" + kBlakeBody + "00").out,
             "75ab69d3190a562c51aef8d88f1c2775876944407270c42c9844252c26d2875298743e7f6d5ea2f2d3e8d226039cd31b"
             "4e426ac4f2d3d666a610c2116fde4735");
    // Vector 7: 1 round.
    CHECK_EQ(run(Fork::Istanbul, 9, "00000001" + kBlakeBody + "01").out,
             "b63a380cb2897d521994a85234ee2c181b5f844d2c624c002677e9703449d2fba551b3a8333bcdf5f2f7e08993d53923"
             "de3d64fcc68c034e717b9293fed7a421");
    // EEST valid-rounds-16.
    CHECK_EQ(run(Fork::Istanbul, 9, "00000010" + kBlakeBody + "01").out,
             "a8ef8236e5f48a74af375df15681d128457891c1cc4706f30747b2d40300b2f4"
             "9d19f80fbd0945fd87736e1fc1ff10a80fd85a7aa5125154f3aaa3789ddff673");
    // Vector 8 (0xffffffff rounds) is priced at 4294967295 gas: out of gas well before any work.
    CHECK(!run(Fork::Istanbul, 9, "ffffffff" + kBlakeBody + "01", 100'000'000).ok);
    CHECK(!run(Fork::Istanbul, 9, "0000000c" + kBlakeBody + "01", 11).ok);
    CHECK(!run(Fork::Petersburg, 9, "0000000c" + kBlakeBody + "01").ok);
}

// ---------------------------------------------------------------- BLS12-381 gas schedule (EIP-2537)

TEST_CASE(precompile_bls_gas_schedule) {
    // Gas is charged on length alone; zero-filled inputs are valid (points at infinity, zero scalars).
    auto g = [](unsigned idx, size_t len) { return run(Fork::Prague, idx, zeros(len)); };
    CHECK_EQ(g(0x0b, 256).gas, 375u);
    CHECK_EQ(g(0x0d, 512).gas, 600u);
    CHECK_EQ(g(0x0c, 160).gas, 12000u);
    CHECK_EQ(g(0x0c, 160 * 2).gas, 2u * 12000 * 949 / 1000);
    CHECK_EQ(g(0x0c, 160 * 128).gas, 128u * 12000 * 519 / 1000);
    CHECK_EQ(g(0x0c, 160 * 200).gas, 200u * 12000 * 519 / 1000);
    CHECK_EQ(g(0x0e, 288).gas, 22500u);
    CHECK_EQ(g(0x0e, 288 * 2).gas, 45000u);
    CHECK_EQ(g(0x0e, 288 * 3).gas, 3u * 22500 * 923 / 1000);
    CHECK_EQ(g(0x0e, 288 * 128).gas, 128u * 22500 * 524 / 1000);
    CHECK_EQ(g(0x0e, 288 * 129).gas, 129u * 22500 * 524 / 1000);
    CHECK_EQ(g(0x0f, 384).gas, 37700u + 32600);
    CHECK_EQ(g(0x0f, 384 * 3).gas, 37700u + 3 * 32600);
    CHECK_EQ(g(0x10, 64).gas, 5500u);
    CHECK_EQ(g(0x11, 128).gas, 23800u);
    // All-zero MSM and pairing results.
    CHECK_EQ(g(0x0c, 320).out, zeros(128));
    CHECK_EQ(g(0x0e, 288).out, zeros(256));
    CHECK_EQ(g(0x0f, 384).out, zeros(31) + "01");
    // Out of gas for each BLS precompile.
    CHECK(!run(Fork::Prague, 0x0b, zeros(256), 374).ok);
    CHECK(!run(Fork::Prague, 0x0c, zeros(160), 11999).ok);
    CHECK(!run(Fork::Prague, 0x0d, zeros(512), 599).ok);
    CHECK(!run(Fork::Prague, 0x0e, zeros(288), 22499).ok);
    CHECK(!run(Fork::Prague, 0x0f, zeros(384), 70299).ok);
    CHECK(!run(Fork::Prague, 0x10, zeros(64), 5499).ok);
    CHECK(!run(Fork::Prague, 0x11, zeros(128), 23799).ok);
    // Empty input is invalid for every BLS precompile.
    for (unsigned idx = 0x0b; idx <= 0x11; ++idx) CHECK(!run(Fork::Prague, idx, "").ok);
}

// ---------------------------------------------------------------- KZG point evaluation (EIP-4844)

TEST_CASE(precompile_point_evaluation_length_and_gas) {
    CHECK(!run(Fork::Cancun, 0x0a, "").ok);
    CHECK(!run(Fork::Cancun, 0x0a, zeros(191)).ok);
    CHECK(!run(Fork::Cancun, 0x0a, zeros(193)).ok);
    // Versioned hash mismatch (all zero) is an error.
    CHECK(!run(Fork::Cancun, 0x0a, zeros(192)).ok);
}

// ---------------------------------------------------------------- P256VERIFY (EIP-7951)

TEST_CASE(precompile_p256verify_malformed) {
    // Wrong lengths and out-of-range values succeed with empty output and full gas.
    for (size_t len : {0u, 159u, 161u}) {
        Run r = run(Fork::Osaka, 0x100, zeros(len));
        CHECK(r.ok);
        CHECK_EQ(r.gas, 6900u);
        CHECK(r.out.empty());
    }
    CHECK(run(Fork::Osaka, 0x100, zeros(160)).out.empty());
    CHECK(!run(Fork::Osaka, 0x100, zeros(160), 6899).ok);
}

// ---------------------------------------------------------------- generated EEST vectors

namespace {
struct Vector {
    const char* name;
    Fork fork;
    unsigned addr;
    bool ok;
    int64_t gas;
    const char* input;
    const char* expected;
};
// Generated from EEST v21 vector files (tests/eest/**/vectors); see the file header.
const Vector kVectors[] = {
    {"bls_g1add_g1+p1", Fork::Prague, 0xb, true, 375,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da3"
        "2e6e87578f44912e902ccef9efe28d4a78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbd"
        "ede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f813270ac3d48868a21",
        "000000000000000000000000000000000a40300ce2dec9888b60690e9a41d3004fda4886854573974fab73b046d3147ba5b7a5bde85279ff"
        "ede1b45b3918d82d0000000000000000000000000000000006d3d887e9f53b9ec4eb6cedf5607226754b07c01ace7834f57f3e7315faefb7"
        "39e59018e22c492006190fba4a870025"},
    {"bls_g1add_p1+g1", Fork::Prague, 0xb, true, 375,
     "00000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a"
        "78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185"
        "ca7b8f4ef7088f813270ac3d48868a210000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905"
        "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4"
        "fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1",
        "000000000000000000000000000000000a40300ce2dec9888b60690e9a41d3004fda4886854573974fab73b046d3147ba5b7a5bde85279ff"
        "ede1b45b3918d82d0000000000000000000000000000000006d3d887e9f53b9ec4eb6cedf5607226754b07c01ace7834f57f3e7315faefb7"
        "39e59018e22c492006190fba4a870025"},
    {"bls_g1add_g1_wrong_order+g1", Fork::Prague, 0xb, true, 375,
     "000000000000000000000000000000000123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        "0123456789abcdef00000000000000000000000000000000193fb7cedb32b2c3adc06ec11a96bc0d661869316f5e4a577a9f7c179593987b"
        "eb4fb2ee424dbb2f5dd891e228b46c4a0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905"
        "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4"
        "fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1",
        "000000000000000000000000000000000abe7ae4ae2b092a5cc1779b1f5605d904fa6ec59b0f084907d1f5e4d2663e117a3810e027210a72"
        "186159a21271df3e0000000000000000000000000000000001e1669f00e10205f2e2f1195d65c21022f6a9a6de21f329756309815281a443"
        "4b2864d34ebcbc1d7e7cfaaee3feeea2"},
    {"bls_g1add_(g1+0=g1)", Fork::Prague, 0xb, true, 375,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e1"},
    {"bls_g1add_(p1+0=p1)", Fork::Prague, 0xb, true, 375,
     "00000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a"
        "78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185"
        "ca7b8f4ef7088f813270ac3d48868a2100000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a"
        "78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185"
        "ca7b8f4ef7088f813270ac3d48868a21"},
    {"bls_g1add_(g1-g1=0)", Fork::Prague, 0xb, true, 375,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e10000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905"
        "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb00000000000000000000000000000000114d1d6855d545a8aa7d76c8cf2e21f2"
        "67816aef1db507c96655b9d5caac42364e6f38ba0ecb751bad54dcd6b939c2ca",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000"},
    {"bls_g1add_(p1-p1=0)", Fork::Prague, 0xb, true, 375,
     "00000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a"
        "78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185"
        "ca7b8f4ef7088f813270ac3d48868a2100000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da3"
        "2e6e87578f44912e902ccef9efe28d4a78b8999dfbca9426000000000000000000000000000000000195e911162921ba5ed055b496420f19"
        "7693d36569ec34c63d7c0529a097d49e543070afba4b707e878e53c2b779208a",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000"},
    {"bls_g1add_(g1+g1=2*g1)", Fork::Prague, 0xb, true, 375,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e10000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905"
        "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4"
        "fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1",
        "000000000000000000000000000000000572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42"
        "c39a8c5529bf0f4e00000000000000000000000000000000166a9d8cabc673a322fda673779d8e3822ba3ecb8670e461f73bb9021d5fd76a"
        "4c56d9d4cd16bd1bba86881979749d28"},
    {"bls_g1add_(p1+p1=2*p1)", Fork::Prague, 0xb, true, 375,
     "00000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a"
        "78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185"
        "ca7b8f4ef7088f813270ac3d48868a2100000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da3"
        "2e6e87578f44912e902ccef9efe28d4a78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbd"
        "ede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f813270ac3d48868a21",
        "0000000000000000000000000000000015222cddbabdd764c4bee0b3720322a65ff4712c86fc4b1588d0c209210a0884fa9468e855d261c4"
        "83091b2bf7de6a630000000000000000000000000000000009f9edb99bc3b75d7489735c98b16ab78b9386c5f7a1f76c7e96ac6eb5bbde30"
        "dbca31a74ec6e0f0b12229eecea33c39"},
    {"bls_g1add_empty_input", Fork::Prague, 0xb, false, -1,
     "",
        ""},
    {"bls_g1add_short_input", Fork::Prague, 0xb, false, -1,
     "00000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb"
        "3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd0"
        "3cc744a2888ae40caa232946c5e7e100000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e"
        "6e87578f44912e902ccef9efe28d4a78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbded"
        "e3781f8998ddf929b4cd7756192185ca7b8f4ef7088f813270ac3d48868a21",
        ""},
    {"bls_g1add_large_input", Fork::Prague, 0xb, false, -1,
     "000000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1a"
        "effb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3"
        "edd03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70d"
        "a32e6e87578f44912e902ccef9efe28d4a78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099d"
        "bdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f813270ac3d48868a21",
        ""},
    {"bls_g1add_point_not_on_curve", Fork::Prague, 0xb, false, -1,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb00000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185"
        "ca7b8f4ef7088f813270ac3d48868a2100000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da3"
        "2e6e87578f44912e902ccef9efe28d4a78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbd"
        "ede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f813270ac3d48868a21",
        ""},
    {"bls_g2add_invalid_field_element", Fork::Prague, 0xb, false, -1,
     "0000000000000000000000000000000031f2e5916b17be2e71b10b4292f558e727dfd7d48af9cbc5087f0ce00dcca27c8b01e83eaace1aef"
        "b539f00adb2271660000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da3"
        "2e6e87578f44912e902ccef9efe28d4a78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbd"
        "ede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f813270ac3d48868a21",
        ""},
    {"bls_g1add_violate_top_bytes", Fork::Prague, 0xb, false, -1,
     "1000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da3"
        "2e6e87578f44912e902ccef9efe28d4a78b8999dfbca942600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbd"
        "ede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f813270ac3d48868a21",
        ""},
    {"bls_g2add_g2+p2", Fork::Prague, 0xd, true, 600,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000103121a2ceaae586"
        "d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000"
        "086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f081d92664f9053b50b3fbd2e4723121b680000000000000000"
        "00000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e"
        "000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184"
        "c08f9a569d878451",
        "000000000000000000000000000000000b54a8a7b08bd6827ed9a797de216b8c9057b3a9ca93e2f88e7f04f19accc42da90d883632b9ca4d"
        "c38d013f71ede4db00000000000000000000000000000000077eba4eecf0bd764dce8ed5f45040dd8f3b3427cb35230509482c1465171328"
        "2946306247866dfe39a8e33016fcbe520000000000000000000000000000000014e60a76a29ef85cbd69f251b9f29147b67cfe3ed2823d3f"
        "9776b3a0efd2731941d47436dc6d2b58d9e65f8438bad073000000000000000000000000000000001586c3c910d95754fef7a732df78e279"
        "c3d37431c6a2b77e67a00c7c130a8fcd4d19f159cbeb997a178108fffffcbd20"},
    {"bls_g2add_p2+g2", Fork::Prague, 0xd, true, 600,
     "00000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36"
        "eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f08"
        "1d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60a"
        "bc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c"
        "2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845100000000000000000000000000000000024aa2b2f08f0a91"
        "260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb800000000000000000000000000000000"
        "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e0000000000000000"
        "00000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801"
        "000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1"
        "aaa9075ff05f79be",
        "000000000000000000000000000000000b54a8a7b08bd6827ed9a797de216b8c9057b3a9ca93e2f88e7f04f19accc42da90d883632b9ca4d"
        "c38d013f71ede4db00000000000000000000000000000000077eba4eecf0bd764dce8ed5f45040dd8f3b3427cb35230509482c1465171328"
        "2946306247866dfe39a8e33016fcbe520000000000000000000000000000000014e60a76a29ef85cbd69f251b9f29147b67cfe3ed2823d3f"
        "9776b3a0efd2731941d47436dc6d2b58d9e65f8438bad073000000000000000000000000000000001586c3c910d95754fef7a732df78e279"
        "c3d37431c6a2b77e67a00c7c130a8fcd4d19f159cbeb997a178108fffffcbd20"},
    {"bls_g2add_g2_wrong_order+g2", Fork::Prague, 0xd, true, 600,
     "00000000000000000000000000000000197bfd0342bbc8bee2beced2f173e1a87be576379b343e93232d6cef98d84b1d696e5612ff283ce2"
        "cfdccb2cfb65fa0c00000000000000000000000000000000184e811f55e6f9d84d77d2f79102fd7ea7422f4759df5bf7f6331d550245e3f1"
        "bcf6a30e3b29110d85e0ca16f9f6ae7a000000000000000000000000000000000f10e1eb3c1e53d2ad9cf2d398b2dc22c5842fab0a74b174"
        "f691a7e914975da3564d835cd7d2982815b8ac57f507348f000000000000000000000000000000000767d1c453890f1b9110fda82f5815c2"
        "7281aba3f026ee868e4176a0654feea41a96575e0c4d58a14dbfbcc05b5010b100000000000000000000000000000000024aa2b2f08f0a91"
        "260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb800000000000000000000000000000000"
        "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e0000000000000000"
        "00000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801"
        "000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1"
        "aaa9075ff05f79be",
        "0000000000000000000000000000000011f00077935238fc57086414804303b20fab5880bc29f35ebda22c13dd44e586c8a889fe2ba79908"
        "2c8458d861ac10cf0000000000000000000000000000000007318be09b19be000fe5df77f6e664a8286887ad8373005d7f7a203fcc458c28"
        "004042780146d3e43fa542d921c69512000000000000000000000000000000001287eab085d6f8a29f1f1aedb5ad9e8546963f0b11865e05"
        "454d86b9720c281db567682a233631f63a2794432a5596ae0000000000000000000000000000000012ec87cea1bacb75aa97728bcd64b27c"
        "7a42dd2319a2e17fe3837a05f85d089c5ebbfb73c1d08b7007e2b59ec9c8e065"},
    {"bls_g2add_(g2+0=g2)", Fork::Prague, 0xd, true, 600,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000",
        "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be"},
    {"bls_g2add_(p2+0=p2)", Fork::Prague, 0xd, true, 600,
     "00000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36"
        "eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f08"
        "1d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60a"
        "bc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c"
        "2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d878451000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000",
        "00000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36"
        "eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f08"
        "1d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60a"
        "bc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c"
        "2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d878451"},
    {"bls_g2add_(g2-g2=0)", Fork::Prague, 0xd, true, 600,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000024aa2b2f08f0a91"
        "260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb800000000000000000000000000000000"
        "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e0000000000000000"
        "00000000000000000d1b3cc2c7027888be51d9ef691d77bcb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa"
        "0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e"
        "0f55f8a00fa030ed",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"},
    {"bls_g2add_(p2-p2=0)", Fork::Prague, 0xd, true, 600,
     "00000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36"
        "eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f08"
        "1d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60a"
        "bc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c"
        "2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845100000000000000000000000000000000103121a2ceaae586"
        "d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000"
        "086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f081d92664f9053b50b3fbd2e4723121b680000000000000000"
        "00000000000000000a6296409115572426717c73668335a949829d739cff2cb4ab043710d28f8e772f6ef41aac4806c9cb273c490384032d"
        "000000000000000000000000000000000cde4e850c721fa94e8890d500e3655b442d5c0dc4fff1b694c6f8dd68f6d8dc1bc3251a37d27e7a"
        "f96f65a96278265a",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"},
    {"bls_g2add_(g2+g2=2*g2)", Fork::Prague, 0xd, true, 600,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000024aa2b2f08f0a91"
        "260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb800000000000000000000000000000000"
        "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e0000000000000000"
        "00000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801"
        "000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1"
        "aaa9075ff05f79be",
        "000000000000000000000000000000001638533957d540a9d2370f17cc7ed5863bc0b995b8825e0ee1ea1e1e4d00dbae81f14b0bf3611b78"
        "c952aacab827a053000000000000000000000000000000000a4edef9c1ed7f729f520e47730a124fd70662a904ba1074728114d1031e1572"
        "c6c886f6b57ec72a6178288c47c33577000000000000000000000000000000000468fb440d82b0630aeb8dca2b5256789a66da69bf91009c"
        "bfe6bd221e47aa8ae88dece9764bf3bd999d95d71e4c9899000000000000000000000000000000000f6d4552fa65dd2638b361543f887136"
        "a43253d9c66c411697003f7a13c308f5422e1aa0a59c8967acdefd8b6e36ccf3"},
    {"bls_g2add_(p2+p2=2*p2)", Fork::Prague, 0xd, true, 600,
     "00000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36"
        "eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f08"
        "1d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60a"
        "bc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c"
        "2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845100000000000000000000000000000000103121a2ceaae586"
        "d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000"
        "086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f081d92664f9053b50b3fbd2e4723121b680000000000000000"
        "00000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e"
        "000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184"
        "c08f9a569d878451",
        "000000000000000000000000000000000b76fcbb604082a4f2d19858a7befd6053fa181c5119a612dfec83832537f644e02454f2b70d4098"
        "5ebb08042d1620d40000000000000000000000000000000019a4a02c0ae51365d964c73be7babb719db1c69e0ddbf9a8a335b5bed3b0a4b0"
        "70d2d5df01d2da4a3f1e56aae2ec106d000000000000000000000000000000000d18322f821ac72d3ca92f92b000483cf5b7d9e5d06873a4"
        "4071c4e7e81efd904f210208fe0b9b4824f01c65bc7e62080000000000000000000000000000000004e563d53609a2d1e216aaaee5fbc14e"
        "f460160db8d1fdc5e1bd4e8b54cd2f39abf6f925969fa405efb9e700b01c7085"},
    {"bls_g2add_empty_input", Fork::Prague, 0xd, false, -1,
     "",
        ""},
    {"bls_g2add_short_input", Fork::Prague, 0xd, false, -1,
     "000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd4"
        "8056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f504933"
        "4cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d"
        "429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb"
        "3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000103121a2ceaae586d2"
        "40843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36eeabaf3592937f270000000000000000000000000000000008"
        "6b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000"
        "000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e00"
        "0000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c0"
        "8f9a569d878451",
        ""},
    {"bls_g2add_long_input", Fork::Prague, 0xd, false, -1,
     "0000000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bb"
        "efd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f50"
        "49334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3"
        "a76d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b"
        "99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000103121a2ceaae5"
        "86d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36eeabaf3592937f27000000000000000000000000000000"
        "00086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f081d92664f9053b50b3fbd2e4723121b6800000000000000"
        "0000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba7"
        "7e000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae4798181"
        "84c08f9a569d878451",
        ""},
    {"bls_g2add_point_not_on_curve", Fork::Prague, 0xd, false, -1,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb800000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f08"
        "1d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000103121a2ceaae586"
        "d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000"
        "086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f081d92664f9053b50b3fbd2e4723121b680000000000000000"
        "00000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e"
        "000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184"
        "c08f9a569d878451",
        ""},
    {"bls_g2add_invalid_field_element", Fork::Prague, 0xd, false, -1,
     "000000000000000000000000000000001c4bb49d2a0ef12b7123acdd7110bd292b5bc659edc54dc21b81de057194c79b2a5803255959bbef"
        "8e7f56c8c12168630000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000103121a2ceaae586"
        "d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000"
        "086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f081d92664f9053b50b3fbd2e4723121b680000000000000000"
        "00000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e"
        "000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184"
        "c08f9a569d878451",
        ""},
    {"bls_g2add_violate_top_bytes", Fork::Prague, 0xd, false, -1,
     "10000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000103121a2ceaae586"
        "d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000"
        "086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f081d92664f9053b50b3fbd2e4723121b680000000000000000"
        "00000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e"
        "000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184"
        "c08f9a569d878451",
        ""},
    {"bls_g1mul_(0*g1=inf)", Fork::Prague, 0xc, true, 12000,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e10000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000"},
    {"bls_g1mul_(x*inf=inf)", Fork::Prague, 0xc, true, 12000,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000011",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000"},
    {"bls_g1mul_random*g1", Fork::Prague, 0xc, true, 12000,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e1263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e3",
        "000000000000000000000000000000000491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20fd6e10c1b77654d06"
        "7c0618f6e5a7f79a0000000000000000000000000000000017cd7061575d3e8034fcea62adaa1a3bc38dca4b50e4c5c01d04dd78037c9cee"
        "914e17944ea99e7ad84278e5d49f36c4"},
    {"bls_g1mul_random*g1_unnormalized_scalar", Fork::Prague, 0xc, true, 12000,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e19a2b64cc58f8992cb21237914262ca9ada6cb13dc7b7d3f11c278fe0462040e4",
        "000000000000000000000000000000000491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20fd6e10c1b77654d06"
        "7c0618f6e5a7f79a0000000000000000000000000000000017cd7061575d3e8034fcea62adaa1a3bc38dca4b50e4c5c01d04dd78037c9cee"
        "914e17944ea99e7ad84278e5d49f36c4"},
    {"bls_g2mul_(0*g2=inf)", Fork::Prague, 0xe, true, 22500,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be000000000000000000000000000000000000000000000000"
        "0000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"},
    {"bls_g2mul_(x*inf=inf)", Fork::Prague, 0xe, true, 22500,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000011",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"},
    {"bls_g2mul_random*g2", Fork::Prague, 0xe, true, 22500,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f2"
        "1c278fe1462040e3",
        "0000000000000000000000000000000014856c22d8cdb2967c720e963eedc999e738373b14172f06fc915769d3cc5ab7ae0a1b9c38f48b55"
        "85fb09d4bd2733bb000000000000000000000000000000000c400b70f6f8cd35648f5c126cce5417f3be4d8eefbd42ceb4286a14df7e0313"
        "5313fe5845e3a575faab3e8b949d248800000000000000000000000000000000149a0aacc34beba2beb2f2a19a440166e76e373194714f10"
        "8e4ab1c3fd331e80f4e73e6b9ea65fe3ec96d7136de81544000000000000000000000000000000000e4622fef26bdb9b1e8ef6591a7cc99f"
        "5b73164500c1ee224b6a761e676b8799b09a3fd4fa7e242645cc1a34708285e4"},
    {"bls_g2mul_random*g2_unnormalized_scalar", Fork::Prague, 0xe, true, 22500,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be9a2b64cc58f8992cb21237914262ca9ada6cb13dc7b7d3f1"
        "1c278fe0462040e4",
        "0000000000000000000000000000000014856c22d8cdb2967c720e963eedc999e738373b14172f06fc915769d3cc5ab7ae0a1b9c38f48b55"
        "85fb09d4bd2733bb000000000000000000000000000000000c400b70f6f8cd35648f5c126cce5417f3be4d8eefbd42ceb4286a14df7e0313"
        "5313fe5845e3a575faab3e8b949d248800000000000000000000000000000000149a0aacc34beba2beb2f2a19a440166e76e373194714f10"
        "8e4ab1c3fd331e80f4e73e6b9ea65fe3ec96d7136de81544000000000000000000000000000000000e4622fef26bdb9b1e8ef6591a7cc99f"
        "5b73164500c1ee224b6a761e676b8799b09a3fd4fa7e242645cc1a34708285e4"},
    {"bls_g1msm_empty_input", Fork::Prague, 0xc, false, -1,
     "",
        ""},
    {"bls_g1msm_short_input", Fork::Prague, 0xc, false, -1,
     "00000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb"
        "3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd0"
        "3cc744a2888ae40caa232946c5e7e10000000000000000000000000000000000000000000000000000000000000002000000000000000000"
        "00000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a78b8999dfbca942600"
        "000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f8132"
        "70ac3d48868a210000000000000000000000000000000000000000000000000000000000000002",
        ""},
    {"bls_g1msm_long_input", Fork::Prague, 0xc, false, -1,
     "000000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1a"
        "effb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3"
        "edd03cc744a2888ae40caa232946c5e7e1000000000000000000000000000000000000000000000000000000000000000200000000000000"
        "000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a78b8999dfbca94"
        "2600000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f"
        "813270ac3d48868a210000000000000000000000000000000000000000000000000000000000000002",
        ""},
    {"bls_g1msm_invalid_field_element", Fork::Prague, 0xc, false, -1,
     "0000000000000000000000000000000031f2e5916b17be2e71b10b4292f558e727dfd7d48af9cbc5087f0ce00dcca27c8b01e83eaace1aef"
        "b539f00adb2271660000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000000000000000000000000000000000020000000000000000"
        "0000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a78b8999dfbca9426"
        "00000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f81"
        "3270ac3d48868a210000000000000000000000000000000000000000000000000000000000000002",
        ""},
    {"bls_g1msm_violate_top_bytes", Fork::Prague, 0xc, false, -1,
     "1000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000000000000000000000000000000000020000000000000000"
        "0000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a78b8999dfbca9426"
        "00000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f81"
        "3270ac3d48868a210000000000000000000000000000000000000000000000000000000000000002",
        ""},
    {"bls_g1msm_point_not_on_curve", Fork::Prague, 0xc, false, -1,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb00000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185"
        "ca7b8f4ef7088f813270ac3d48868a2100000000000000000000000000000000000000000000000000000000000000020000000000000000"
        "0000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a78b8999dfbca9426"
        "00000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f81"
        "3270ac3d48868a210000000000000000000000000000000000000000000000000000000000000002",
        ""},
    {"bls_g1msm_g1_not_in_correct_subgroup", Fork::Prague, 0xc, false, -1,
     "000000000000000000000000000000000123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        "0123456789abcdef00000000000000000000000000000000193fb7cedb32b2c3adc06ec11a96bc0d661869316f5e4a577a9f7c179593987b"
        "eb4fb2ee424dbb2f5dd891e228b46c4a00000000000000000000000000000000000000000000000000000000000000020000000000000000"
        "0000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a78b8999dfbca9426"
        "00000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f81"
        "3270ac3d48868a210000000000000000000000000000000000000000000000000000000000000002",
        ""},
    {"bls_g2msm_empty_input", Fork::Prague, 0xe, false, -1,
     "",
        ""},
    {"bls_g2msm_short_input", Fork::Prague, 0xe, false, -1,
     "000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd4"
        "8056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f504933"
        "4cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d"
        "429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb"
        "3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000000000000000000000"
        "0000000000000200000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd"
        "726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb85933"
        "8764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1a"
        "f4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0fc"
        "9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d8784510000000000000000000000000000000000"
        "000000000000000000000000000002",
        ""},
    {"bls_g2msm_long_input", Fork::Prague, 0xe, false, -1,
     "0000000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bb"
        "efd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f50"
        "49334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3"
        "a76d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b"
        "99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be0000000000000000000000000000000000000000000000"
        "00000000000000000200000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c"
        "80dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb8"
        "59338764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc877"
        "2e1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6"
        "f0fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d878451000000000000000000000000000000"
        "0000000000000000000000000000000002",
        ""},
    {"bls_g2msm_violate_top_bytes", Fork::Prague, 0xe, false, -1,
     "10000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be000000000000000000000000000000000000000000000000"
        "000000000000000200000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80"
        "dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859"
        "338764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e"
        "1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0"
        "fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845100000000000000000000000000000000"
        "00000000000000000000000000000002",
        ""},
    {"bls_g2msm_invalid_field_element", Fork::Prague, 0xe, false, -1,
     "000000000000000000000000000000001c4bb49d2a0ef12b7123acdd7110bd292b5bc659edc54dc21b81de057194c79b2a5803255959bbef"
        "8e7f56c8c12168630000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be000000000000000000000000000000000000000000000000"
        "000000000000000200000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80"
        "dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859"
        "338764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e"
        "1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0"
        "fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845100000000000000000000000000000000"
        "00000000000000000000000000000002",
        ""},
    {"bls_g2msm_point_not_on_curve", Fork::Prague, 0xe, false, -1,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb800000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f08"
        "1d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be000000000000000000000000000000000000000000000000"
        "000000000000000200000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80"
        "dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859"
        "338764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e"
        "1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0"
        "fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845100000000000000000000000000000000"
        "00000000000000000000000000000002",
        ""},
    {"bls_pairing_g2_not_in_correct_subgroup", Fork::Prague, 0xe, false, -1,
     "00000000000000000000000000000000197bfd0342bbc8bee2beced2f173e1a87be576379b343e93232d6cef98d84b1d696e5612ff283ce2"
        "cfdccb2cfb65fa0c00000000000000000000000000000000184e811f55e6f9d84d77d2f79102fd7ea7422f4759df5bf7f6331d550245e3f1"
        "bcf6a30e3b29110d85e0ca16f9f6ae7a000000000000000000000000000000000f10e1eb3c1e53d2ad9cf2d398b2dc22c5842fab0a74b174"
        "f691a7e914975da3564d835cd7d2982815b8ac57f507348f000000000000000000000000000000000767d1c453890f1b9110fda82f5815c2"
        "7281aba3f026ee868e4176a0654feea41a96575e0c4d58a14dbfbcc05b5010b1000000000000000000000000000000000000000000000000"
        "000000000000000200000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80"
        "dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859"
        "338764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e"
        "1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0"
        "fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845100000000000000000000000000000000"
        "00000000000000000000000000000002",
        ""},
    {"bls_g1msm_(inf+inf)", Fork::Prague, 0xc, true, 22776,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        "0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae4"
        "0caa232946c5e7e10000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000"},
    {"bls_g1msm_multiple", Fork::Prague, 0xc, true, 61992,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e1263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e30000000000000000"
        "0000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a78b8999dfbca9426"
        "00000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f81"
        "3270ac3d48868a2147b8192d77bf871b62e87859d653922725724a5c031afeabc60bcef5ff66513800000000000000000000000000000000"
        "184bb665c37ff561a89ec2122dd343f20e0f4cbcaec84e3c3052ea81d1834e192c426074b02ed3dca4e7676ce4ce48ba0000000000000000"
        "000000000000000004407b8d35af4dacc809927071fc0405218f1401a6d15af775810e4e460064bcc9468beeba82fdc751be70476c888bf3"
        "328388aff0d4a5b7dc9205abd374e7e98f3cd9f3418edb4eafda5fb16473d21600000000000000000000000000000000009769f3ab59bfd5"
        "51d53a5f846b9984c59b97d6842b20a2c565baa167945e3d026a3755b6345df8ec7e6acb6868ae6d00000000000000000000000000000000"
        "1532c00cf61aa3d0ce3e5aa20c3b531a2abd2c770a790a2613818303c6b830ffc0ecf6c357af3317b9575c567f11cd2c263dbd792f5b1be4"
        "7ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e2000000000000000000000000000000001974dbb8e6b5d20b84df7e625e2fbfec"
        "b2cdb5f77d5eae5fb2955e5ce7313cae8364bc2fff520a6c25619739c6bdcb6a0000000000000000000000000000000015f9897e11c6441e"
        "aa676de141c8d83c37aab8667173cbe1dfd6de74d11861b961dccebcd9d289ac633455dfcc7013a347b8192d77bf871b62e87859d6539227"
        "25724a5c031afeabc60bcef5ff665131000000000000000000000000000000000a7a047c4a8397b3446450642c2ac64d7239b61872c9ae7a"
        "59707a8f4f950f101e766afe58223b3bff3a19a7f754027c000000000000000000000000000000001383aebba1e4327ccff7cf9912bda0db"
        "c77de048b71ef8c8a81111d71dc33c5e3aa6edee9cf6f5fe525d50cc50b77cc9328388aff0d4a5b7dc9205abd374e7e98f3cd9f3418edb4e"
        "afda5fb16473d211000000000000000000000000000000000e7a16a975904f131682edbb03d9560d3e48214c9986bd50417a77108d13dc95"
        "7500edf96462a3d01e62dc6cd468ef11000000000000000000000000000000000ae89e677711d05c30a48d6d75e76ca9fb70fe06c6dd6ff9"
        "88683d89ccde29ac7d46c53bb97a59b1901abf1db66052db55b53c4669f19f0fc7431929bc0363d7d8fb432435fcde2635fdba334424e9f5",
        "00000000000000000000000000000000053fbdb09b6b5faa08bfe7b7069454247ad4d8bd57e90e2d2ebaa04003dcf110aa83072c07f480ab"
        "2107cca2ccff6091000000000000000000000000000000001654537b7c96fe64d13906066679c3d45808cb666452b55d1b909c230cc4b423"
        "c3f932c58754b9b762dc49fcc825522c"},
    {"bls_g1msm_multiple_with_point_at_infinity", Fork::Prague, 0xc, true, 69888,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e1263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e30000000000000000"
        "0000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a78b8999dfbca9426"
        "00000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f81"
        "3270ac3d48868a2147b8192d77bf871b62e87859d653922725724a5c031afeabc60bcef5ff66513800000000000000000000000000000000"
        "184bb665c37ff561a89ec2122dd343f20e0f4cbcaec84e3c3052ea81d1834e192c426074b02ed3dca4e7676ce4ce48ba0000000000000000"
        "000000000000000004407b8d35af4dacc809927071fc0405218f1401a6d15af775810e4e460064bcc9468beeba82fdc751be70476c888bf3"
        "328388aff0d4a5b7dc9205abd374e7e98f3cd9f3418edb4eafda5fb16473d21600000000000000000000000000000000009769f3ab59bfd5"
        "51d53a5f846b9984c59b97d6842b20a2c565baa167945e3d026a3755b6345df8ec7e6acb6868ae6d00000000000000000000000000000000"
        "1532c00cf61aa3d0ce3e5aa20c3b531a2abd2c770a790a2613818303c6b830ffc0ecf6c357af3317b9575c567f11cd2c263dbd792f5b1be4"
        "7ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e2000000000000000000000000000000001974dbb8e6b5d20b84df7e625e2fbfec"
        "b2cdb5f77d5eae5fb2955e5ce7313cae8364bc2fff520a6c25619739c6bdcb6a0000000000000000000000000000000015f9897e11c6441e"
        "aa676de141c8d83c37aab8667173cbe1dfd6de74d11861b961dccebcd9d289ac633455dfcc7013a347b8192d77bf871b62e87859d6539227"
        "25724a5c031afeabc60bcef5ff665131000000000000000000000000000000000a7a047c4a8397b3446450642c2ac64d7239b61872c9ae7a"
        "59707a8f4f950f101e766afe58223b3bff3a19a7f754027c000000000000000000000000000000001383aebba1e4327ccff7cf9912bda0db"
        "c77de048b71ef8c8a81111d71dc33c5e3aa6edee9cf6f5fe525d50cc50b77cc9328388aff0d4a5b7dc9205abd374e7e98f3cd9f3418edb4e"
        "afda5fb16473d211000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000e7a16a975904f131682edbb03d9560d3e48214c9986bd50417a77108d13dc957500edf96462a3d0"
        "1e62dc6cd468ef11000000000000000000000000000000000ae89e677711d05c30a48d6d75e76ca9fb70fe06c6dd6ff988683d89ccde29ac"
        "7d46c53bb97a59b1901abf1db66052db55b53c4669f19f0fc7431929bc0363d7d8fb432435fcde2635fdba334424e9f5",
        "00000000000000000000000000000000053fbdb09b6b5faa08bfe7b7069454247ad4d8bd57e90e2d2ebaa04003dcf110aa83072c07f480ab"
        "2107cca2ccff6091000000000000000000000000000000001654537b7c96fe64d13906066679c3d45808cb666452b55d1b909c230cc4b423"
        "c3f932c58754b9b762dc49fcc825522c"},
    {"bls_g1msm_discount_table_9", Fork::Prague, 0xc, true, 77652,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000"},
    {"bls_g1msm_(inf+inf)", Fork::Prague, 0xe, true, 45000,
     "00000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80dd726a4b30e84a36"
        "eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859338764cb58458f08"
        "1d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e1af4ae115685e60a"
        "bc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0fc9316e14268477c"
        "2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d878451000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80"
        "dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859"
        "338764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e"
        "1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0"
        "fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845100000000000000000000000000000000"
        "00000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"},
    {"bls_g2msm_multiple", Fork::Prague, 0xe, true, 112320,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f2"
        "1c278fe1462040e300000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80"
        "dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859"
        "338764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e"
        "1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0"
        "fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845147b8192d77bf871b62e87859d6539227"
        "25724a5c031afeabc60bcef5ff66513800000000000000000000000000000000108ed59fd9fae381abfd1d6bce2fd2fa220990f0f837fa30"
        "e0f27914ed6e1454db0d1ee957b219f61da6ff8be0d6441f000000000000000000000000000000000296238ea82c6d4adb3c838ee3cb2346"
        "049c90b96d602d7bb1b469b905c9228be25c627bffee872def773d5b2a2eb57d00000000000000000000000000000000033f90f6057aadac"
        "ae7963b0a0b379dd46750c1c94a6357c99b65f63b79e321ff50fe3053330911c56b6ceea08fee65600000000000000000000000000000000"
        "153606c417e59fb331b7ae6bce4fbf7c5190c33ce9402b5ebe2b70e44fca614f3f1382a3625ed5493843d0b0a652fc3f328388aff0d4a5b7"
        "dc9205abd374e7e98f3cd9f3418edb4eafda5fb16473d21600000000000000000000000000000000038af300ef34c7759a6caaa4e69363ca"
        "feed218a1f207e93b2c70d91a1263d375d6730bd6b6509dcac3ba5b567e85bf3000000000000000000000000000000000da75be60fb6aa0e"
        "9e3143e40c42796edf15685cafe0279afd2a67c3dff1c82341f17effd402e4f1af240ea90f4b659b00000000000000000000000000000000"
        "19b148cbdf163cf0894f29660d2e7bfb2b68e37d54cc83fd4e6e62c020eaa48709302ef8e746736c0e19342cc1ce3df40000000000000000"
        "00000000000000000492f4fed741b073e5a82580f7c663f9b79e036b70ab3e51162359cec4e77c78086fe879b65ca7a47d34374c8315ac5e"
        "263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e2000000000000000000000000000000000c5ae723be00e6c3"
        "f0efe184fdc0702b64588fe77dda152ab13099a3bacd3876767fa7bbad6d6fd90b3642e902b208f900000000000000000000000000000000"
        "12c8c05c1d5fc7bfa847f4d7d81e294e66b9a78bc9953990c358945e1f042eedafce608b67fdd3ab0cb2e6e263b9b1ad0000000000000000"
        "000000000000000004e77ddb3ede41b5ec4396b7421dd916efc68a358a0d7425bddd253547f2fb4830522358491827265dfc5bcc1928a569"
        "0000000000000000000000000000000011c624c56dbe154d759d021eec60fab3d8b852395a89de497e48504366feedd4662d023af447d669"
        "26a28076813dd64647b8192d77bf871b62e87859d653922725724a5c031afeabc60bcef5ff66513100000000000000000000000000000000"
        "0ea4e7c33d43e17cc516a72f76437c4bf81d8f4eac69ac355d3bf9b71b8138d55dc10fd458be115afa798b55dac34be10000000000000000"
        "00000000000000001565c2f625032d232f13121d3cfb476f45275c303a037faa255f9da62000c2c864ea881e2bcddd111edc4a3c0da3e88d"
        "00000000000000000000000000000000043b6f5fe4e52c839148dc66f2b3751e69a0f6ebb3d056d6465d50d4108543ecd956e10fa1640dfd"
        "9bc0030cc2558d28000000000000000000000000000000000f8991d2a1ad662e7b6f58ab787947f1fa607fce12dde171bc17903b012091b6"
        "57e15333e11701edcf5b63ba2a561247328388aff0d4a5b7dc9205abd374e7e98f3cd9f3418edb4eafda5fb16473d211",
        "0000000000000000000000000000000016cf5fd2c2f1b2e01cc48a6d03e8e6d7f3ad754d6c7d4000f806c18c28d8d559cf529dd159c74946"
        "a7713d1906894718000000000000000000000000000000000628d42142df8d620d1f3709ac01f382ba950eaf14c12863885af5838067deec"
        "4bb363ffda427fcbdd2b8ec6cc5784ae0000000000000000000000000000000018168dec2441ef462e9a769c782f81acdc7fa49dffebb996"
        "764ba9fa96b9200ceb5edd9e96b33c383bd042b4e6af191a000000000000000000000000000000001065aaea2c4aa1d2bee7f1e82a2138ae"
        "7016dbbade8383ad912d81eca5fb260086238f95f8cef8f2f491969d4cefa2c3"},
    {"bls_g2msm_multiple_with_point_at_infinity", Fork::Prague, 0xe, true, 127890,
     "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f2"
        "1c278fe1462040e300000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99b62b9f88d8556c80"
        "dd726a4b30e84a36eeabaf3592937f2700000000000000000000000000000000086b990f3da2aeac0a36143b7d7c824428215140db1bb859"
        "338764cb58458f081d92664f9053b50b3fbd2e4723121b68000000000000000000000000000000000f9e7ba9a86a8f7624aa2b42dcc8772e"
        "1af4ae115685e60abc2c9b90242167acef3d0be4050bf935eed7c3b6fc7ba77e000000000000000000000000000000000d22c3652d0dc6f0"
        "fc9316e14268477c2049ef772e852108d269d9c38dba1d4802e8dae479818184c08f9a569d87845147b8192d77bf871b62e87859d6539227"
        "25724a5c031afeabc60bcef5ff66513800000000000000000000000000000000108ed59fd9fae381abfd1d6bce2fd2fa220990f0f837fa30"
        "e0f27914ed6e1454db0d1ee957b219f61da6ff8be0d6441f000000000000000000000000000000000296238ea82c6d4adb3c838ee3cb2346"
        "049c90b96d602d7bb1b469b905c9228be25c627bffee872def773d5b2a2eb57d00000000000000000000000000000000033f90f6057aadac"
        "ae7963b0a0b379dd46750c1c94a6357c99b65f63b79e321ff50fe3053330911c56b6ceea08fee65600000000000000000000000000000000"
        "153606c417e59fb331b7ae6bce4fbf7c5190c33ce9402b5ebe2b70e44fca614f3f1382a3625ed5493843d0b0a652fc3f328388aff0d4a5b7"
        "dc9205abd374e7e98f3cd9f3418edb4eafda5fb16473d21600000000000000000000000000000000038af300ef34c7759a6caaa4e69363ca"
        "feed218a1f207e93b2c70d91a1263d375d6730bd6b6509dcac3ba5b567e85bf3000000000000000000000000000000000da75be60fb6aa0e"
        "9e3143e40c42796edf15685cafe0279afd2a67c3dff1c82341f17effd402e4f1af240ea90f4b659b00000000000000000000000000000000"
        "19b148cbdf163cf0894f29660d2e7bfb2b68e37d54cc83fd4e6e62c020eaa48709302ef8e746736c0e19342cc1ce3df40000000000000000"
        "00000000000000000492f4fed741b073e5a82580f7c663f9b79e036b70ab3e51162359cec4e77c78086fe879b65ca7a47d34374c8315ac5e"
        "263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e2000000000000000000000000000000000c5ae723be00e6c3"
        "f0efe184fdc0702b64588fe77dda152ab13099a3bacd3876767fa7bbad6d6fd90b3642e902b208f900000000000000000000000000000000"
        "12c8c05c1d5fc7bfa847f4d7d81e294e66b9a78bc9953990c358945e1f042eedafce608b67fdd3ab0cb2e6e263b9b1ad0000000000000000"
        "000000000000000004e77ddb3ede41b5ec4396b7421dd916efc68a358a0d7425bddd253547f2fb4830522358491827265dfc5bcc1928a569"
        "0000000000000000000000000000000011c624c56dbe154d759d021eec60fab3d8b852395a89de497e48504366feedd4662d023af447d669"
        "26a28076813dd64647b8192d77bf871b62e87859d653922725724a5c031afeabc60bcef5ff66513100000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000ea4e7c33d43e17cc516a72f76437c4bf81d8f4eac69ac355d3bf9b71b8138d55dc10fd458be115afa798b55dac34be1"
        "000000000000000000000000000000001565c2f625032d232f13121d3cfb476f45275c303a037faa255f9da62000c2c864ea881e2bcddd11"
        "1edc4a3c0da3e88d00000000000000000000000000000000043b6f5fe4e52c839148dc66f2b3751e69a0f6ebb3d056d6465d50d4108543ec"
        "d956e10fa1640dfd9bc0030cc2558d28000000000000000000000000000000000f8991d2a1ad662e7b6f58ab787947f1fa607fce12dde171"
        "bc17903b012091b657e15333e11701edcf5b63ba2a561247328388aff0d4a5b7dc9205abd374e7e98f3cd9f3418edb4eafda5fb16473d211",
        "0000000000000000000000000000000016cf5fd2c2f1b2e01cc48a6d03e8e6d7f3ad754d6c7d4000f806c18c28d8d559cf529dd159c74946"
        "a7713d1906894718000000000000000000000000000000000628d42142df8d620d1f3709ac01f382ba950eaf14c12863885af5838067deec"
        "4bb363ffda427fcbdd2b8ec6cc5784ae0000000000000000000000000000000018168dec2441ef462e9a769c782f81acdc7fa49dffebb996"
        "764ba9fa96b9200ceb5edd9e96b33c383bd042b4e6af191a000000000000000000000000000000001065aaea2c4aa1d2bee7f1e82a2138ae"
        "7016dbbade8383ad912d81eca5fb260086238f95f8cef8f2f491969d4cefa2c3"},
    {"bls_g2msm_discount_table_9", Fork::Prague, 0xe, true, 158355,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"},
    {"bls_pairing_e(0,0)", Fork::Prague, 0xf, true, 70300,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"bls_pairing_e(G1,0)", Fork::Prague, 0xf, true, 70300,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"bls_pairing_non-degeneracy_e(P,Q)!= 1", Fork::Prague, 0xf, true, 70300,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02"
        "b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65"
        "596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e11"
        "8cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b8280100000000000000000000000000000000"
        "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
        "0000000000000000000000000000000000000000000000000000000000000000"},
    {"bls_pairing_bilinearity_e(G1,G2)*e(P1,G2)*e(P1+G1,-G2)=1", Fork::Prague, 0xf, true, 135500,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02"
        "b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65"
        "596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e11"
        "8cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b8280100000000000000000000000000000000"
        "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be0000000000000000"
        "0000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a78b8999dfbca9426"
        "00000000000000000000000000000000186b28d92356c4dfec4b5201ad099dbdede3781f8998ddf929b4cd7756192185ca7b8f4ef7088f81"
        "3270ac3d48868a2100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d177"
        "0bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61a"
        "b5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351a"
        "adfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc"
        "32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000000000000000000000"
        "0a40300ce2dec9888b60690e9a41d3004fda4886854573974fab73b046d3147ba5b7a5bde85279ffede1b45b3918d82d0000000000000000"
        "000000000000000006d3d887e9f53b9ec4eb6cedf5607226754b07c01ace7834f57f3e7315faefb739e59018e22c492006190fba4a870025"
        "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bcb679afda66c73f17"
        "f9ee3837a55024f78c71363275a75d75d86bab79f74782aa0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d"
        "993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"bls_pairing_e(G1,G2)*e(G1,-G2)=1", Fork::Prague, 0xf, true, 102900,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02"
        "b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65"
        "596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e11"
        "8cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b8280100000000000000000000000000000000"
        "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be0000000000000000"
        "000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        "0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae4"
        "0caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d177"
        "0bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61a"
        "b5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bc"
        "b679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa0000000000000000000000000000000013fa4d4a0ad8b1ce"
        "186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"bls_pairing_e(aG1,bG2)=e(abG1,G2)", Fork::Prague, 0xf, true, 102900,
     "000000000000000000000000000000000491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20fd6e10c1b77654d06"
        "7c0618f6e5a7f79a0000000000000000000000000000000017cd7061575d3e8034fcea62adaa1a3bc38dca4b50e4c5c01d04dd78037c9cee"
        "914e17944ea99e7ad84278e5d49f36c4000000000000000000000000000000000bc2357c6782bbb6a078d9e171fc7a81f7bd8ca73eb485e7"
        "6317359908bb09bd372fd362a637512a9d48019b383e54890000000000000000000000000000000004b8f49c3bac0247a09487049492b0ed"
        "99cf90c56263141daa35f011330d3ced3f3ad78d252c51a3bb42fc7d8f182594000000000000000000000000000000000982d17b17404ac1"
        "98a0ff5f2dffa56a328d95ec4732d9cca9da420ec7cf716dc63d56d0f5179a8b1ec71fe0328fe88200000000000000000000000000000000"
        "147c92cb19e43943bb20c5360a6c4347411eb8ffb3d6f19cc428a8dc0cb3fd1eb3ad02b1c21e21c78f65a7691ee63de90000000000000000"
        "000000000000000016cae74dc6523e5273dbd2d9d25c53f1e2c453e6d9ba3f605021cfb514fa0bdf721b05f2200f32591d733e739fabf438"
        "000000000000000000000000000000001405df65fb71b738510b3a2fc31c33ef3d884ccc84efb1017341a368bf40727b7ad8cdc8e3fd6b0e"
        "b94102488c5cb77000000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d177"
        "0bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61a"
        "b5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bc"
        "b679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa0000000000000000000000000000000013fa4d4a0ad8b1ce"
        "186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"bls_pairing_e(G1,G2)*e(0,0)*e(G1,G2)=0", Fork::Prague, 0xf, true, 135500,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02"
        "b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65"
        "596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e11"
        "8cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b8280100000000000000000000000000000000"
        "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be0000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb0000000000000000"
        "000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
        "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbef"
        "d48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
        "334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a7"
        "6d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99"
        "cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
        "0000000000000000000000000000000000000000000000000000000000000000"},
    {"bls_pairing_extra_data", Fork::Prague, 0xf, false, -1,
     "000000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1a"
        "effb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3"
        "edd03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b"
        "02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f"
        "65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e"
        "118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000"
        "000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be00000000000000"
        "00000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6"
        "bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888a"
        "e40caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1"
        "770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b6"
        "1ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77"
        "bcb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa0000000000000000000000000000000013fa4d4a0ad8b1"
        "ce186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed",
        ""},
    {"bls_pairing_top_bytes", Fork::Prague, 0xf, false, -1,
     "1000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02"
        "b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65"
        "596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e11"
        "8cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b8280100000000000000000000000000000000"
        "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be0000000000000000"
        "000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
        "0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae4"
        "0caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d177"
        "0bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61a"
        "b5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bc"
        "b679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa0000000000000000000000000000000013fa4d4a0ad8b1ce"
        "186ed5061789213d993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed",
        ""},
    {"bls_pairing_e(G1_field_element_equal_to_modulus,G2)", Fork::Prague, 0xf, false, -1,
     "000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffff"
        "b9feffffffffaaab0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02"
        "b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65"
        "596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e11"
        "8cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b8280100000000000000000000000000000000"
        "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
        ""},
    {"bls_pairing_e(G1_not_on_curve,0)", Fork::Prague, 0xf, false, -1,
     "00000000000000000000000000000000112b98340eee2777cc3c14163dea3ec97977ac3dc5c70da32e6e87578f44912e902ccef9efe28d4a"
        "78b8999dfbca94260000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ""},
    {"bls_pairing_e(G1,G2_not_on_curve)", Fork::Prague, 0xf, false, -1,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000103121a2ceaae586d240843a398967325f8eb5a93e8fea99"
        "b62b9f88d8556c80dd726a4b30e84a36eeabaf3592937f270000000000000000000000000000000013e02b6052719f607dacd3a088274f65"
        "596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e11"
        "8cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b8280100000000000000000000000000000000"
        "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
        ""},
    {"bls_pairing_e(G1_not_in_correct_subgroup,0)", Fork::Prague, 0xf, false, -1,
     "000000000000000000000000000000000123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        "0123456789abcdef00000000000000000000000000000000193fb7cedb32b2c3adc06ec11a96bc0d661869316f5e4a577a9f7c179593987b"
        "eb4fb2ee424dbb2f5dd891e228b46c4a00000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ""},
    {"bls_pairing_e(G1,G2_not_in_correct_subgroup)", Fork::Prague, 0xf, false, -1,
     "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aef"
        "fb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
        "d03cc744a2888ae40caa232946c5e7e100000000000000000000000000000000197bfd0342bbc8bee2beced2f173e1a87be576379b343e93"
        "232d6cef98d84b1d696e5612ff283ce2cfdccb2cfb65fa0c00000000000000000000000000000000184e811f55e6f9d84d77d2f79102fd7e"
        "a7422f4759df5bf7f6331d550245e3f1bcf6a30e3b29110d85e0ca16f9f6ae7a000000000000000000000000000000000f10e1eb3c1e53d2"
        "ad9cf2d398b2dc22c5842fab0a74b174f691a7e914975da3564d835cd7d2982815b8ac57f507348f00000000000000000000000000000000"
        "0767d1c453890f1b9110fda82f5815c27281aba3f026ee868e4176a0654feea41a96575e0c4d58a14dbfbcc05b5010b1",
        ""},
    {"bls_g1map_", Fork::Prague, 0x10, true, 5500,
     "00000000000000000000000000000000156c8a6a2c184569d69a76be144b5cdc5141d2d2ca4fe341f011e25e3969c55ad9e9b9ce2eb833c8"
        "1a908e5fa4ac5f03",
        "00000000000000000000000000000000184bb665c37ff561a89ec2122dd343f20e0f4cbcaec84e3c3052ea81d1834e192c426074b02ed3dc"
        "a4e7676ce4ce48ba0000000000000000000000000000000004407b8d35af4dacc809927071fc0405218f1401a6d15af775810e4e460064bc"
        "c9468beeba82fdc751be70476c888bf3"},
    {"bls_g1map_616263", Fork::Prague, 0x10, true, 5500,
     "00000000000000000000000000000000147e1ed29f06e4c5079b9d14fc89d2820d32419b990c1c7bb7dbea2a36a045124b31ffbde7c99329"
        "c05c559af1c6cc82",
        "00000000000000000000000000000000009769f3ab59bfd551d53a5f846b9984c59b97d6842b20a2c565baa167945e3d026a3755b6345df8"
        "ec7e6acb6868ae6d000000000000000000000000000000001532c00cf61aa3d0ce3e5aa20c3b531a2abd2c770a790a2613818303c6b830ff"
        "c0ecf6c357af3317b9575c567f11cd2c"},
    {"bls_g1map_6162636465663031", Fork::Prague, 0x10, true, 5500,
     "0000000000000000000000000000000004090815ad598a06897dd89bcda860f25837d54e897298ce31e6947378134d3761dc59a572154963"
        "e8c954919ecfa82d",
        "000000000000000000000000000000001974dbb8e6b5d20b84df7e625e2fbfecb2cdb5f77d5eae5fb2955e5ce7313cae8364bc2fff520a6c"
        "25619739c6bdcb6a0000000000000000000000000000000015f9897e11c6441eaa676de141c8d83c37aab8667173cbe1dfd6de74d11861b9"
        "61dccebcd9d289ac633455dfcc7013a3"},
    {"bls_g1map_713132385f717171", Fork::Prague, 0x10, true, 5500,
     "0000000000000000000000000000000008dccd088ca55b8bfbc96fb50bb25c592faa867a8bb78d4e94a8cc2c92306190244532e91feba2b7"
        "fed977e3c3bb5a1f",
        "000000000000000000000000000000000a7a047c4a8397b3446450642c2ac64d7239b61872c9ae7a59707a8f4f950f101e766afe58223b3b"
        "ff3a19a7f754027c000000000000000000000000000000001383aebba1e4327ccff7cf9912bda0dbc77de048b71ef8c8a81111d71dc33c5e"
        "3aa6edee9cf6f5fe525d50cc50b77cc9"},
    {"bls_g1map_613531325f616161", Fork::Prague, 0x10, true, 5500,
     "000000000000000000000000000000000dd824886d2123a96447f6c56e3a3fa992fbfefdba17b6673f9f630ff19e4d326529db37e1c1be43"
        "f905bf9202e0278d",
        "000000000000000000000000000000000e7a16a975904f131682edbb03d9560d3e48214c9986bd50417a77108d13dc957500edf96462a3d0"
        "1e62dc6cd468ef11000000000000000000000000000000000ae89e677711d05c30a48d6d75e76ca9fb70fe06c6dd6ff988683d89ccde29ac"
        "7d46c53bb97a59b1901abf1db66052db"},
    {"bls_mapg1_empty_input", Fork::Prague, 0x10, false, -1,
     "",
        ""},
    {"bls_mapg1_short_input", Fork::Prague, 0x10, false, -1,
     "00000000000000000000000000000000156c8a6a2c184569d69a76be144b5cdc5141d2d2ca4fe341f011e25e3969c55ad9e9b9ce2eb833c8"
        "1a908e5fa4ac5f",
        ""},
    {"bls_mapg1_large_input", Fork::Prague, 0x10, false, -1,
     "0000000000000000000000000000000000156c8a6a2c184569d69a76be144b5cdc5141d2d2ca4fe341f011e25e3969c55ad9e9b9ce2eb833"
        "c81a908e5fa4ac5f03",
        ""},
    {"bls_mapg1_top_bytes", Fork::Prague, 0x10, false, -1,
     "1000000000000000000000000000000000156c8a6a2c184569d69a76be144b5cdc5141d2d2ca4fe341f011e25e3969c55ad9e9b9ce2eb833"
        "c81a908e5fa4ac5f",
        ""},
    {"bls_invalid_fq_element", Fork::Prague, 0x10, false, -1,
     "000000000000000000000000000000002f6d9c5465982c0421b61e74579709b3b5b91e57bdd4f6015742b4ff301abb7ef895b9cce00c33c7"
        "d48f8e5fa4ac09ae",
        ""},
    {"bls_g2map_", Fork::Prague, 0x11, true, 23800,
     "0000000000000000000000000000000007355d25caf6e7f2f0cb2812ca0e513bd026ed09dda65b177500fa31714e09ea0ded3a078b526bed"
        "3307f804d4b93b040000000000000000000000000000000002829ce3c021339ccb5caf3e187f6370e1e2a311dec9b75363117063ab201560"
        "3ff52c3d3b98f19c2f65575e99e8b78c",
        "0000000000000000000000000000000000e7f4568a82b4b7dc1f14c6aaa055edf51502319c723c4dc2688c7fe5944c213f51032808239651"
        "5734b6612c4e7bb700000000000000000000000000000000126b855e9e69b1f691f816e48ac6977664d24d99f8724868a184186469ddfd46"
        "17367e94527d4b74fc86413483afb35b000000000000000000000000000000000caead0fd7b6176c01436833c79d305c78be307da5f6af6c"
        "133c47311def6ff1e0babf57a0fb5539fce7ee12407b0a42000000000000000000000000000000001498aadcf7ae2b345243e281ae076df6"
        "de84455d766ab6fcdaad71fab60abb2e8b980a440043cd305db09d283c895e3d"},
    {"bls_g2map_616263", Fork::Prague, 0x11, true, 23800,
     "00000000000000000000000000000000138879a9559e24cecee8697b8b4ad32cced053138ab913b99872772dc753a2967ed50aabc907937a"
        "efb2439ba06cc50c000000000000000000000000000000000a1ae7999ea9bab1dcc9ef8887a6cb6e8f1e22566015428d220b7eec90ffa70a"
        "d1f624018a9ad11e78d588bd3617f9f2",
        "00000000000000000000000000000000108ed59fd9fae381abfd1d6bce2fd2fa220990f0f837fa30e0f27914ed6e1454db0d1ee957b219f6"
        "1da6ff8be0d6441f000000000000000000000000000000000296238ea82c6d4adb3c838ee3cb2346049c90b96d602d7bb1b469b905c9228b"
        "e25c627bffee872def773d5b2a2eb57d00000000000000000000000000000000033f90f6057aadacae7963b0a0b379dd46750c1c94a6357c"
        "99b65f63b79e321ff50fe3053330911c56b6ceea08fee65600000000000000000000000000000000153606c417e59fb331b7ae6bce4fbf7c"
        "5190c33ce9402b5ebe2b70e44fca614f3f1382a3625ed5493843d0b0a652fc3f"},
    {"bls_g2map_6162636465663031", Fork::Prague, 0x11, true, 23800,
     "0000000000000000000000000000000018c16fe362b7dbdfa102e42bdfd3e2f4e6191d479437a59db4eb716986bf08ee1f42634db66bde97"
        "d6c16bbfd342b3b8000000000000000000000000000000000e37812ce1b146d998d5f92bdd5ada2a31bfd63dfe18311aa91637b5f279dd04"
        "5763166aa1615e46a50d8d8f475f184e",
        "00000000000000000000000000000000038af300ef34c7759a6caaa4e69363cafeed218a1f207e93b2c70d91a1263d375d6730bd6b6509dc"
        "ac3ba5b567e85bf3000000000000000000000000000000000da75be60fb6aa0e9e3143e40c42796edf15685cafe0279afd2a67c3dff1c823"
        "41f17effd402e4f1af240ea90f4b659b0000000000000000000000000000000019b148cbdf163cf0894f29660d2e7bfb2b68e37d54cc83fd"
        "4e6e62c020eaa48709302ef8e746736c0e19342cc1ce3df4000000000000000000000000000000000492f4fed741b073e5a82580f7c663f9"
        "b79e036b70ab3e51162359cec4e77c78086fe879b65ca7a47d34374c8315ac5e"},
    {"bls_g2map_713132385f717171", Fork::Prague, 0x11, true, 23800,
     "0000000000000000000000000000000008d4a0997b9d52fecf99427abb721f0fa779479963315fe21c6445250de7183e3f63bfdf86570da8"
        "929489e421d4ee950000000000000000000000000000000016cb4ccad91ec95aab070f22043916cd6a59c4ca94097f7f510043d48515526d"
        "c8eaaea27e586f09151ae613688d5a89",
        "000000000000000000000000000000000c5ae723be00e6c3f0efe184fdc0702b64588fe77dda152ab13099a3bacd3876767fa7bbad6d6fd9"
        "0b3642e902b208f90000000000000000000000000000000012c8c05c1d5fc7bfa847f4d7d81e294e66b9a78bc9953990c358945e1f042eed"
        "afce608b67fdd3ab0cb2e6e263b9b1ad0000000000000000000000000000000004e77ddb3ede41b5ec4396b7421dd916efc68a358a0d7425"
        "bddd253547f2fb4830522358491827265dfc5bcc1928a5690000000000000000000000000000000011c624c56dbe154d759d021eec60fab3"
        "d8b852395a89de497e48504366feedd4662d023af447d66926a28076813dd646"},
    {"bls_g2map_613531325f616161", Fork::Prague, 0x11, true, 23800,
     "0000000000000000000000000000000003f80ce4ff0ca2f576d797a3660e3f65b274285c054feccc3215c879e2c0589d376e83ede13f93c3"
        "2f05da0f68fd6a1000000000000000000000000000000000006488a837c5413746d868d1efb7232724da10eca410b07d8b505b9363bdccf0"
        "a1fc0029bad07d65b15ccfe6dd25e20d",
        "000000000000000000000000000000000ea4e7c33d43e17cc516a72f76437c4bf81d8f4eac69ac355d3bf9b71b8138d55dc10fd458be115a"
        "fa798b55dac34be1000000000000000000000000000000001565c2f625032d232f13121d3cfb476f45275c303a037faa255f9da62000c2c8"
        "64ea881e2bcddd111edc4a3c0da3e88d00000000000000000000000000000000043b6f5fe4e52c839148dc66f2b3751e69a0f6ebb3d056d6"
        "465d50d4108543ecd956e10fa1640dfd9bc0030cc2558d28000000000000000000000000000000000f8991d2a1ad662e7b6f58ab787947f1"
        "fa607fce12dde171bc17903b012091b657e15333e11701edcf5b63ba2a561247"},
    {"bls_mapg2_empty_input", Fork::Prague, 0x11, false, -1,
     "",
        ""},
    {"bls_mapg2_short_input", Fork::Prague, 0x11, false, -1,
     "0000000000000000000000000000000007355d25caf6e7f2f0cb2812ca0e513bd026ed09dda65b177500fa31714e09ea0ded3a078b526bed"
        "3307f804d4b93b040000000000000000000000000000000002829ce3c021339ccb5caf3e187f6370e1e2a311dec9b75363117063ab201560"
        "3ff52c3d3b98f19c2f65575e99e8b7",
        ""},
    {"bls_mapg2_long_input", Fork::Prague, 0x11, false, -1,
     "000000000000000000000000000000000007355d25caf6e7f2f0cb2812ca0e513bd026ed09dda65b177500fa31714e09ea0ded3a078b526b"
        "ed3307f804d4b93b040000000000000000000000000000000002829ce3c021339ccb5caf3e187f6370e1e2a311dec9b75363117063ab2015"
        "603ff52c3d3b98f19c2f65575e99e8b78c",
        ""},
    {"bls_mapg2_top_bytes", Fork::Prague, 0x11, false, -1,
     "000000000000000000000000000000000007355d25caf6e7f2f0cb2812ca0e513bd026ed09dda65b177500fa31714e09ea0ded3a078b526b"
        "ed3307f804d4b93b040000000000000000000000000000000002829ce3c021339ccb5caf3e187f6370e1e2a311dec9b75363117063ab2015"
        "603ff52c3d3b98f19c2f65575e99e8b7",
        ""},
    {"bls_mapg2_invalid_fq_element", Fork::Prague, 0x11, false, -1,
     "0000000000000000000000000000000021366f100476ce8d3be6cfc90d59fe13349e388ed12b6dd6dc31ccd267ff000e2c993a063ca66bec"
        "ed06f804d4b8e5af0000000000000000000000000000000002829ce3c021339ccb5caf3e187f6370e1e2a311dec9b75363117063ab201560"
        "3ff52c3d3b98f19c2f65575e99e8b78c",
        ""},
    {"p256 wycheproof/ecdsa_secp256r1_sha256_p1363_test.json EcdsaP1363Verify SHA-256 #1: signature m", Fork::Osaka, 0x100, true, 6900,
     "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050232ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859"
        "b8cc6af9bd5c2e184cd60b855d442f5b3c7b11eb6c4e0ae7525fe710fab9aa7c77a67f79e6fadd762927b10512bae3eddcfe467828128bad"
        "2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"p256 wycheproof/ecdsa_secp256r1_sha256_p1363_test.json EcdsaP1363Verify SHA-256 #58: Edge case ", Fork::Osaka, 0x100, true, 6900,
     "70239dd877f7c944c422f44dea4ed1a52f2627416faf2f072fa50c772ed6f80764a1aab5000d0e804f3e2fc02bdee9be8ff312334e2ba16d"
        "11547c97711c898e6af015971cc30be6d1a206d4e013e0997772a2f91d73286ffd683b9bb2cf4f1b2927b10512bae3eddcfe467828128bad"
        "2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"p256 wycheproof/ecdsa_secp256r1_sha256_p1363_test.json EcdsaP1363Verify SHA-256 #59: special ca", Fork::Osaka, 0x100, true, 6900,
     "00000000690ed426ccf17803ebe2bd0884bcd58a1bb5e7477ead3645f356e7a916aea964a2f6506d6f78c81c91fc7e8bded7d397738448de"
        "1e19a0ec580bf266252cd762130c6667cfe8b7bc47d27d78391e8e80c578d1cd38c3ff033be928e92927b10512bae3eddcfe467828128bad"
        "2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"p256 wycheproof/ecdsa_secp256r1_sha256_p1363_test.json EcdsaP1363Verify SHA-256 #3: Modified r ", Fork::Osaka, 0x100, true, 6900,
     "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023d45c5740946b2a147f59262ee6f5bc90bd01ed280528b62b"
        "3aed5fc93f06f739b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db2927b10512bae3eddcfe467828128bad"
        "2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
        ""},
    {"p256 wycheproof/ecdsa_secp256r1_sha256_p1363_test.json EcdsaP1363Verify SHA-256 #5: Modified r ", Fork::Osaka, 0x100, true, 6900,
     "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023d45c5741946b2a137f59262ee6f5bc91001af27a5e1117a6"
        "4733950642a3d1e8b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db2927b10512bae3eddcfe467828128bad"
        "2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
        ""},
    {"p256 wycheproof/ecdsa_secp256r1_sha256_p1363_test.json EcdsaP1363Verify SHA-256 #8: Modified r ", Fork::Osaka, 0x100, true, 6900,
     "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050232ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859"
        "b8cc6af9bd5c2e184cd60b865d442f5a3c7b11eb6c4e0ae79578ec6353a20bf783ecb4b6ea97b8252927b10512bae3eddcfe467828128bad"
        "2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
        ""},
    {"p256 wycheproof/ecdsa_secp256r1_sha256_p1363_test.json EcdsaP1363Verify SHA-256 #9: Signature w", Fork::Osaka, 0x100, true, 6900,
     "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000002927b10512bae3eddcfe467828128bad"
        "2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
        ""},
    {"modexp geth-fail-length (Prague)", Fork::Prague, 0x5, true, 200,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000022000000000000000000000000000000000000000000000000000000000000002100000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
        "000000000000000000000000000000000000000000000000000000000000000001"},
    {"modexp geth-fail-length (Osaka)", Fork::Osaka, 0x5, true, 1600,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000022000000000000000000000000000000000000000000000000000000000000002100000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
        "000000000000000000000000000000000000000000000000000000000000000001"},
    {"modexp nagydani-1-pow0x10001 (Prague)", Fork::Prague, 0x5, true, 341,
     "0000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000"
        "00000000000000030000000000000000000000000000000000000000000000000000000000000040e09ad9675465c53a109fac66a445c91b"
        "292d2bb2c5268addb30cd82f80fcb0033ff97c80a5fc6f39193ae969c6ede6710a6b7ac27078a06d90ef1c72e5c85fb5010001fc9e1f6beb"
        "81516545975218075ec2af118cd8798df6e08a147c60fd6095ac2bb02c2908cf4dd7c81f11c289e4bce98f3553768f392a80ce22bf5c4f4a"
        "248c6b",
        "c36d804180c35d4426b57b50c5bfcca5c01856d104564cd513b461d3c8b8409128a5573e416d0ebe38f5f736766d9dc27143e4da981dfa4d"
        "67f7dc474cbee6d2"},
    {"modexp nagydani-1-pow0x10001 (Osaka)", Fork::Osaka, 0x5, true, 2048,
     "0000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000"
        "00000000000000030000000000000000000000000000000000000000000000000000000000000040e09ad9675465c53a109fac66a445c91b"
        "292d2bb2c5268addb30cd82f80fcb0033ff97c80a5fc6f39193ae969c6ede6710a6b7ac27078a06d90ef1c72e5c85fb5010001fc9e1f6beb"
        "81516545975218075ec2af118cd8798df6e08a147c60fd6095ac2bb02c2908cf4dd7c81f11c289e4bce98f3553768f392a80ce22bf5c4f4a"
        "248c6b",
        "c36d804180c35d4426b57b50c5bfcca5c01856d104564cd513b461d3c8b8409128a5573e416d0ebe38f5f736766d9dc27143e4da981dfa4d"
        "67f7dc474cbee6d2"},
    {"modexp guido-4-even (Prague)", Fork::Prague, 0x5, true, 1026,
     "0000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000"
        "0000000000000181000000000000000000000000000000000000000000000000000000000000000801ffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ff2cffffffffffffffffffffffffffffffffffffffffffffffffffffffff3b10000000006c01ffffffffffffffffffffffffffffffffffff"
        "ffffffffffdffffb97ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3bffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffebafd93b37ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffc5bb6affffffff3fffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff2a",
        "0000000000000001"},
    {"modexp guido-4-even (Osaka)", Fork::Osaka, 0x5, true, 94448,
     "0000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000"
        "0000000000000181000000000000000000000000000000000000000000000000000000000000000801ffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ff2cffffffffffffffffffffffffffffffffffffffffffffffffffffffff3b10000000006c01ffffffffffffffffffffffffffffffffffff"
        "ffffffffffdffffb97ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3bffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffebafd93b37ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffc5bb6affffffff3fffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff2a",
        "0000000000000001"},
    {"modexp marcin-3-balanced (Prague)", Fork::Prague, 0x5, true, 1360,
     "0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000"
        "00000000000000200000000000000000000000000000000000000000000000000000000000000020e8e77626586f73b955364c7b4bbf0bb7"
        "f7685ebd40e852b164633a4acbd3244cfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01681d2220bfea4"
        "bb888a5543db8c0916274ddb1ea93b144c042c01d8164c95",
        "2d3feee20d394af68dd6744b86a8aca6a4a0b7f01bbcd3c3eec768245ca6acee"},
    {"modexp marcin-3-balanced (Osaka)", Fork::Osaka, 0x5, true, 4080,
     "0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000"
        "00000000000000200000000000000000000000000000000000000000000000000000000000000020e8e77626586f73b955364c7b4bbf0bb7"
        "f7685ebd40e852b164633a4acbd3244cfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01681d2220bfea4"
        "bb888a5543db8c0916274ddb1ea93b144c042c01d8164c95",
        "2d3feee20d394af68dd6744b86a8aca6a4a0b7f01bbcd3c3eec768245ca6acee"},
    {"modexp zero-exponent-64bytes (Prague)", Fork::Prague, 0x5, true, 1365,
     "0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000"
        "000000000000004000000000000000000000000000000000000000000000000000000000000000208d74b1229cc36912165d7ed62334d5ce"
        "0683ad12dbade86cdbd705f46693d6c000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000008f70e8f94c5ad28ed971e258ea3854ebf57131ae4c842e5cafe1c70db8272caf",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"modexp zero-exponent-64bytes (Osaka)", Fork::Osaka, 0x5, true, 8192,
     "0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000"
        "000000000000004000000000000000000000000000000000000000000000000000000000000000208d74b1229cc36912165d7ed62334d5ce"
        "0683ad12dbade86cdbd705f46693d6c000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000008f70e8f94c5ad28ed971e258ea3854ebf57131ae4c842e5cafe1c70db8272caf",
        "0000000000000000000000000000000000000000000000000000000000000001"},
    {"modexp unequal-base-mod-lengths (Prague)", Fork::Prague, 0x5, true, 3060,
     "0000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000"
        "000000000000002000000000000000000000000000000000000000000000000000000000000000309a06db9abffebe2e2b14531c3b729b4c"
        "9f74a890a1b86e4e8ee728507536b4d20dd5982acdfd508a8c4549fd0622e6266d59d0ad387eaa9163aeb746c8a37aed45f17f97015c19a1"
        "e086c28caa1d0a499bb63b3e0d4e1cff87319d07e3195581",
        "348b4411d0bf6337d3061169eca6114b54c5c22adbc453834b11e16fc54c73d9c7f34047b0585ab6a11609104235dd91"},
    {"modexp unequal-base-mod-lengths (Osaka)", Fork::Osaka, 0x5, true, 18360,
     "0000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000"
        "000000000000002000000000000000000000000000000000000000000000000000000000000000309a06db9abffebe2e2b14531c3b729b4c"
        "9f74a890a1b86e4e8ee728507536b4d20dd5982acdfd508a8c4549fd0622e6266d59d0ad387eaa9163aeb746c8a37aed45f17f97015c19a1"
        "e086c28caa1d0a499bb63b3e0d4e1cff87319d07e3195581",
        "348b4411d0bf6337d3061169eca6114b54c5c22adbc453834b11e16fc54c73d9c7f34047b0585ab6a11609104235dd91"},
    {"modexp zero-length-base-mod (Prague)", Fork::Prague, 0x5, true, 200,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000200000000000000000000000000000000000000000000000000000000000000000660bfd6246b7f481d4a9955bb2bd9ee9"
        "70e21063193ae484c413aea066fc949d",
        ""},
    {"modexp zero-length-base-mod (Osaka)", Fork::Osaka, 0x5, true, 4064,
     "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000200000000000000000000000000000000000000000000000000000000000000000660bfd6246b7f481d4a9955bb2bd9ee9"
        "70e21063193ae484c413aea066fc949d",
        ""},
    {"modexp 33byte-exponent-last-2bytes-ff (Prague)", Fork::Prague, 0x5, true, 200,
     "0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000"
        "0000000000000021000000000000000000000000000000000000000000000000000000000000002014fadab683b091c9cbde019f7a0bdc68"
        "a433530323e969b1b258d622c620f84900000000000000000000000000000000000000000000000000000000000000ffffa99f6f95feb7ac"
        "53b4ff1bfed874e4f0855076c182570be582a570356f70e930",
        "5ae98cd73052457257f43b007755e469d1867fbafa6abfd1db32fd8f0851c3d9"},
    {"modexp 33byte-exponent-last-2bytes-ff (Osaka)", Fork::Osaka, 0x5, true, 500,
     "0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000"
        "0000000000000021000000000000000000000000000000000000000000000000000000000000002014fadab683b091c9cbde019f7a0bdc68"
        "a433530323e969b1b258d622c620f84900000000000000000000000000000000000000000000000000000000000000ffffa99f6f95feb7ac"
        "53b4ff1bfed874e4f0855076c182570be582a570356f70e930",
        "5ae98cd73052457257f43b007755e469d1867fbafa6abfd1db32fd8f0851c3d9"},
    {"kzg verify_kzg_proof_case_correct_proof_02e696ada7d4631d", Fork::Cancun, 0xa, true, 50000,
     "010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014000000000000000000000000000000000000000000000000"
        "00000000000000020000000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000c00000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000100073eda753299d7d483339d80809a1d80553bda402fffe5bfe"
        "ffffffff00000001"},
    {"kzg verify_kzg_proof_case_correct_proof_05c1f3685f3393f0", Fork::Cancun, 0xa, true, 50000,
     "01cf45213dd7b4716864d378f3c6d861467987e4d94b7f79a1f814a697e38637564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96"
        "e206da11a5d363060000000000000000000000000000000000000000000000000000000000000002a572cbea904d67468808c8eb50a9450c"
        "9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4ec00000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000100073eda753299d7d483339d80809a1d80553bda402fffe5bfe"
        "ffffffff00000001"},
    {"kzg verify_kzg_proof_case_incorrect_proof_02e696ada7d4631d", Fork::Cancun, 0xa, false, -1,
     "010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014000000000000000000000000000000000000000000000000"
        "00000000000000020000000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000097f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905"
        "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
        ""},
    {"kzg verify_kzg_proof_case_incorrect_proof_05c1f3685f3393f0", Fork::Cancun, 0xa, false, -1,
     "01cf45213dd7b4716864d378f3c6d861467987e4d94b7f79a1f814a697e38637564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96"
        "e206da11a5d363060000000000000000000000000000000000000000000000000000000000000002a572cbea904d67468808c8eb50a9450c"
        "9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905"
        "a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
        ""},
    {"kzg verify_kzg_proof_case_invalid_commitment_32afa9561a4b3b91", Fork::Cancun, 0xa, false, -1,
     "016564752c546f453adeb98716f70a1167a34ffcc8aa605e2f3b0e0dbd8804f4000000000000000000000000000000000000000000000000"
        "00000000000000011824b159acc5056f998c4fefecbc4ff55884b7fa0003480200000001fffffffe8123456789abcdef0123456789abcdef"
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefb0c829a8d2d3405304fecbea193e6c67f7c3912a6adc7c37"
        "37ad3f8a3b750425c1531a7426f03033a3994bc82a10609f",
        ""},
};
} // namespace

// Run before the first valid vector initializes the process-wide setup.
TEST_CASE(precompile_kzg_setup_retry) {
    for (const Vector& v : kVectors) {
        if (v.addr != 10 || !v.ok) continue;
        const char* key = "GUILLOTINE_KZG_TRUSTED_SETUP";
        const char* old = std::getenv(key);
        const std::string saved = old ? old : "";
        const bool present = old != nullptr;
        CHECK_EQ(setenv(key, "/dev/null/missing-setup", 1), 0);
        bool failed = false;
        try {
            (void)run(v.fork, v.addr, v.input);
        } catch (const std::runtime_error&) {
            failed = true;
        }
        CHECK_EQ(present ? setenv(key, saved.c_str(), 1) : unsetenv(key), 0);
        CHECK(failed);
        const auto result = run(v.fork, v.addr, v.input);
        CHECK(result.ok && result.out == v.expected);
        return;
    }
    CHECK(false);
}

TEST_CASE(precompile_eest_vectors) {
    for (const Vector& v : kVectors) {
        const auto in = gtest::unhex(v.input);
        const Run r = run(v.fork, v.addr, in);
        const bool good = r.ok == v.ok && (!v.ok || (r.out == v.expected && static_cast<int64_t>(r.gas) == v.gas));
        CHECK(good);
        if (!good)
            std::fprintf(stderr, "  vector %s: ok=%d gas=%llu out=%.80s\n", v.name, r.ok,
                         static_cast<unsigned long long>(r.gas), r.out.c_str());
        // One unit of gas short of the price always fails.
        if (v.ok && v.gas > 0) CHECK(!run(v.fork, v.addr, in, static_cast<uint64_t>(v.gas) - 1).ok);
    }
}

TEST_CASE(precompile_never_throws_on_arbitrary_lengths) {
    // Every active precompile at Osaka, lengths 0..600 of a fixed pseudo-random pattern.
    const unsigned idxs[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x100};
    std::vector<uint8_t> buf(600);
    uint32_t x = 12345;
    for (auto& b : buf) {
        x = x * 1103515245u + 12345u;
        b = static_cast<uint8_t>(x >> 16);
    }
    int ran = 0;
    for (unsigned idx : idxs) {
        for (size_t len = 0; len <= buf.size(); len += (idx == 5 ? 37 : 1)) {
            std::vector<uint8_t> in(buf.begin(), buf.begin() + static_cast<long>(len));
            if (idx == 5 && in.size() >= 96) {
                // Keep modexp lengths small so the fuzz loop stays fast.
                for (int w = 0; w < 3; ++w) {
                    std::memset(in.data() + 32 * w, 0, 31);
                    in[32 * w + 31] &= 0x3f;
                }
            }
            std::vector<uint8_t> out;
            const Addr a(idx);
            const pc::Result r = pc::execute(Fork::Osaka, a.b, in, 10'000'000, out);
            if (!r.ok) CHECK(out.empty());
            ++ran;
        }
    }
    CHECK(ran > 0);
}
