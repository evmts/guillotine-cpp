// Internal entry points shared by the precompile translation units.
// Each `run_*` function receives the raw call input, writes the return data into `out`,
// and returns false when the input is invalid (an exceptional halt for that precompile).
// Gas accounting and fork gating live in precompiles.cpp.
#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace guillotine::precompiles::detail {

using Bytes = std::span<const uint8_t>;
using Out = std::vector<uint8_t>;

// Hashes (hashes.cpp).
void sha256(const uint8_t* data, size_t len, uint8_t out[32]) noexcept;
void ripemd160(const uint8_t* data, size_t len, uint8_t out[20]) noexcept;
// BLAKE2b compression function F (EIP-152). h: 8 words, m: 16 words, t: 2 words.
void blake2b_compress(uint32_t rounds, uint64_t h[8], const uint64_t m[16], const uint64_t t[2], bool final_block) noexcept;

// secp256k1 public-key recovery (ecrecover.cpp). Writes the 32-byte padded address or nothing.
void run_ecrecover(Bytes in, Out& out) noexcept;

// P-256 verification, EIP-7951 (p256.cpp). Writes 32-byte 1 on success, nothing otherwise.
void run_p256verify(Bytes in, Out& out) noexcept;

// BN254 / alt_bn128 (bn254.cpp).
bool run_bn254_add(Bytes in, Out& out) noexcept;
bool run_bn254_mul(Bytes in, Out& out) noexcept;
bool run_bn254_pairing(Bytes in, Out& out) noexcept; // caller has checked len % 192 == 0

// BLS12-381, EIP-2537 (bls12_381.cpp). Callers have validated input lengths.
bool run_bls_g1_add(Bytes in, Out& out) noexcept;
bool run_bls_g2_add(Bytes in, Out& out) noexcept;
bool run_bls_g1_msm(Bytes in, Out& out) noexcept;
bool run_bls_g2_msm(Bytes in, Out& out) noexcept;
bool run_bls_pairing(Bytes in, Out& out) noexcept;
bool run_bls_map_fp_to_g1(Bytes in, Out& out) noexcept;
bool run_bls_map_fp2_to_g2(Bytes in, Out& out) noexcept;

// KZG point evaluation, EIP-4844 (kzg.cpp). Caller has checked len == 192.
bool run_point_evaluation(Bytes in, Out& out) noexcept;

// MODEXP (modexp.cpp). Returns false on invalid input or out of gas; sets `gas_cost`.
bool run_modexp(bool berlin, bool osaka, Bytes in, uint64_t gas_limit, uint64_t& gas_cost, Out& out) noexcept;
// Gas only, exposed for tests. Lengths saturate at UINT64_MAX.
uint64_t modexp_gas(bool berlin, bool osaka, uint64_t base_len, uint64_t exp_len, uint64_t mod_len,
                    const uint8_t exp_head[32]) noexcept;

} // namespace guillotine::precompiles::detail
