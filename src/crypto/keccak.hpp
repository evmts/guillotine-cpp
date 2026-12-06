// Keccak-256 (the pre-NIST padding variant used by Ethereum).
#pragma once
#include <cstddef>
#include <cstdint>

namespace guillotine {

void keccak256(const uint8_t* data, size_t len, uint8_t out[32]) noexcept;

// Keccak-256 of exactly 32 or 64 bytes: a single absorb block with the padding folded in.
void keccak256_32(const uint8_t in[32], uint8_t out[32]) noexcept;
void keccak256_64(const uint8_t in[64], uint8_t out[32]) noexcept;

} // namespace guillotine
