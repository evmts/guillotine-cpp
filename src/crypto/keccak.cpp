#include "crypto/keccak.hpp"

#include <cstring>

namespace guillotine {
namespace {

constexpr uint64_t kRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

[[gnu::always_inline]] inline uint64_t rol(uint64_t x, int s) noexcept { return (x << s) | (x >> (64 - s)); }

// One Keccak-f[1600] round, written row by row: each output row needs only five rotated
// lanes live at a time, so the whole round stays in registers with the state in memory.
// `c` holds the column parities of `in`; the parities of `out` are returned for the next
// round, which removes the separate theta pass.
struct Parity {
    uint64_t c0, c1, c2, c3, c4;
};

[[gnu::always_inline]] inline Parity round(const uint64_t* in, uint64_t* out, Parity c, uint64_t rc) noexcept {
    const uint64_t d0 = c.c4 ^ rol(c.c1, 1);
    const uint64_t d1 = c.c0 ^ rol(c.c2, 1);
    const uint64_t d2 = c.c1 ^ rol(c.c3, 1);
    const uint64_t d3 = c.c2 ^ rol(c.c4, 1);
    const uint64_t d4 = c.c3 ^ rol(c.c0, 1);
    Parity n{0, 0, 0, 0, 0};
    uint64_t b0, b1, b2, b3, b4, v;

#define KECCAK_ROW(row, s0, r0, s1, r1, s2, r2, s3, r3, s4, r4, iota)                                                  \
    b0 = (r0) == 0 ? (in[s0] ^ d0) : rol(in[s0] ^ d0, (r0) == 0 ? 1 : (r0));                                           \
    b1 = rol(in[s1] ^ d1, r1);                                                                                         \
    b2 = rol(in[s2] ^ d2, r2);                                                                                         \
    b3 = rol(in[s3] ^ d3, r3);                                                                                         \
    b4 = rol(in[s4] ^ d4, r4);                                                                                         \
    v = b0 ^ (~b1 & b2) ^ (iota);                                                                                      \
    out[(row)*5 + 0] = v;                                                                                              \
    n.c0 ^= v;                                                                                                         \
    v = b1 ^ (~b2 & b3);                                                                                               \
    out[(row)*5 + 1] = v;                                                                                              \
    n.c1 ^= v;                                                                                                         \
    v = b2 ^ (~b3 & b4);                                                                                               \
    out[(row)*5 + 2] = v;                                                                                              \
    n.c2 ^= v;                                                                                                         \
    v = b3 ^ (~b4 & b0);                                                                                               \
    out[(row)*5 + 3] = v;                                                                                              \
    n.c3 ^= v;                                                                                                         \
    v = b4 ^ (~b0 & b1);                                                                                               \
    out[(row)*5 + 4] = v;                                                                                              \
    n.c4 ^= v;

    // Output lane (x, y) takes input lane ((x + 3y) mod 5, x), rotated by that lane's rho offset.
    // Column x of every output row reads input column (x + 3y) mod 5, hence the d index below
    // is matched by listing sources in output-column order with their own column's d.
    // Row 0: sources (0,0) (1,1) (2,2) (3,3) (4,4)
    KECCAK_ROW(0, 0, 0, 6, 44, 12, 43, 18, 21, 24, 14, rc)
#undef KECCAK_ROW

    // Rows 1..4 read columns in a rotated order, so each lane pairs with a different d.
#define KECCAK_ROW_D(row, s0, e0, r0, s1, e1, r1, s2, e2, r2, s3, e3, r3, s4, e4, r4)                                  \
    b0 = rol(in[s0] ^ e0, r0);                                                                                         \
    b1 = rol(in[s1] ^ e1, r1);                                                                                         \
    b2 = rol(in[s2] ^ e2, r2);                                                                                         \
    b3 = rol(in[s3] ^ e3, r3);                                                                                         \
    b4 = rol(in[s4] ^ e4, r4);                                                                                         \
    v = b0 ^ (~b1 & b2);                                                                                               \
    out[(row)*5 + 0] = v;                                                                                              \
    n.c0 ^= v;                                                                                                         \
    v = b1 ^ (~b2 & b3);                                                                                               \
    out[(row)*5 + 1] = v;                                                                                              \
    n.c1 ^= v;                                                                                                         \
    v = b2 ^ (~b3 & b4);                                                                                               \
    out[(row)*5 + 2] = v;                                                                                              \
    n.c2 ^= v;                                                                                                         \
    v = b3 ^ (~b4 & b0);                                                                                               \
    out[(row)*5 + 3] = v;                                                                                              \
    n.c3 ^= v;                                                                                                         \
    v = b4 ^ (~b0 & b1);                                                                                               \
    out[(row)*5 + 4] = v;                                                                                              \
    n.c4 ^= v;

    // Row 1: sources (3,0) (4,1) (0,2) (1,3) (2,4)
    KECCAK_ROW_D(1, 3, d3, 28, 9, d4, 20, 10, d0, 3, 16, d1, 45, 22, d2, 61)
    // Row 2: sources (1,0) (2,1) (3,2) (4,3) (0,4)
    KECCAK_ROW_D(2, 1, d1, 1, 7, d2, 6, 13, d3, 25, 19, d4, 8, 20, d0, 18)
    // Row 3: sources (4,0) (0,1) (1,2) (2,3) (3,4)
    KECCAK_ROW_D(3, 4, d4, 27, 5, d0, 36, 11, d1, 10, 17, d2, 15, 23, d3, 56)
    // Row 4: sources (2,0) (3,1) (4,2) (0,3) (1,4)
    KECCAK_ROW_D(4, 2, d2, 62, 8, d3, 55, 14, d4, 39, 15, d0, 41, 21, d1, 2)
#undef KECCAK_ROW_D
    return n;
}

// Keccak-f[1600]: 24 rounds, ping-ponging between the state and a scratch buffer.
[[gnu::always_inline]] inline void keccakf(uint64_t s[25]) noexcept {
    uint64_t t[25];
    Parity c{s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20], s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21],
             s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22], s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23],
             s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24]};
    for (int r = 0; r < 24; r += 2) {
        c = round(s, t, c, kRC[r]);
        c = round(t, s, c, kRC[r + 1]);
    }
}

constexpr size_t kRate = 136;

} // namespace

void keccak256(const uint8_t* data, size_t len, uint8_t out[32]) noexcept {
    uint64_t s[25] = {};
    while (len >= kRate) {
        for (size_t i = 0; i < kRate / 8; ++i) {
            uint64_t w;
            std::memcpy(&w, data + 8 * i, 8);
            s[i] ^= w;
        }
        keccakf(s);
        data += kRate;
        len -= kRate;
    }
    uint8_t block[kRate] = {};
    if (len != 0) std::memcpy(block, data, len);
    block[len] ^= 0x01;
    block[kRate - 1] ^= 0x80;
    for (size_t i = 0; i < kRate / 8; ++i) {
        uint64_t w;
        std::memcpy(&w, block + 8 * i, 8);
        s[i] ^= w;
    }
    keccakf(s);
    std::memcpy(out, s, 32);
}

void keccak256_32(const uint8_t in[32], uint8_t out[32]) noexcept {
    uint64_t s[25] = {};
    std::memcpy(s, in, 32);
    s[4] = 0x01;
    s[16] = 0x8000000000000000ULL;
    keccakf(s);
    std::memcpy(out, s, 32);
}

void keccak256_64(const uint8_t in[64], uint8_t out[32]) noexcept {
    uint64_t s[25] = {};
    std::memcpy(s, in, 64);
    s[8] = 0x01;
    s[16] = 0x8000000000000000ULL;
    keccakf(s);
    std::memcpy(out, s, 32);
}

} // namespace guillotine
