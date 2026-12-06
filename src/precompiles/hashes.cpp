// SHA-256 (OpenSSL, SHA-NI accelerated), RIPEMD-160, and the BLAKE2b F compression function.
#include <cstring>

#include <openssl/sha.h>

#include "precompiles/precompiles_internal.hpp"

namespace guillotine::precompiles::detail {

// The low-level SHA256_* API skips the per-call EVP provider fetch that the one-shot SHA256() does in
// OpenSSL 3. It is deprecated but present in every OpenSSL 3.x build.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
void sha256(const uint8_t* data, size_t len, uint8_t out[32]) noexcept {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, data, len);
    SHA256_Final(out, &ctx);
}
#pragma clang diagnostic pop

// ---------------------------------------------------------------- RIPEMD-160
namespace {

inline uint32_t rol32(uint32_t x, int n) noexcept { return (x << n) | (x >> (32 - n)); }

constexpr uint8_t kRL[80] = {0, 1, 2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 7,  4,  13, 1,
                             10, 6, 15, 3,  12, 0,  9,  5,  2,  14, 11, 8,  3,  10, 14, 4,  9,  15, 8,  1,
                             2,  7, 0,  6,  13, 11, 5,  12, 1,  9,  11, 10, 0,  8,  12, 4,  13, 3,  7,  15,
                             14, 5, 6,  2,  4,  0,  5,  9,  7,  12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13};
constexpr uint8_t kRR[80] = {5,  14, 7,  0, 9, 2,  11, 4,  13, 6,  15, 8,  1,  10, 3,  12, 6,  11, 3,  7,
                             0,  13, 5,  10, 14, 15, 8, 12, 4,  9,  1,  2,  15, 5,  1,  3,  7,  14, 6,  9,
                             11, 8,  12, 2,  10, 0,  4, 13, 8,  6,  4,  1,  3,  11, 15, 0,  5,  12, 2,  13,
                             9,  7,  10, 14, 12, 15, 10, 4, 1,  5,  8,  7,  6,  2,  13, 14, 0,  3,  9,  11};
constexpr uint8_t kSL[80] = {11, 14, 15, 12, 5,  8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,  7,  6,  8,  13,
                             11, 9,  7,  15, 7,  12, 15, 9,  11, 7,  13, 12, 11, 13, 6,  7,  14, 9,  13, 15,
                             14, 8,  13, 6,  5,  12, 7,  5,  11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,
                             8,  6,  5,  12, 9,  15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6};
constexpr uint8_t kSR[80] = {8,  9,  9,  11, 13, 15, 15, 5,  7,  7,  8,  11, 14, 14, 12, 6,  9,  13, 15, 7,
                             12, 8,  9,  11, 7,  7,  12, 7,  6,  15, 13, 11, 9,  7,  15, 11, 8,  6,  6,  14,
                             12, 13, 5,  14, 13, 13, 7,  5,  15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,
                             12, 5,  15, 8,  8,  5,  12, 9,  12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11};
constexpr uint32_t kKL[5] = {0x00000000u, 0x5A827999u, 0x6ED9EBA1u, 0x8F1BBCDCu, 0xA953FD4Eu};
constexpr uint32_t kKR[5] = {0x50A28BE6u, 0x5C4DD124u, 0x6D703EF3u, 0x7A6D76E9u, 0x00000000u};

inline uint32_t rf(int j, uint32_t x, uint32_t y, uint32_t z) noexcept {
    switch (j >> 4) {
    case 0: return x ^ y ^ z;
    case 1: return (x & y) | (~x & z);
    case 2: return (x | ~y) ^ z;
    case 3: return (x & z) | (y & ~z);
    default: return x ^ (y | ~z);
    }
}

void ripemd_block(uint32_t h[5], const uint8_t* blk) noexcept {
    uint32_t x[16];
    for (int i = 0; i < 16; ++i)
        x[i] = static_cast<uint32_t>(blk[4 * i]) | static_cast<uint32_t>(blk[4 * i + 1]) << 8 |
               static_cast<uint32_t>(blk[4 * i + 2]) << 16 | static_cast<uint32_t>(blk[4 * i + 3]) << 24;
    uint32_t al = h[0], bl = h[1], cl = h[2], dl = h[3], el = h[4];
    uint32_t ar = al, br = bl, cr = cl, dr = dl, er = el;
    for (int j = 0; j < 80; ++j) {
        uint32_t t = rol32(al + rf(j, bl, cl, dl) + x[kRL[j]] + kKL[j >> 4], kSL[j]) + el;
        al = el; el = dl; dl = rol32(cl, 10); cl = bl; bl = t;
        t = rol32(ar + rf(79 - j, br, cr, dr) + x[kRR[j]] + kKR[j >> 4], kSR[j]) + er;
        ar = er; er = dr; dr = rol32(cr, 10); cr = br; br = t;
    }
    const uint32_t t = h[1] + cl + dr;
    h[1] = h[2] + dl + er;
    h[2] = h[3] + el + ar;
    h[3] = h[4] + al + br;
    h[4] = h[0] + bl + cr;
    h[0] = t;
}

} // namespace

void ripemd160(const uint8_t* data, size_t len, uint8_t out[20]) noexcept {
    uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    size_t i = 0;
    for (; i + 64 <= len; i += 64) ripemd_block(h, data + i);
    uint8_t tail[128] = {};
    const size_t rem = len - i;
    if (rem) std::memcpy(tail, data + i, rem);
    tail[rem] = 0x80;
    const size_t tail_len = rem < 56 ? 64 : 128;
    const uint64_t bits = static_cast<uint64_t>(len) * 8;
    for (int b = 0; b < 8; ++b) tail[tail_len - 8 + b] = static_cast<uint8_t>(bits >> (8 * b));
    ripemd_block(h, tail);
    if (tail_len == 128) ripemd_block(h, tail + 64);
    for (int w = 0; w < 5; ++w)
        for (int b = 0; b < 4; ++b) out[4 * w + b] = static_cast<uint8_t>(h[w] >> (8 * b));
}

// ---------------------------------------------------------------- BLAKE2b F
namespace {

constexpr uint64_t kIV[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                             0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                             0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
constexpr uint8_t kSigma[10][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
};

inline uint64_t ror64(uint64_t x, int n) noexcept { return (x >> n) | (x << (64 - n)); }

#define G2B(a, b, c, d, x, y)        \
    do {                             \
        a = a + b + (x);             \
        d = ror64(d ^ a, 32);        \
        c = c + d;                   \
        b = ror64(b ^ c, 24);        \
        a = a + b + (y);             \
        d = ror64(d ^ a, 16);        \
        c = c + d;                   \
        b = ror64(b ^ c, 63);        \
    } while (0)

} // namespace

void blake2b_compress(uint32_t rounds, uint64_t h[8], const uint64_t m[16], const uint64_t t[2],
                      bool final_block) noexcept {
    uint64_t v0 = h[0], v1 = h[1], v2 = h[2], v3 = h[3], v4 = h[4], v5 = h[5], v6 = h[6], v7 = h[7];
    uint64_t v8 = kIV[0], v9 = kIV[1], v10 = kIV[2], v11 = kIV[3];
    uint64_t v12 = kIV[4] ^ t[0], v13 = kIV[5] ^ t[1], v14 = final_block ? ~kIV[6] : kIV[6], v15 = kIV[7];
    for (uint32_t r = 0; r < rounds; ++r) {
        const uint8_t* s = kSigma[r % 10];
        G2B(v0, v4, v8, v12, m[s[0]], m[s[1]]);
        G2B(v1, v5, v9, v13, m[s[2]], m[s[3]]);
        G2B(v2, v6, v10, v14, m[s[4]], m[s[5]]);
        G2B(v3, v7, v11, v15, m[s[6]], m[s[7]]);
        G2B(v0, v5, v10, v15, m[s[8]], m[s[9]]);
        G2B(v1, v6, v11, v12, m[s[10]], m[s[11]]);
        G2B(v2, v7, v8, v13, m[s[12]], m[s[13]]);
        G2B(v3, v4, v9, v14, m[s[14]], m[s[15]]);
    }
    h[0] ^= v0 ^ v8;
    h[1] ^= v1 ^ v9;
    h[2] ^= v2 ^ v10;
    h[3] ^= v3 ^ v11;
    h[4] ^= v4 ^ v12;
    h[5] ^= v5 ^ v13;
    h[6] ^= v6 ^ v14;
    h[7] ^= v7 ^ v15;
}

#undef G2B

} // namespace guillotine::precompiles::detail
