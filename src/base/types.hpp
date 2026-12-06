// Fixed-size byte types and small helpers shared by every module.
#pragma once
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "base/uint256.hpp"
#include "crypto/keccak.hpp"

namespace guillotine {

using u256 = uint256;
using Bytes = std::vector<uint8_t>;
using ByteView = std::span<const uint8_t>;

struct Address {
    uint8_t b[20];

    constexpr Address() noexcept : b{} {}
    bool operator==(const Address& o) const noexcept { return std::memcmp(b, o.b, 20) == 0; }
    bool is_zero() const noexcept {
        static const uint8_t z[20] = {};
        return std::memcmp(b, z, 20) == 0;
    }
    // The low 160 bits of a word, big-endian.
    static Address from_word(const u256& v) noexcept {
        uint8_t buf[32];
        v.to_be(buf);
        Address a;
        std::memcpy(a.b, buf + 12, 20);
        return a;
    }
    u256 to_word() const noexcept {
        uint8_t buf[32] = {};
        std::memcpy(buf + 12, b, 20);
        return u256::from_be(buf);
    }
    uint64_t hash() const noexcept {
        uint64_t x, y;
        uint32_t z;
        std::memcpy(&x, b, 8);
        std::memcpy(&y, b + 8, 8);
        std::memcpy(&z, b + 16, 4);
        uint64_t h = (x ^ (y * 0x9E3779B97F4A7C15ULL)) + z;
        h ^= h >> 32;
        h *= 0xD6E8FEB86659FD93ULL;
        h ^= h >> 32;
        return h;
    }
};

struct Hash256 {
    uint8_t b[32];

    constexpr Hash256() noexcept : b{} {}
    bool operator==(const Hash256& o) const noexcept { return std::memcmp(b, o.b, 32) == 0; }
    static Hash256 from_word(const u256& v) noexcept {
        Hash256 h;
        v.to_be(h.b);
        return h;
    }
    u256 to_word() const noexcept { return u256::from_be(b); }
};

inline Hash256 keccak(ByteView data) noexcept {
    Hash256 h;
    keccak256(data.data(), data.size(), h.b);
    return h;
}

// keccak256 of the empty byte string.
inline constexpr uint8_t kEmptyCodeHashBytes[32] = {
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70};
// Root of the empty Merkle-Patricia trie: keccak256(rlp("")).
inline constexpr uint8_t kEmptyTrieRootBytes[32] = {
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e,
    0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21};

inline Hash256 empty_code_hash() noexcept {
    Hash256 h;
    std::memcpy(h.b, kEmptyCodeHashBytes, 32);
    return h;
}

// ---------------------------------------------------------------- hex

inline int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline std::string_view strip_0x(std::string_view s) noexcept {
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s.remove_prefix(2);
    return s;
}

// Parses hex (with or without 0x; an odd digit count gets a leading zero). False on a bad digit.
inline bool parse_hex(std::string_view s, Bytes& out) {
    s = strip_0x(s);
    out.clear();
    out.reserve((s.size() + 1) / 2);
    size_t i = 0;
    if (s.size() % 2 == 1) {
        const int n = hex_nibble(s[0]);
        if (n < 0) return false;
        out.push_back(static_cast<uint8_t>(n));
        i = 1;
    }
    for (; i < s.size(); i += 2) {
        const int hi = hex_nibble(s[i]), lo = hex_nibble(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>(hi << 4 | lo));
    }
    return true;
}

// Parses a hex quantity of up to 64 digits. False on a bad digit or overflow.
inline bool parse_hex_u256(std::string_view s, u256& out) {
    s = strip_0x(s);
    while (s.size() > 64 && s[0] == '0') s.remove_prefix(1);
    if (s.size() > 64) return false;
    uint8_t buf[32] = {};
    size_t pos = 64 - s.size();
    for (char c : s) {
        const int n = hex_nibble(c);
        if (n < 0) return false;
        buf[pos / 2] |= static_cast<uint8_t>(pos % 2 == 0 ? n << 4 : n);
        ++pos;
    }
    out = u256::from_be(buf);
    return true;
}

inline bool parse_hex_address(std::string_view s, Address& out) {
    s = strip_0x(s);
    if (s.size() > 40) return false;
    uint8_t buf[20] = {};
    size_t pos = 40 - s.size();
    for (char c : s) {
        const int n = hex_nibble(c);
        if (n < 0) return false;
        buf[pos / 2] |= static_cast<uint8_t>(pos % 2 == 0 ? n << 4 : n);
        ++pos;
    }
    std::memcpy(out.b, buf, 20);
    return true;
}

inline std::string to_hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.resize(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s[2 * i] = d[p[i] >> 4];
        s[2 * i + 1] = d[p[i] & 15];
    }
    return s;
}
inline std::string to_hex(ByteView v) { return to_hex(v.data(), v.size()); }

} // namespace guillotine
