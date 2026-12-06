// RLP encoding helpers (append-style).
#pragma once
#include <bit>
#include <cstdint>

#include "base/types.hpp"

namespace guillotine::rlp {

inline size_t prefix_size(size_t len) noexcept {
    return len < 56 ? 1 : 1 + (std::bit_width(len) + 7) / 8;
}

inline uint8_t* write_length(uint8_t* dst, size_t len, uint8_t short_base) noexcept {
    if (len < 56) {
        *dst++ = static_cast<uint8_t>(short_base + len);
        return dst;
    }
    const size_t bytes = (std::bit_width(len) + 7) / 8;
    *dst++ = static_cast<uint8_t>(short_base + 55 + bytes);
    for (size_t i = bytes; i != 0; --i) {
        dst[i - 1] = static_cast<uint8_t>(len);
        len >>= 8;
    }
    return dst + bytes;
}

inline void append_length(Bytes& out, size_t len, uint8_t short_base) {
    uint8_t buf[1 + sizeof(size_t)];
    const auto end = write_length(buf, len, short_base);
    out.insert(out.end(), buf, end);
}

inline void encode_bytes(Bytes& out, const uint8_t* data, size_t len) {
    if (len == 1 && data[0] < 0x80) {
        out.push_back(data[0]);
        return;
    }
    append_length(out, len, 0x80);
    if (len != 0) out.insert(out.end(), data, data + len);
}
inline void encode_bytes(Bytes& out, ByteView v) { encode_bytes(out, v.data(), v.size()); }

// Integers are big-endian with no leading zeros; zero is the empty string.
inline void encode_uint(Bytes& out, const u256& v) {
    uint8_t buf[32];
    v.to_be(buf);
    const unsigned n = byte_length(v);
    encode_bytes(out, buf + (32 - n), n);
}
inline void encode_uint(Bytes& out, uint64_t v) { encode_uint(out, u256{v}); }

// Wraps an already-encoded payload in a list header.
inline void encode_list(Bytes& out, ByteView payload) {
    append_length(out, payload.size(), 0xc0);
    out.insert(out.end(), payload.begin(), payload.end());
}

} // namespace guillotine::rlp
