// RLP encoding helpers (append-style).
#pragma once
#include <cstdint>

#include "base/types.hpp"

namespace guillotine::rlp {

inline void append_length(Bytes& out, size_t len, uint8_t short_base) {
    if (len < 56) {
        out.push_back(static_cast<uint8_t>(short_base + len));
        return;
    }
    uint8_t buf[8];
    int n = 0;
    for (size_t v = len; v != 0; v >>= 8) buf[n++] = static_cast<uint8_t>(v);
    out.push_back(static_cast<uint8_t>(short_base + 55 + n));
    while (n > 0) out.push_back(buf[--n]);
}

inline void encode_bytes(Bytes& out, const uint8_t* data, size_t len) {
    if (len == 1 && data[0] < 0x80) {
        out.push_back(data[0]);
        return;
    }
    append_length(out, len, 0x80);
    out.insert(out.end(), data, data + len);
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
