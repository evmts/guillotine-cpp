// Checked JSON fields shared by the EEST and workload loaders.
#pragma once
#include <stdexcept>
#include <yyjson.h>
#include "base/types.hpp"

namespace guillotine::input {

[[noreturn]] inline void invalid(std::string_view field, const char* reason) {
    throw std::invalid_argument(std::string(field) + ": " + reason);
}

inline std::string_view str(yyjson_val* v, std::string_view field) {
    if (!yyjson_is_str(v)) invalid(field, "expected string");
    return {yyjson_get_str(v), yyjson_get_len(v)};
}

inline yyjson_val* array(yyjson_val* v, std::string_view field) {
    if (!yyjson_is_arr(v)) invalid(field, "expected array");
    return v;
}

inline yyjson_val* element(yyjson_val* v, size_t i, std::string_view field) {
    if (i >= yyjson_arr_size(array(v, field))) invalid(field, "index out of range");
    return yyjson_arr_get(v, i);
}

inline uint64_t index_of(yyjson_val* obj, const char* key) {
    auto* v = yyjson_obj_get(obj, key);
    if (!yyjson_is_uint(v)) invalid(key, "expected unsigned case index");
    return yyjson_get_uint(v);
}

inline u256 word(yyjson_val* v, std::string_view field) {
    if (yyjson_is_uint(v)) return u256{yyjson_get_uint(v)};
    const auto s = str(v, field);
    u256 out;
    if (strip_0x(s).empty() || !parse_hex_u256(s, out)) invalid(field, "expected uint256 quantity");
    return out;
}

inline uint64_t number(yyjson_val* v, std::string_view field) {
    const auto w = word(v, field);
    if (!w.fits_u64()) invalid(field, "expected uint64 quantity");
    return w.w[0];
}

inline Address address(yyjson_val* v, std::string_view field) {
    const auto s = str(v, field);
    Address a;
    if (strip_0x(s).size() != 40 || !parse_hex_address(s, a)) invalid(field, "expected 20-byte address");
    return a;
}

inline Bytes bytes(yyjson_val* v, std::string_view field) {
    const auto s = str(v, field);
    Bytes b;
    if (strip_0x(s).size() % 2 || !parse_hex(s, b)) invalid(field, "expected whole hex bytes");
    return b;
}

inline Hash256 hash(yyjson_val* v, std::string_view field) {
    const auto b = bytes(v, field);
    if (b.size() != 32) invalid(field, "expected 32-byte hash");
    Hash256 h;
    std::memcpy(h.b, b.data(), 32);
    return h;
}

} // namespace guillotine::input
