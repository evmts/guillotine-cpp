// Minimal dependency-free unit-test registry.
#pragma once
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace gtest {

struct Case {
    const char* name;
    void (*fn)();
};

inline std::vector<Case>& registry() {
    static std::vector<Case> r;
    return r;
}
inline int& failures() {
    static int f = 0;
    return f;
}
inline int& checks() {
    static int c = 0;
    return c;
}

struct Registrar {
    Registrar(const char* name, void (*fn)()) { registry().push_back({name, fn}); }
};

inline std::vector<uint8_t> unhex(std::string_view s) {
    if (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s.remove_prefix(2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    std::vector<uint8_t> out(s.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) out[i] = static_cast<uint8_t>(nib(s[2 * i]) << 4 | nib(s[2 * i + 1]));
    return out;
}

inline std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(d[p[i] >> 4]);
        s.push_back(d[p[i] & 15]);
    }
    return s;
}
inline std::string hex(const std::vector<uint8_t>& v) { return hex(v.data(), v.size()); }

} // namespace gtest

#define TEST_CASE(name)                                                   \
    static void test_##name();                                            \
    static ::gtest::Registrar registrar_##name(#name, &test_##name);      \
    static void test_##name()

#define CHECK(cond)                                                                         \
    do {                                                                                    \
        ++::gtest::checks();                                                                \
        if (!(cond)) {                                                                      \
            ++::gtest::failures();                                                          \
            std::fprintf(stderr, "CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
        }                                                                                   \
    } while (0)

#define CHECK_EQ(a, b)                                                                      \
    do {                                                                                    \
        ++::gtest::checks();                                                                \
        if (!((a) == (b))) {                                                                \
            ++::gtest::failures();                                                          \
            std::fprintf(stderr, "CHECK_EQ FAILED %s:%d: %s == %s\n", __FILE__, __LINE__, #a, #b); \
        }                                                                                   \
    } while (0)
