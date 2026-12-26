#include "test_util.hpp"

int main(int argc, char** argv) {
    const char* filter = argc > 1 ? argv[1] : nullptr;
    int ran = 0;
    for (const auto& c : gtest::registry()) {
        if (filter && !std::strstr(c.name, filter)) continue;
        const int before = gtest::failures();
        c.fn();
        ++ran;
        if (gtest::failures() != before) std::fprintf(stderr, "FAILED: %s\n", c.name);
    }
    std::printf("UNIT TESTS: cases=%d checks=%d failures=%d\n", ran, gtest::checks(), gtest::failures());
    if (ran == 0) {
        std::fprintf(stderr, "No tests matched %s\n", filter ? filter : "(all)");
        return 1;
    }
    return gtest::failures() == 0 ? 0 : 1;
}
