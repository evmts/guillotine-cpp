// Present only in the separately compiled observation engine.
#pragma once
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <map>
#include <unordered_map>

namespace guillotine {

struct Frame;
struct uint256;
union Item;

namespace trace {

enum class Pass { Steps, Dispatches, Opcodes };

struct Counts {
    Pass pass;
    std::FILE* out;
    uint64_t steps = 0;
    uint64_t dispatches = 0;
    uint64_t tier0_ops = 0;
    uint64_t promotions = 0;
    uint64_t blocks = 0;
    uint64_t compile_ns = 0;
    uint64_t proofs = 0;
    std::array<uint64_t, 256> opcodes{};
    std::unordered_map<uint32_t, uint64_t> trigrams;
    std::unordered_map<uint64_t, uint64_t> fusions;
    std::map<unsigned, uint64_t> precompiles;
};

extern thread_local Counts* active;
void raw(Frame& f, const uint8_t* ip, const uint256* sp, int64_t gas, const uint256& top);
void scheduled(const Frame& f, const Item* ip);
inline constexpr uint64_t kMask160Fusion = 0; // regular packed opcode keys have a leading 1
uint64_t fusion_key(const uint8_t* code, uint32_t begin, uint32_t end);

inline void proof() {
    if (active && active->pass == Pass::Dispatches) ++active->proofs;
}
inline void promoted() {
    if (active && active->pass == Pass::Dispatches) ++active->promotions;
}
inline void block_compiled() {
    if (active && active->pass == Pass::Dispatches) ++active->blocks;
}
struct CompileTimer {
    using Clock = std::chrono::steady_clock;
    Clock::time_point start = Clock::now();
    ~CompileTimer() {
        if (active && active->pass == Pass::Dispatches)
            active->compile_ns += std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count();
    }
};

} // namespace trace
} // namespace guillotine
