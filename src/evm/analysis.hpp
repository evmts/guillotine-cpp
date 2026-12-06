// Tier 1 dispatch schedule: a flat stream of handler pointers with inline immediates.
#pragma once
#include <cstdint>
#include <memory>
#include <vector>
#ifdef GUILLOTINE_TRACE
#include <unordered_map>
#endif

#include "base/fork.hpp"
#include "base/types.hpp"

namespace guillotine {

struct Frame;
union Item;

// Every handler in both tiers shares this signature and tail-calls the next one. The
// `preserve_none` convention keeps (ip, sp, gas, frame) and the four limbs of the cached
// top-of-stack word in registers across the whole dispatch chain.
//   ip:  Tier 1: the current Item; Tier 0: the current bytecode byte (cast).
//   sp:  the stack slot of the top element; its contents are stale because the top lives in t0..t3.
using Handler = void (__attribute__((preserve_none)) *)(const Item* ip, u256* sp, int64_t gas, Frame* f, uint64_t t0,
                                                         uint64_t t1, uint64_t t2, uint64_t t3);

struct BlockInfo {
    uint32_t gas; // static gas of every instruction in the basic block
    // The block runs without further stack checks when the entry height h satisfies
    // req <= h <= req + span, i.e. (h - req) as an unsigned value is at most span.
    uint16_t req;  // stack items the block needs on entry
    uint16_t span; // 1024 - (maximum growth inside the block) - req
};

union Item {
    Handler fn;
    uint64_t u;
    const Item* target;
    Item* patch;
    BlockInfo blk;
};
static_assert(sizeof(Item) == 8);

struct Program {
#ifdef GUILLOTINE_TRACE
    // Fused handler address -> packed constituent opcodes (PUSH widths normalized).
    std::unordered_map<const Item*, uint64_t> trace_fusions;
#endif
    // Region buffers retain their addresses while nested calls compile more code.
    std::vector<std::vector<Item>> regions;
    uint32_t item_count = 0;
    const Item* entry = nullptr; // block at offset 0, which need not be a JUMPDEST
    bool partial = false;
    // Direct links for compiled JUMPDESTs only.
    std::unique_ptr<const Item*[]> jump_map;
    uint32_t code_size = 0;
    uint32_t fused = 0; // superinstructions emitted (observability)
};

// Single-pass analysis of `code` into a Tier 1 program.
Program* analyze(const uint8_t* code, uint32_t size, Fork fork, bool fusion);

} // namespace guillotine
