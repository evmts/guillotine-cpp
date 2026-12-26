// Ethereum precompiled contracts 0x01..0x11 and 0x100 (P256VERIFY), Frontier through Osaka.
#pragma once
#include <cstdint>
#include <span>
#include <vector>

#include "base/fork.hpp"

namespace guillotine::precompiles {

struct Result {
    bool ok;           // false: the call fails and consumes all gas passed to it
    uint64_t gas_cost; // gas charged when ok
};

// True when `addr` is an active precompile at `fork`.
bool is_precompile(Fork fork, const uint8_t addr[20]) noexcept;

// Runs the precompile at `addr`. `output` is cleared and filled with the return data.
// Host allocation and KZG setup errors propagate as exceptions.
// Returns ok=false on out-of-gas or invalid input. The caller must check is_precompile first.
Result execute(Fork fork, const uint8_t addr[20], std::span<const uint8_t> input, uint64_t gas_limit,
               std::vector<uint8_t>& output);

} // namespace guillotine::precompiles
