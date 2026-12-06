// Merkle-Patricia trie roots: generic secure-trie root, state root, and logs hash.
#pragma once
#include <array>
#include <utility>
#include <vector>

#include "base/types.hpp"
#include "state/state.hpp"

namespace guillotine {

struct TrieEntry {
    std::array<uint8_t, 32> key; // already hashed (secure trie)
    Bytes value;                 // RLP-encoded value
};

// Root of the trie holding `entries` (sorted in place). Empty input gives the empty-trie root.
Hash256 trie_root(std::vector<TrieEntry>& entries);

// Root of the secure storage trie over an account's non-zero slots.
Hash256 storage_root(const Account& account);

// Root of the world state over existing accounts.
Hash256 state_root(const State& state);

// keccak256(rlp(logs)) as used by state tests.
Hash256 logs_hash(const State& state);

} // namespace guillotine
