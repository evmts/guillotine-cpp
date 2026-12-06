#include "trie/mpt.hpp"

#include <algorithm>

#include "trie/rlp.hpp"

namespace guillotine {
namespace {

inline uint8_t nibble(const std::array<uint8_t, 32>& key, size_t i) noexcept {
    return (i & 1) ? (key[i / 2] & 0x0f) : (key[i / 2] >> 4);
}

// Hex-prefix encoding of key nibbles [from, to).
void hex_prefix(Bytes& out, const std::array<uint8_t, 32>& key, size_t from, size_t to, bool leaf) {
    const size_t n = to - from;
    Bytes hp;
    hp.reserve(n / 2 + 1);
    uint8_t first = leaf ? 0x20 : 0x00;
    size_t i = from;
    if (n & 1) {
        first |= 0x10 | nibble(key, i);
        ++i;
    }
    hp.push_back(first);
    for (; i < to; i += 2) hp.push_back(static_cast<uint8_t>(nibble(key, i) << 4 | nibble(key, i + 1)));
    rlp::encode_bytes(out, hp);
}

// Appends a reference to a child node: the node itself when shorter than 32 bytes, else its hash.
void append_ref(Bytes& out, const Bytes& node) {
    if (node.size() < 32) {
        out.insert(out.end(), node.begin(), node.end());
    } else {
        const Hash256 h = keccak(node);
        out.push_back(0xa0);
        out.insert(out.end(), h.b, h.b + 32);
    }
}

// RLP of the node covering entries [lo, hi), all of which share their first `depth` nibbles.
Bytes encode_node(const std::vector<TrieEntry>& e, size_t lo, size_t hi, size_t depth) {
    Bytes payload;
    if (hi - lo == 1) {
        hex_prefix(payload, e[lo].key, depth, 64, true);
        rlp::encode_bytes(payload, e[lo].value);
    } else {
        size_t common = depth;
        while (common < 64 && nibble(e[lo].key, common) == nibble(e[hi - 1].key, common)) ++common;
        if (common > depth) {
            hex_prefix(payload, e[lo].key, depth, common, false);
            append_ref(payload, encode_node(e, lo, hi, common));
        } else {
            size_t i = lo;
            for (uint8_t nb = 0; nb < 16; ++nb) {
                size_t j = i;
                while (j < hi && nibble(e[j].key, depth) == nb) ++j;
                if (j == i) payload.push_back(0x80);
                else append_ref(payload, encode_node(e, i, j, depth + 1));
                i = j;
            }
            payload.push_back(0x80); // branch value: keys have a fixed length, so never set
        }
    }
    Bytes node;
    rlp::encode_list(node, payload);
    return node;
}

} // namespace

Hash256 trie_root(std::vector<TrieEntry>& entries) {
    if (entries.empty()) {
        Hash256 h;
        std::memcpy(h.b, kEmptyTrieRootBytes, 32);
        return h;
    }
    std::sort(entries.begin(), entries.end(), [](const TrieEntry& a, const TrieEntry& b) { return a.key < b.key; });
    return keccak(encode_node(entries, 0, entries.size(), 0));
}

Hash256 storage_root(const Account& account) {
    std::vector<TrieEntry> entries;
    for (const Slot& s : account.storage.slots()) {
        if (s.value.is_zero()) continue;
        TrieEntry e;
        uint8_t key[32];
        s.key.to_be(key);
        keccak256_32(key, e.key.data());
        rlp::encode_uint(e.value, s.value);
        entries.push_back(std::move(e));
    }
    return trie_root(entries);
}

Hash256 state_root(const State& state) {
    std::vector<TrieEntry> entries;
    Bytes payload;
    for (const Account& a : state.accounts()) {
        if (!a.exists) continue;
        TrieEntry e;
        keccak256(a.addr.b, 20, e.key.data());
        payload.clear();
        rlp::encode_uint(payload, a.nonce);
        rlp::encode_uint(payload, a.balance);
        const Hash256 sr = storage_root(a);
        rlp::encode_bytes(payload, sr.b, 32);
        const Hash256 ch = a.code_hash();
        rlp::encode_bytes(payload, ch.b, 32);
        rlp::encode_list(e.value, payload);
        entries.push_back(std::move(e));
    }
    return trie_root(entries);
}

Hash256 logs_hash(const State& state) {
    Bytes all, one, topics;
    for (const LogEntry& l : state.logs) {
        one.clear();
        topics.clear();
        rlp::encode_bytes(one, l.address.b, 20);
        for (unsigned i = 0; i < l.topic_count; ++i) rlp::encode_bytes(topics, l.topics[i].b, 32);
        rlp::encode_list(one, topics);
        rlp::encode_bytes(one, state.log_data.data() + l.data_offset, l.data_size);
        rlp::encode_list(all, one);
    }
    Bytes encoded;
    rlp::encode_list(encoded, all);
    return keccak(encoded);
}

} // namespace guillotine
