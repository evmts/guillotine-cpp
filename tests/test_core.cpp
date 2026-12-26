// Keccak, RLP, and Merkle-Patricia trie checks.
#include <algorithm>

#include "base/types.hpp"
#include "state/state.hpp"
#include "test_util.hpp"
#include "trie/mpt.hpp"
#include "trie/rlp.hpp"

using namespace guillotine;

TEST_CASE(keccak_known_answers) {
    uint8_t h[32];
    keccak256(nullptr, 0, h);
    CHECK_EQ(gtest::hex(h, 32), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    CHECK(std::memcmp(h, kEmptyCodeHashBytes, 32) == 0);
    keccak256(reinterpret_cast<const uint8_t*>("abc"), 3, h);
    CHECK_EQ(gtest::hex(h, 32), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");

    // The fixed-size fast paths agree with the general routine.
    uint8_t buf[300];
    for (int i = 0; i < 300; ++i) buf[i] = static_cast<uint8_t>(i * 7 + 1);
    uint8_t a[32], b[32];
    keccak256(buf, 32, a);
    keccak256_32(buf, b);
    CHECK(std::memcmp(a, b, 32) == 0);
    keccak256(buf, 64, a);
    keccak256_64(buf, b);
    CHECK(std::memcmp(a, b, 32) == 0);
    // Independently computed Keccak-256 (Ethereum padding) of repeated 'a'.
    const Bytes input(200, 'a');
    keccak256(input.data(), 135, h);
    CHECK_EQ(gtest::hex(h, 32), "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446");
    keccak256(input.data(), 136, h);
    CHECK_EQ(gtest::hex(h, 32), "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e");
    keccak256(input.data(), 137, h);
    CHECK_EQ(gtest::hex(h, 32), "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39");
    keccak256(input.data(), 200, h);
    CHECK_EQ(gtest::hex(h, 32), "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d");
}

TEST_CASE(rlp_known_encodings) {
    Bytes out;
    rlp::encode_bytes(out, reinterpret_cast<const uint8_t*>("dog"), 3);
    CHECK_EQ(gtest::hex(out), "83646f67");
    out.clear();
    rlp::encode_uint(out, uint64_t{0});
    CHECK_EQ(gtest::hex(out), "80");
    out.clear();
    rlp::encode_uint(out, uint64_t{15});
    CHECK_EQ(gtest::hex(out), "0f");
    out.clear();
    rlp::encode_uint(out, uint64_t{1024});
    CHECK_EQ(gtest::hex(out), "820400");
    out.clear();
    const std::string lorem = "Lorem ipsum dolor sit amet, consectetur adipisicing elit";
    rlp::encode_bytes(out, reinterpret_cast<const uint8_t*>(lorem.data()), lorem.size());
    CHECK_EQ(out[0], 0xb8);
    CHECK_EQ(out[1], 0x38);
    CHECK_EQ(out.size(), lorem.size() + 2);
    // [ "cat", "dog" ]
    Bytes payload;
    rlp::encode_bytes(payload, reinterpret_cast<const uint8_t*>("cat"), 3);
    rlp::encode_bytes(payload, reinterpret_cast<const uint8_t*>("dog"), 3);
    out.clear();
    rlp::encode_list(out, payload);
    CHECK_EQ(gtest::hex(out), "c88363617483646f67");
}

TEST_CASE(trie_roots) {
    std::vector<TrieEntry> none;
    const Hash256 empty = trie_root(none);
    CHECK(std::memcmp(empty.b, kEmptyTrieRootBytes, 32) == 0);
    // The empty root is keccak256(rlp("")).
    const uint8_t rlp_empty = 0x80;
    uint8_t h[32];
    keccak256(&rlp_empty, 1, h);
    CHECK(std::memcmp(h, kEmptyTrieRootBytes, 32) == 0);

    // The root does not depend on insertion order, and changes with any value.
    auto make = [](int seed, int n) {
        std::vector<TrieEntry> v;
        for (int i = 0; i < n; ++i) {
            TrieEntry e;
            const uint8_t k[2] = {static_cast<uint8_t>(i), static_cast<uint8_t>(seed)};
            keccak256(k, 2, e.key.data());
            e.value = {static_cast<uint8_t>(i + 1), static_cast<uint8_t>(seed)};
            v.push_back(e);
        }
        return v;
    };
    auto a = make(1, 200);
    auto b = make(1, 200);
    std::reverse(b.begin(), b.end());
    const Hash256 ra = trie_root(a), rb = trie_root(b);
    CHECK(ra == rb);
    auto c = make(1, 200);
    c[17].value[0] ^= 1;
    CHECK(!(trie_root(c) == ra));

    // A genesis-style state: one funded account. Known root from the Ethereum test suite
    // convention is covered by the EEST run; here the storage root must be the empty root.
    State st;
    Address addr;
    addr.b[19] = 0x42;
    Account& acct = st.create_genesis_account(addr, 0, u256{1}, {});
    CHECK(storage_root(acct) == empty);
    const Hash256 r1 = state_root(st);
    st.set_genesis_storage(acct, u256{1}, u256{2});
    CHECK(!(state_root(st) == r1));
    st.set_genesis_storage(acct, u256{1}, u256{0}); // zero slots are absent from the trie
    CHECK(state_root(st) == r1);
}

TEST_CASE(storage_memo_growth_account_replacement_and_rollback) {
    State st;
    const auto addr = Address::from_word(0x123);
    auto& a = st.create_genesis_account(addr, 1, {}, {});
    auto& b = st.create_genesis_account(Address::from_word(0x456), 1, {}, {});
    st.set_genesis_storage(a, 0, 5);
    st.set_genesis_storage(b, 0, 11);
    st.begin_transaction();
    const Checkpoint start = st.checkpoint();
    const uint32_t first = a.storage.get(0);
    CHECK(st.warm_slot(a, first));
    st.set_storage(a, first, 7);
    st.tstore(a, 0, 9);
    const Checkpoint outer = st.checkpoint();

    // Evict memo lines, force index and dense vector growth, and touch the same
    // keys in another account before replaying old index-based journal entries.
    for (uint64_t k = 0; k < 256; ++k) {
        const u256 key{k, k << 32, 42, k};
        st.tstore(a, key, k + 1);
        st.tstore(b, key, k + 2);
    }
    CHECK_EQ(a.storage.get(0), first);
    CHECK_EQ(st.tload(a, 0), u256{9});
    CHECK_EQ(st.get_storage(b.addr, 0), u256{11});
    st.tstore(a, 0, 47);
    st.set_storage(a, first, 33);
    CHECK_EQ(st.original(a.storage.at(first)), u256{5});
    st.destroy(a);
    st.touch(a);
    st.tstore(a, 17, 100); // same dense index in a replacement table
    CHECK_EQ(st.tload(a, 0), u256{});
    st.revert(outer);
    CHECK_EQ(st.tload(a, 17), u256{});
    CHECK_EQ(st.tload(a, 0), u256{9});
    CHECK_EQ(st.get_storage(addr, 0), u256{7});
    CHECK(!st.warm_slot(a, first));
    st.revert(start);
    CHECK_EQ(st.get_storage(addr, 0), u256{5});
    CHECK_EQ(st.tload(a, 0), u256{});
    CHECK(st.warm_slot(a, first));

    st.tstore(a, 0, 15);
    st.set_storage(a, first, 16);
    st.commit_all();
    st.begin_transaction();
    auto& committed = st.get(addr);
    const auto idx = committed.storage.get(0);
    CHECK_EQ(st.tload(committed, 0), u256{});
    CHECK_EQ(st.original(committed.storage.at(idx)), u256{16});
    CHECK(st.warm_slot(committed, idx));
}

TEST_CASE(log_encoding_and_nested_rollback) {
    State st;
    const Address addr = Address::from_word(1);
    const u256 stack_topics[] = {40, 30, 20, 10};
    Bytes expected_payload;
    const auto start = st.checkpoint();
    for (size_t n = 0; n <= 4; ++n) {
        for (const Bytes& data : {Bytes{}, Bytes{0x7f}, Bytes{0x80}, Bytes(55, 0xaa), Bytes(56, 0xbb), Bytes(256, 0xcc)}) {
            const std::span<const u256> topics(stack_topics, n);
            st.add_log(addr, topics, data.data(), data.size());
            Bytes expected_topics, body;
            for (auto it = topics.rbegin(); it != topics.rend(); ++it) {
                const Hash256 h = Hash256::from_word(*it);
                rlp::encode_bytes(expected_topics, h.b, 32);
            }
            rlp::encode_bytes(body, addr.b, 20);
            rlp::encode_list(body, expected_topics);
            rlp::encode_bytes(body, data);
            rlp::encode_list(expected_payload, body);
        }
    }
    Bytes encoded;
    rlp::encode_list(encoded, expected_payload);
    CHECK_EQ(st.log_count, 30u);
    CHECK_EQ(logs_hash(st), keccak(encoded));
    const auto child = st.checkpoint();
    st.add_log(addr, {}, nullptr, 0);
    CHECK_EQ(st.log_count, 31u);
    st.revert(child);
    CHECK_EQ(logs_hash(st), keccak(encoded));
    st.revert(start);
    const Bytes empty_list = {0xc0};
    CHECK_EQ(st.log_count, 0u);
    CHECK_EQ(logs_hash(st), keccak(empty_list));
}

TEST_CASE(jumpdest_local_proof_matches_forward_decode) {
    // Dense overlapping PUSH candidates force a fallback to the prefix bitmap.
    // JUMPDEST occurs both as an opcode and in immediates. Probe out of order
    // and revisit memo collisions after the decoded prefix has advanced.
    Bytes bytes(4096, 0x7f);
    for (size_t i = 0; i < bytes.size(); i += 7) bytes[i] = 0x5b;
    for (size_t i = 16; i < 200; ++i) bytes[i] = static_cast<uint8_t>(i);
    bytes.back() = 0x5b;
    Code code(bytes.data(), bytes.size());
    std::vector<bool> valid(bytes.size());
    for (size_t pc = 0; pc < bytes.size();) {
        const uint8_t op = bytes[pc];
        valid[pc] = op == 0x5b;
        pc += op >= 0x60 && op <= 0x7f ? 1 + op - 0x5f : 1;
    }
    for (size_t i = 0; i < 2 * bytes.size(); ++i) {
        const size_t pc = (i * 811 + 701) % bytes.size();
        CHECK_EQ(code.is_jumpdest(pc), valid[pc]);
    }
    CHECK(code.jd_scanned > 0);
    CHECK(!code.is_jumpdest(bytes.size()));
}
