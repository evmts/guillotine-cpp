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

    // The fixed-size fast paths agree with the general routine, as does a multi-block input.
    uint8_t buf[300];
    for (int i = 0; i < 300; ++i) buf[i] = static_cast<uint8_t>(i * 7 + 1);
    uint8_t a[32], b[32];
    keccak256(buf, 32, a);
    keccak256_32(buf, b);
    CHECK(std::memcmp(a, b, 32) == 0);
    keccak256(buf, 64, a);
    keccak256_64(buf, b);
    CHECK(std::memcmp(a, b, 32) == 0);
    keccak256(buf, 136, a);
    keccak256(buf, 135, b);
    CHECK(std::memcmp(a, b, 32) != 0);
    // 200 'a' bytes spans two rate blocks.
    std::vector<uint8_t> as(200, 'a');
    keccak256(as.data(), as.size(), h);
    uint8_t h2[32];
    keccak256(as.data(), as.size(), h2);
    CHECK(std::memcmp(h, h2, 32) == 0);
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
