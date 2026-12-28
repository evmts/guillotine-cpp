// End-to-end interpreter checks. Every program runs in four configurations (Tier 0 only,
// adaptive, eager Tier 1, eager Tier 1 without fusion); all must agree on halt class,
// gas, output, and post-state root.
#include <initializer_list>

#include "evm/evm.hpp"
#include "evm/optable.hpp"
#include "state/state.hpp"
#include "test_util.hpp"
#include "trie/mpt.hpp"

using namespace guillotine;

namespace {

struct Out {
    TxError error = TxError::None;
    Status status = Status::Success;
    uint64_t gas_used = 0;
    Bytes output;
    Hash256 root;
    u256 slot0;
    size_t logs = 0;
    // Exceptional halts are indistinguishable on chain: Tier 1 may report a block-level
    // stack or gas failure where Tier 0 reports whichever instruction failed first.
    static int outcome(Status s) { return s == Status::Success ? 0 : (s == Status::Revert ? 1 : 2); }
    bool operator==(const Out& o) const {
        return error == o.error && outcome(status) == outcome(o.status) && gas_used == o.gas_used &&
               output == o.output && root == o.root && logs == o.logs;
    }
};

Address addr(uint8_t last) {
    Address a;
    a.b[19] = last;
    return a;
}

enum Mode { kTier0 = 0, kAdaptive = 1, kTier1 = 2, kTier1NoFusion = 3 };

Out run_mode(Fork fork, const Bytes& code, const Bytes& calldata, Mode mode, uint64_t gas_limit = 1000000,
             const Bytes& callee = {}, const u256& value = {}) {
    State st;
    st.create_genesis_account(addr(0xaa), 0, u256{0, 1, 0, 0}, {});
    st.create_genesis_account(addr(0xcc), 1, u256{1000}, code);
    if (!callee.empty()) st.create_genesis_account(addr(0xdd), 1, u256{}, callee);
    Evm evm(st, fork);
    evm.enable_tier1 = mode != kTier0;
    evm.eager_tier1 = mode == kTier1 || mode == kTier1NoFusion;
    evm.enable_fusion = mode != kTier1NoFusion;
    evm.block.gas_limit = 30000000;
    evm.block.number = 1000;
    evm.block.timestamp = 12345;
    evm.block.coinbase = addr(0xee);
    Transaction tx;
    tx.sender = addr(0xaa);
    tx.to = addr(0xcc);
    tx.data = calldata;
    tx.gas_limit = gas_limit;
    tx.value = value;
    const TxResult r = evm.transact(tx);
    Out o;
    o.error = r.error;
    o.status = r.status;
    o.gas_used = r.gas_used;
    if (r.output_size != 0) o.output.assign(r.output, r.output + r.output_size);
    o.root = state_root(st);
    o.slot0 = st.get_storage(addr(0xcc), u256{0});
    o.logs = st.log_count;
    return o;
}

// Runs in all four modes, checks they agree, and returns the Tier 0 outcome.
Out run(Fork fork, const Bytes& code, const Bytes& calldata = {}, uint64_t gas_limit = 1000000,
        const Bytes& callee = {}, const u256& value = {}) {
    const Out base = run_mode(fork, code, calldata, kTier0, gas_limit, callee, value);
    for (Mode m : {kAdaptive, kTier1, kTier1NoFusion}) {
        const Out o = run_mode(fork, code, calldata, m, gas_limit, callee, value);
        CHECK(o == base);
        if (!(o == base)) {
            std::fprintf(stderr, "  tier mismatch mode=%d fork=%d: status %s vs %s, gas %llu vs %llu, code=%s\n",
                         static_cast<int>(m), static_cast<int>(fork), status_name(o.status), status_name(base.status),
                         static_cast<unsigned long long>(o.gas_used), static_cast<unsigned long long>(base.gas_used),
                         gtest::hex(code).c_str());
        }
    }
    return base;
}

Bytes hex(std::string_view s) { return gtest::unhex(s); }

u256 out_word(const Out& o) { return o.output.size() == 32 ? u256::from_be(o.output.data()) : u256{~0ULL}; }

} // namespace

TEST_CASE(evm_add_and_return) {
    // PUSH1 2; PUSH1 3; ADD; PUSH0; MSTORE; PUSH1 32; PUSH0; RETURN
    const Out o = run(Fork::Cancun, hex("60026003015f5260205ff3"));
    CHECK_EQ(o.status, Status::Success);
    CHECK(out_word(o) == u256{5});
    CHECK_EQ(o.gas_used, 21000u + 3 + 3 + 3 + 2 + 3 + 3 + 3 + 2);
}

TEST_CASE(evm_loop_sum_promotes_tiers) {
    // sum = 0; i = 100; while (i != 0) { sum += i; i -= 1 } return sum
    // PUSH0 PUSH1 100 JUMPDEST(3) DUP1 ISZERO PUSH1 0x14 JUMPI DUP1 SWAP2 ADD SWAP1 PUSH1 1 SWAP1 SUB PUSH1 3 JUMP
    // JUMPDEST(0x14) POP PUSH0 MSTORE PUSH1 32 PUSH0 RETURN
    const Bytes code = hex("5f60645b801560145780910190600190036003565b505f5260205ff3");
    const Out o = run(Fork::Cancun, code);
    CHECK_EQ(o.status, Status::Success);
    CHECK(out_word(o) == u256{5050});
}

TEST_CASE(evm_arithmetic_opcodes) {
    struct Case {
        const char* code; // leaves one word on the stack
        u256 want;
    };
    const u256 max{~0ULL, ~0ULL, ~0ULL, ~0ULL};
    const Case cases[] = {
        {"6003600a04", u256{3}},                 // 10 / 3
        {"6003600a06", u256{1}},                 // 10 % 3
        {"5f600a04", u256{0}},                   // 10 / 0
        {"6003600a0a", u256{1000}},              // 10 ** 3
        {"600360026001" "08", u256{0}},          // (1 + 2) % 3
        {"600560046003" "09", u256{2}},          // (3 * 4) % 5
        {"60015f03", max},                       // 0 - 1
        {"60ff5f0b", max},                       // signextend(0, 0xff)
        {"600160021b", u256{4}},                 // 2 << 1  (shift on top)
        {"600160041c", u256{0}},                 // 1 >> 4  (shift on top)
        {"600460011c", u256{2}},                 // 4 >> 1
        {"6002600110", u256{1}},                 // 1 < 2
        {"6002600111", u256{0}},                 // 1 > 2
        {"5f15", u256{1}},                       // iszero(0)
        {"5f19", max},                           // not(0)
        {"61ff00601e1a", u256{0xff}},            // byte(30, 0xff00)
        {"60011e", u256{255}},                   // clz(1)
    };
    for (const Case& c : cases) {
        Bytes code = hex(c.code);
        const Bytes tail = hex("5f5260205ff3");
        code.insert(code.end(), tail.begin(), tail.end());
        const Out o = run(Fork::Osaka, code);
        CHECK_EQ(o.status, Status::Success);
        CHECK(out_word(o) == c.want);
        if (!(out_word(o) == c.want)) std::fprintf(stderr, "  wrong result for %s\n", c.code);
    }
}

TEST_CASE(evm_sstore_warms_only_the_written_slot) {
    // Store 1 into slot 0, load slots 0 and 1, then return the sum.
    // The first read is warm and the adjacent untouched slot is still cold.
    const Bytes code = hex("60015f555f54600154015f5260205ff3");
    constexpr uint64_t gas = 21000 + (3 + 2 + 22100) + (2 + 100) + (3 + 2100) + 3 + 13;
    const Out exact = run(Fork::Cancun, code, {}, gas);
    CHECK_EQ(exact.error, TxError::None);
    CHECK_EQ(exact.status, Status::Success);
    CHECK_EQ(exact.gas_used, gas);
    CHECK(out_word(exact) == u256{1});
    CHECK(exact.slot0 == u256{1});

    const Out short_by_one = run(Fork::Cancun, code, {}, gas - 1);
    CHECK_EQ(short_by_one.error, TxError::None);
    CHECK_EQ(short_by_one.status, Status::OutOfGas);
    CHECK_EQ(short_by_one.gas_used, gas - 1);
    CHECK(short_by_one.output.empty());
    CHECK(short_by_one.slot0.is_zero());
}

TEST_CASE(evm_storage_gas_and_refunds) {
    // PUSH1 1; PUSH0; SSTORE; PUSH0; SLOAD; PUSH0; MSTORE; PUSH1 32; PUSH0; RETURN
    const Out set = run(Fork::Cancun, hex("60015f555f545f5260205ff3"));
    CHECK_EQ(set.status, Status::Success);
    CHECK(out_word(set) == u256{1});
    CHECK(set.slot0 == u256{1});
    // 3 + 2 + (20000 + 2100 cold) + 2 + 100 warm SLOAD + 2 + 3 + 3 mem + 3 + 2
    CHECK_EQ(set.gas_used, 21000u + 3 + 2 + 22100 + 2 + 100 + 2 + 3 + 3 + 3 + 2);

    // Set then clear in one transaction: the 19900 refund is capped at a fifth of gas used.
    const Out clear = run(Fork::Cancun, hex("60015f555f5f5500"));
    CHECK_EQ(clear.status, Status::Success);
    CHECK(clear.slot0.is_zero());
    const uint64_t before = 21000 + 3 + 2 + 22100 + 2 + 2 + 100;
    CHECK_EQ(clear.gas_used, before - before / 5);

    // Pre-Berlin metering has no cold surcharge.
    const Out legacy = run(Fork::Byzantium, hex("6001600055"));
    CHECK_EQ(legacy.gas_used, 21000u + 3 + 3 + 20000);
}

TEST_CASE(evm_exceptional_halts_consume_all_gas) {
    const uint64_t limit = 100000;
    // Jump to a non-JUMPDEST.
    CHECK_EQ(run(Fork::Cancun, hex("600456005b00"), {}, limit).status, Status::Success); // valid target
    const Out bad = run(Fork::Cancun, hex("600356005b00"), {}, limit);
    CHECK_EQ(bad.status, Status::BadJump);
    CHECK_EQ(bad.gas_used, limit);
    // A JUMPDEST byte inside PUSH data is not a destination.
    CHECK_EQ(run(Fork::Cancun, hex("600456605b00"), {}, limit).status, Status::BadJump);
    // Stack underflow, invalid opcode, opcode from a later fork.
    CHECK_EQ(run(Fork::Cancun, hex("01"), {}, limit).status, Status::StackUnderflow);
    CHECK_EQ(run(Fork::Cancun, hex("fe"), {}, limit).status, Status::InvalidOpcode);
    CHECK_EQ(run(Fork::London, hex("5f"), {}, limit).status, Status::InvalidOpcode);
    CHECK_EQ(run(Fork::Cancun, hex("60011e"), {}, limit).status, Status::InvalidOpcode); // CLZ before Osaka
    // Stack overflow: JUMPDEST; PUSH0; PUSH0 JUMP loops until 1025 items.
    const Out overflow = run_mode(Fork::Cancun, hex("5b5f5f56"), {}, kTier0, limit);
    CHECK(overflow.status == Status::StackOverflow);
    CHECK(run(Fork::Cancun, hex("5b5f5f56"), {}, limit) == overflow);
    CHECK_EQ(overflow.gas_used, limit);
    // Infinite loop runs out of gas.
    CHECK_EQ(run(Fork::Cancun, hex("5b5f56"), {}, limit).status, Status::OutOfGas);
    // REVERT returns data and keeps unused gas.
    const Out rev = run(Fork::Cancun, hex("602a5f5260205ffd"), {}, limit);
    CHECK_EQ(rev.status, Status::Revert);
    CHECK(out_word(rev) == u256{42});
    CHECK(rev.gas_used < limit);
}

TEST_CASE(evm_calls_and_creates) {
    // Callee: returns calldata word 0 plus 1.
    const Bytes callee = hex("5f35600101" "5f5260205ff3");
    // Caller: mstore(0, 41); call(gas, 0xdd, 0, 0, 32, 0, 32); return mem[0..32]
    const Bytes caller = hex("60295f52" "60205f60205f5f60dd5af1" "50" "60205ff3");
    const Out o = run(Fork::Cancun, caller, {}, 1000000, callee);
    CHECK_EQ(o.status, Status::Success);
    CHECK(out_word(o) == u256{42});

    // STATICCALL into code that writes storage fails and returns 0.
    const Bytes writer = hex("60015f5500");
    const Bytes static_caller = hex("5f5f5f5f60dd5afa" "5f5260205ff3");
    const Out s = run(Fork::Cancun, static_caller, {}, 1000000, writer);
    CHECK(out_word(s) == u256{0});

    // CREATE with initcode that returns one byte 0x00, then EXTCODESIZE of the new address.
    // initcode: PUSH1 1; PUSH0; RETURN  (600 15f f3) -> 5 bytes: 60015ff3 is 4 bytes
    // mstore(0, initcode << 224); create(0, 0, 4); extcodesize; return
    const Bytes creator = hex("6360015ff360e01b5f52" "60045f5ff0" "3b" "5f5260205ff3");
    const Out c = run(Fork::Cancun, creator);
    CHECK_EQ(c.status, Status::Success);
    CHECK(out_word(c) == u256{1});

    // Value transfer through CALL pays the stipend and moves the balance.
    const Bytes payer = hex("5f5f5f5f600760dd5af1" "5f5260205ff3");
    const Out p = run(Fork::Cancun, payer, {}, 1000000, hex("00"));
    CHECK(out_word(p) == u256{1});
}

TEST_CASE(evm_logs_transient_and_copy_opcodes) {
    // LOG1 with topic 7 over 32 bytes of memory.
    const Out l = run(Fork::Cancun, hex("602a5f52" "600760205fa1" "00"));
    CHECK_EQ(l.status, Status::Success);
    CHECK_EQ(l.logs, 1u);
    // TSTORE then TLOAD returns the value; storage is untouched.
    const Out t = run(Fork::Cancun, hex("602a60055d" "60055c" "5f5260205ff3"));
    CHECK(out_word(t) == u256{42});
    CHECK(t.slot0.is_zero());
    // CALLDATACOPY past the end zero-fills; MCOPY moves it.
    const Out c = run(Fork::Cancun, hex("60405f5f37" "60205f60205e" "60206020f3"), hex("ff"));
    CHECK_EQ(c.output.size(), 32u);
    CHECK_EQ(c.output[0], 0xff);
    CHECK_EQ(c.output[1], 0x00);
    // CODECOPY of the whole code.
    const Out cc = run(Fork::Cancun, hex("385f5f39" "385ff3"));
    CHECK_EQ(gtest::hex(cc.output), "385f5f39385ff3");
}

TEST_CASE(evm_mcopy_snapshot_and_gas) {
    // Compare MCOPY to a snapshot of the input, including untouched bytes.
    // Returning MSIZE bytes makes growth observable even when only the source
    // extends past the previous allocation.
    uint32_t seed = 0x5656cafe;
    auto next = [&]() { return seed = seed * 1664525u + 1013904223u; };
    auto check_copy = [&](unsigned dst, unsigned src, unsigned n) {
        const int before = gtest::failures();
        Bytes input(64);
        uint64_t intrinsic = 21000;
        for (auto& byte : input) {
            byte = static_cast<uint8_t>(next() >> 24);
            intrinsic += byte ? 16 : 4;
        }
        Bytes expected = input;
        if (n) {
            while (expected.size() < dst + n || expected.size() < src + n)
                expected.resize(expected.size() + 32);
            for (unsigned i = 0; i < n; ++i)
                expected[dst + i] = src + i < input.size() ? input[src + i] : 0;
        }

        Bytes code = hex("60405f5f37"); // CALLDATACOPY(0, 0, 64)
        for (unsigned operand : {n, src, dst})
            code.insert(code.end(), {0x61, static_cast<uint8_t>(operand >> 8), static_cast<uint8_t>(operand)});
        code.insert(code.end(), {0x5e, 0x59, 0x5f, 0xf3}); // MCOPY, MSIZE, PUSH0, RETURN

        // 16 for setup (including two copied words), 12 for the three PUSH2s
        // and MCOPY base, 4 for the return sequence. Add total memory cost once.
        const uint64_t words = expected.size() / 32;
        const uint64_t gas = intrinsic + 16 + 12 + 4 + 3 * (n / 32 + (n % 32 != 0)) +
                             3 * words + words * words / 512;
        const Out exact = run(Fork::Cancun, code, input, gas);
        CHECK_EQ(exact.error, TxError::None);
        CHECK_EQ(exact.status, Status::Success);
        CHECK_EQ(exact.gas_used, gas);
        CHECK_EQ(exact.output, expected);
        const Out short_by_one = run(Fork::Cancun, code, input, gas - 1);
        CHECK_EQ(short_by_one.error, TxError::None);
        CHECK_EQ(short_by_one.status, Status::OutOfGas);
        CHECK_EQ(short_by_one.gas_used, gas - 1);
        CHECK(short_by_one.output.empty());
        if (before != gtest::failures())
            std::fprintf(stderr, "MCOPY dst=%u src=%u n=%u data=%s\n", dst, src, n, gtest::hex(input).c_str());
    };
    for (unsigned n : {0, 1, 2, 31, 32, 33, 63, 64, 65, 704, 705, 4097}) {
        for (unsigned offset : {0, 1, 31, 32, 63, 64, 65, 4095}) {
            check_copy(offset, 0, n);
            check_copy(0, offset, n);
        }
    }
    for (int i = 0; i < 256; ++i) {
        const unsigned dst = (next() >> 16) % 96;
        const unsigned src = (next() >> 16) % 96;
        check_copy(dst, src, (next() >> 16) % 129);
    }
}

TEST_CASE(evm_mcopy_extreme_operands) {
    // Zero length ignores both 256-bit offsets. MSIZE must still be zero.
    const std::string max = "7f" + std::string(64, 'f');
    const auto empty = hex("5f" + max + max + "5e595ff3");
    const Out ok = run(Fork::Cancun, empty, {}, 21000 + 2 + 6 + 3 + 4);
    CHECK_EQ(ok.status, Status::Success);
    CHECK_EQ(ok.gas_used, 21015u);
    CHECK(ok.output.empty());
    CHECK_EQ(run(Fork::Shanghai, empty).status, Status::InvalidOpcode);

    // Isolate each guard, including a 64-bit value just above the memory limit.
    for (const auto& big : {max, std::string("640100000001")}) {
        for (const auto& operands : {big + "5f5f", "6001" + big + "5f", "60015f" + big}) {
            const auto out = run(Fork::Cancun, hex(operands + "5e00"), {}, 22000);
            CHECK_EQ(out.status, Status::OutOfGas);
            CHECK_EQ(out.gas_used, 22000u);
            CHECK(out.output.empty());
        }
    }
    // Copy one word into fresh memory, exhausting gas during expansion
    // (12 execution gas) or during the per-word charge (15 execution gas).
    const auto copy = hex("6020600060005e00");
    for (uint64_t gas : {21012, 21015})
        CHECK_EQ(run(Fork::Cancun, copy, {}, gas).status, Status::OutOfGas);
    CHECK_EQ(run(Fork::Cancun, copy, {}, 21018).status, Status::Success);
}

TEST_CASE(evm_transaction_validation) {
    State st;
    st.create_genesis_account(addr(0xaa), 5, u256{1000000}, {});
    Evm evm(st, Fork::Osaka);
    evm.block.gas_limit = 30000000;
    Transaction tx;
    tx.sender = addr(0xaa);
    tx.to = addr(0xbb);
    tx.gas_limit = 21000;
    tx.nonce = 4;
    CHECK_EQ(evm.transact(tx).error, TxError::NonceMismatch);
    tx.nonce = 5;
    tx.gas_limit = 20999;
    CHECK_EQ(evm.transact(tx).error, TxError::IntrinsicGasTooLow);
    tx.gas_limit = 16777217;
    CHECK_EQ(evm.transact(tx).error, TxError::GasLimitExceedsCap);
    tx.gas_limit = 21000;
    tx.value = u256{1000001};
    CHECK_EQ(evm.transact(tx).error, TxError::InsufficientFunds);
    tx.value = u256{7};
    // Calldata of 100 non-zero bytes: the EIP-7623 floor (21000 + 10 * 400) exceeds the
    // standard intrinsic cost (21000 + 16 * 100).
    tx.data.assign(100, 1);
    tx.gas_limit = 22600;
    CHECK_EQ(evm.transact(tx).error, TxError::FloorGasTooLow);
    tx.gas_limit = 25000;
    const TxResult ok = evm.transact(tx);
    CHECK_EQ(ok.error, TxError::None);
    CHECK_EQ(ok.gas_used, 25000u);
    CHECK(st.get(addr(0xbb)).balance == u256{7});
    CHECK_EQ(st.get(addr(0xaa)).nonce, 6u);
}

TEST_CASE(evm_fused_memory_and_stack_operands) {
    // The signed load reads the high limb, expands by 32 bytes and sign-extends.
    for (const auto shift : {192, 193, 239, 240, 248, 255}) {
        Bytes code = hex("60805f53365160");
        code.push_back(static_cast<uint8_t>(shift));
        const Bytes end = hex("1d5f5260205ff3");
        code.insert(code.end(), end.begin(), end.end());
        const auto out = run(Fork::Osaka, code);
        CHECK(out.status == Status::Success);
        CHECK(out_word(out) == sar(u256{static_cast<uint64_t>(shift)}, u256{0, 0, 0, 1ULL << 63}));
    }
    // Source indices are distinct. The DUPs and JUMPI leave all original operands live.
    for (auto cmp : {0x10, 0x14}) {
        for (auto first : {1, 2, 3}) {
            Bytes code = hex("6002600060006000838210601057602a5b5f5260205ff3");
            code[3] = static_cast<uint8_t>(first);
            code[9] = 0x83; // after DUP4, DUP4 reads the second value from the bottom
            code[10] = static_cast<uint8_t>(cmp);
            const auto out = run(Fork::Osaka, code);
            CHECK(out.status == Status::Success);
            CHECK(out_word(out) == u256{(cmp == 0x10 ? first < 2 : first == 2) ? 0ULL : 42ULL});
        }
    }
    CHECK(out_word(run(Fork::Osaka, hex("600360058091025f5260205ff3"))) == u256{15});
    CHECK(out_word(run(Fork::Osaka, hex("60076003600502015f5260205ff3"))) == u256{22});
    CHECK(out_word(run(Fork::Osaka, hex("602a602452600460208101515f5260205ff3"))) == u256{42});
}

TEST_CASE(evm_tiers_agree_on_random_programs) {
    // Weighted random bytecode: mostly valid stack-neutral-ish sequences with jumps into a
    // sprinkling of JUMPDESTs, executed under a small gas limit on several forks.
    uint64_t seed = 0x1234567887654321ULL;
    auto next = [&seed]() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        return seed;
    };
    const Fork forks[] = {Fork::Frontier, Fork::Byzantium, Fork::Istanbul, Fork::Berlin, Fork::Cancun, Fork::Osaka};
    const uint8_t common[] = {0x01, 0x02, 0x03, 0x04, 0x06, 0x08, 0x09, 0x0a, 0x10, 0x11, 0x14, 0x15, 0x16, 0x17,
                              0x18, 0x19, 0x1b, 0x1c, 0x1d, 0x20, 0x30, 0x33, 0x34, 0x35, 0x36, 0x38, 0x3d, 0x50,
                              0x51, 0x52, 0x53, 0x54, 0x55, 0x58, 0x59, 0x5a, 0x5b, 0x5b, 0x5c, 0x5d, 0x5f, 0x80,
                              0x81, 0x82, 0x90, 0x91, 0xa0, 0xa1, 0x5b, 0x56, 0x57, 0x37, 0x39, 0x5e, 0x1e, 0x0b};
    const Bytes callee = hex("60003560010160005260206000f3");
    unsigned coverage[8]{};
    const auto epilogue = [](Fork f) {
        return hex(f >= Fork::Shanghai ? "5b5f5560015500" : "5b60005560015500");
    };
    for (const auto fork : forks) {
        auto observable = hex("6007602a");
        const auto tail = epilogue(fork);
        observable.insert(observable.end(), tail.begin(), tail.end());
        const auto out = run(fork, observable);
        CHECK_EQ(out.status, Status::Success);
        CHECK_EQ(out.slot0, u256{42});
    }
    for (int iter = 0; iter < 12000; ++iter) {
        Bytes code;
        const size_t len = 8 + next() % 120;
        const Fork fork = forks[iter % 6];
        while (code.size() < len) {
            const uint64_t r = next() % 100;
            if (r < 45) { // small push
                ++coverage[0];
                code.push_back(0x60);
                code.push_back(static_cast<uint8_t>(next() % (r < 15 ? 256 : 12)));
            } else if (r < 50) { // push of a plausible jump target, then JUMP or JUMPI
                ++coverage[1];
                code.push_back(0x60);
                code.push_back(static_cast<uint8_t>(next() % (len + 4)));
                if (next() % 3 != 0) code.push_back(static_cast<uint8_t>(0x56 + next() % 2));
            } else if (r < 53) { // wide push
                ++coverage[2];
                const uint8_t n = static_cast<uint8_t>(1 + next() % 32);
                code.push_back(static_cast<uint8_t>(0x5f + n));
                for (uint8_t i = 0; i < n; ++i) code.push_back(static_cast<uint8_t>(next()));
            } else if (r < 55) { // call the helper contract
                ++coverage[3];
                const Bytes call = hex("6020600060206000600060dd5af1");
                code.insert(code.end(), call.begin(), call.end());
            } else if (r < 75) { // an idiom the Tier 1 analyzer fuses into one superinstruction
                ++coverage[4];
                static const char* idioms[] = {
                    "8110",         // DUP2 LT
                    "8152",         // DUP2 MSTORE
                    "8101",         // DUP2 ADD
                    "8201",         // DUP3 ADD
                    "9003",         // SWAP1 SUB
                    "9050",         // SWAP1 POP
                    "9150",         // SWAP2 POP
                    "5050",         // POP POP
                    "505050",       // POP POP POP
                    "50505050",     // POP x 4
                    "6007" "9003",  // PUSH SWAP1 SUB
                    "6007" "9004",  // PUSH SWAP1 DIV (constant divisor)
                    "670de0b6b3a7640000" "9004", // PUSH8 1e18 SWAP1 DIV
                    "6003" "6009",  // PUSH PUSH
                    "8060" "05",    // DUP1 PUSH
                    "6020" "52",    // PUSH MSTORE
                    "6040" "51",    // PUSH MLOAD
                    "5f52",         // PUSH0 MSTORE
                    "73ffffffffffffffffffffffffffffffffffffffff16", // PUSH20 mask; AND
                    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00ff16", // wide AND
                    "600301", "600203", "600302", "600704", "60ff16", "600117", "600518", "60031b", "60021c",
                    "600510", "600511", "600514", // PUSH; arithmetic / comparison
                    "1515",         // ISZERO ISZERO
                };
                const Bytes idiom = hex(idioms[next() % (sizeof idioms / sizeof idioms[0])]);
                code.insert(code.end(), idiom.begin(), idiom.end());
                if (next() % 4 == 0) { // ... followed by a conditional jump to a plausible target
                    static const char* cmps[] = {"10", "11", "14", "15", "1015", "1115", "1415", "1515", ""};
                    const Bytes cmp = hex(cmps[next() % 9]);
                    code.insert(code.end(), cmp.begin(), cmp.end());
                    code.push_back(0x60);
                    code.push_back(static_cast<uint8_t>(next() % (len + 4)));
                    code.push_back(0x57);
                }
            } else if (r < 78) { // selector dispatch: DUP1 PUSH <cmp> PUSH target JUMPI
                ++coverage[5];
                code.push_back(0x80);
                code.push_back(0x60);
                code.push_back(static_cast<uint8_t>(next() % 4));
                code.push_back(static_cast<uint8_t>(next() % 3 == 0 ? 0x14 : (next() % 2 ? 0x10 : 0x11)));
                code.push_back(0x60);
                code.push_back(static_cast<uint8_t>(next() % (len + 4)));
                code.push_back(0x57);
            } else if (r < 80) {
                ++coverage[6];
                code.push_back(static_cast<uint8_t>(next())); // anything, including undefined opcodes
            } else {
                ++coverage[7];
                code.push_back(common[next() % sizeof common]);
            }
        }
        // Epilogue: make the final stack observable by storing its top two items.
        if ((iter / 6) % 2 == 0) {
            const Bytes tail = epilogue(fork);
            code.insert(code.end(), tail.begin(), tail.end());
        }
        Bytes calldata(next() % 70, 0);
        for (auto& b : calldata) b = static_cast<uint8_t>(next());
        (void)run(fork, code, calldata, 60000 + next() % 100000, callee);
    }
    for (unsigned count : coverage) CHECK(count > 0);
}

TEST_CASE(evm_thread_stack_isolates_reentrant_roots) {
    State st;
    Evm evm(st, Fork::Cancun);
    // BLOCKHASH calls the embedding application while 0x1234 is live below TOS.
    const Bytes code = hex("611234600140505f5260205ff3");
    st.create_genesis_account(addr(0xcc), 1, {}, code);
    evm.block.number = 2;
    evm.block.block_hash = [](void*, uint64_t) -> Hash256 {
        // A second EVM on the same thread fills a full frame while the first is suspended.
        State inner_state;
        Bytes inner_code(1024, op::PUSH0);
        inner_code.push_back(op::STOP);
        inner_state.create_genesis_account(addr(0xdd), 1, {}, inner_code);
        Evm inner(inner_state, Fork::Cancun);
        Message inner_msg;
        inner_msg.code_address = inner_msg.recipient = addr(0xdd);
        inner_msg.gas = 10000;
        CHECK_EQ(inner.call(inner_msg).status, Status::Success);
        return {};
    };
    Message msg;
    msg.code_address = msg.recipient = addr(0xcc);
    msg.gas = 10000;
    for (bool eager : {false, true}) {
        evm.eager_tier1 = eager;
        const CallResult result = evm.call(msg);
        CHECK_EQ(result.status, Status::Success);
        CHECK_EQ(result.output_size, 32u);
        if (result.output_size == 32) CHECK_EQ(u256::from_be(result.output), u256{0x1234});
    }
}

TEST_CASE(evm_opcode_activation_matrix) {
    // Fork deltas are expressed as wire bytes, independently of the enum.
    const char* names[] = {"Frontier", "Homestead", "TangerineWhistle", "SpuriousDragon", "Byzantium",
                           "Constantinople", "Petersburg", "Istanbul", "Berlin", "London", "Paris",
                           "Shanghai", "Cancun", "Prague", "Osaka"};
    static_assert(std::size(names) == kForkCount);
    bool active[256]{};
    auto enable = [&](int first, int last) {
        for (int op = first; op <= last; ++op) active[op] = true;
    };
    enable(0x00, 0x0b);
    enable(0x10, 0x1a);
    active[0x20] = true;
    enable(0x30, 0x3c);
    enable(0x40, 0x45);
    enable(0x50, 0x5b);
    enable(0x60, 0xa4);
    enable(0xf0, 0xf3);
    active[0xff] = true;
    for (int i = 0; i < kForkCount; ++i) {
        const Fork fork = static_cast<Fork>(i);
        CHECK_EQ(fork_name(fork), names[i]);
        switch (fork) {
        case Fork::Homestead: active[0xf4] = true; break;
        case Fork::Byzantium: active[0x3d] = active[0x3e] = active[0xfa] = active[0xfd] = true; break;
        case Fork::Constantinople:
            enable(0x1b, 0x1d);
            active[0x3f] = active[0xf5] = true;
            break;
        case Fork::Istanbul: active[0x46] = active[0x47] = true; break;
        case Fork::London: active[0x48] = true; break;
        case Fork::Shanghai: active[0x5f] = true; break;
        case Fork::Cancun:
            enable(0x49, 0x4a);
            enable(0x5c, 0x5e);
            break;
        case Fork::Osaka: active[0x1e] = true; break;
        default: break;
        }
        const auto table = make_op_table(fork);
        for (unsigned byte = 0; byte < 256; ++byte) {
            const int before = gtest::failures();
            const auto& entry = table[byte];
            CHECK_EQ(entry.gas >= 0, active[byte]);
            CHECK_EQ(op_table(fork)[byte].gas, entry.gas);
            CHECK_EQ(op_table(fork)[byte].in, entry.in);
            CHECK_EQ(op_table(fork)[byte].out, entry.out);

            // Supply enough zero operands for SWAP16, CALL and LOG4. JUMP
            // takes the next marker and JUMPI falls through. PUSHn may be truncated.
            Bytes code(37);
            for (int k = 0; k < 17; ++k) code[k * 2] = 0x60;
            if (byte == 0x56) code[33] = 35;
            code[34] = static_cast<uint8_t>(byte);
            code[35] = 0x5b;
            const auto out = run(fork, code, {}, 100000);
            CHECK_EQ(out.error, TxError::None);
            CHECK_EQ(out.status, !active[byte] ? Status::InvalidOpcode :
                                 byte == 0xfd ? Status::Revert : Status::Success);
            CHECK_EQ(out.gas_used == 100000, !active[byte]);
            CHECK(out.output.empty());
            if (before != gtest::failures())
                std::fprintf(stderr, "fork=%s opcode=0x%02x\n", names[i], byte);
        }
    }
    CHECK_EQ(fork_name(static_cast<Fork>(255)), "Unknown");
}
