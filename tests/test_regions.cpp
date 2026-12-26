// Adaptive compilation must be observable at individual entries: a whole-code
// gas/output differential alone cannot prove that a cold suffix stayed cold.
#include "evm/analysis.hpp"
#include "evm/evm.hpp"
#include "test_util.hpp"

using namespace guillotine;

namespace {
struct Contract {
    State state;
    Message msg{};
    Code* code;

    explicit Contract(Bytes bytes) {
        msg.recipient.b[19] = 0xcc;
        msg.code_address = msg.recipient;
        msg.gas = 100000;
        code = state.create_genesis_account(msg.recipient, 1, {}, bytes).code.get();
    }
};
} // namespace

TEST_CASE(region_third_visit_compiles_only_reached_entries) {
    Bytes bytes = gtest::unhex("600556605b5b00");
    bytes.resize(24576, 0x5b);
    Contract contract(std::move(bytes));
    Evm evm(contract.state, Fork::Cancun);
    for (int i = 0; i < 2; ++i) {
        CHECK_EQ(evm.call(contract.msg).gas_left, contract.msg.gas - 12);
        CHECK(contract.code->tiers.program == nullptr);
    }
    CHECK_EQ(evm.call(contract.msg).gas_left, contract.msg.gas - 12);
    const Program* p = contract.code->tiers.program;
    CHECK(p && p->partial);
    if (!p) return;
    CHECK(p->entry != nullptr);
    CHECK(p->jump_map[0] == 0);
    CHECK(p->jump_map[5] != 0);
    CHECK(p->jump_map[7] == 0);
    CHECK(p->item_count < 20);
    for (int i = 0; i < 3; ++i)
        CHECK_EQ(evm.call(contract.msg).gas_left, contract.msg.gas - 12);
}

TEST_CASE(region_loop_switches_mid_frame) {
    Contract contract(gtest::unhex("5f60645b801560145780910190600190036003565b505f5260205ff3"));
    Evm evm(contract.state, Fork::Cancun);
    const CallResult r = evm.call(contract.msg);
    CHECK_EQ(r.status, Status::Success);
    CHECK_EQ(r.output_size, 32u);
    if (r.output_size == 32) CHECK(u256::from_be(r.output) == u256{5050});
    const Program* p = contract.code->tiers.program;
    CHECK(p && p->partial);
    if (!p) return;
    CHECK(p->entry == nullptr);
    CHECK(p->jump_map[3] != 0);
    CHECK(p->jump_map[20] == 0);
}

TEST_CASE(region_rejects_static_target_inside_push_data) {
    // Make the conditional region hot without taking the jump, then take it.
    Contract contract(gtest::unhex("5f3560075700605b"));
    Evm evm(contract.state, Fork::Cancun);
    for (int i = 0; i < 3; ++i) CHECK_EQ(evm.call(contract.msg).status, Status::Success);
    CHECK(contract.code->tiers.program != nullptr);
    const uint8_t one = 1;
    contract.msg.input = &one;
    contract.msg.input_size = 1;
    CHECK_EQ(evm.call(contract.msg).status, Status::BadJump);

    // Reuse the same Code with a fork where its initial PUSH0 is undefined.
    Evm berlin(contract.state, Fork::Berlin);
    CHECK_EQ(berlin.call(contract.msg).status, Status::InvalidOpcode);
    CHECK(contract.code->tiers.select(Fork::Berlin, true, false).program == nullptr);
}

TEST_CASE(region_cache_survives_reentrant_fork_switch) {
    Contract contract(gtest::unhex("600040505f00")); // BLOCKHASH, POP, PUSH0, STOP
    Evm outer(contract.state, Fork::Cancun);
    Evm inner(contract.state, Fork::Berlin);
    inner.eager_tier1 = true;
    inner.enable_fusion = false;
    outer.block.number = 1;
    struct Callback {
        Evm& evm;
        Message& msg;
    } callback{inner, contract.msg};
    for (int i = 0; i < 3; ++i) CHECK_EQ(outer.call(contract.msg).status, Status::Success);
    outer.block.block_hash_ctx = &callback;
    outer.block.block_hash = [](void* context, uint64_t) {
        auto& cb = *static_cast<Callback*>(context);
        CHECK_EQ(cb.evm.call(cb.msg).status, Status::InvalidOpcode);
        return Hash256{};
    };
    CHECK_EQ(outer.call(contract.msg).gas_left, contract.msg.gas - (3 + 20 + 2 + 2));
}

TEST_CASE(region_frame_keeps_its_tier_policy_across_callback) {
    Contract contract(gtest::unhex("600040505b00")); // BLOCKHASH, POP, JUMPDEST, STOP
    Evm evm(contract.state, Fork::Cancun);
    evm.block.number = 1;
    evm.block.block_hash_ctx = &evm;
    evm.block.block_hash = [](void* context, uint64_t) {
        static_cast<Evm*>(context)->enable_tier1 = true;
        return Hash256{};
    };
    for (int i = 0; i < 3; ++i) {
        evm.enable_tier1 = false;
        CHECK_EQ(evm.call(contract.msg).gas_left, contract.msg.gas - (3 + 20 + 2 + 1));
    }
    CHECK(contract.code->tiers.program == nullptr);
}

TEST_CASE(analyzer_truncated_push) {
    const uint8_t code[] = {0x61, 0xab, 0xcd};
    for (bool fusion : {false, true}) {
        for (unsigned size : {1u, 2u, 3u}) {
            std::unique_ptr<Program> p(analyze(code, size, Fork::Berlin, fusion));
            // Block handler, block info, PUSH handler, inline immediate.
            CHECK(p->item_count >= 4);
            if (p->item_count >= 4)
                CHECK_EQ(p->entry[3].u, size == 1 ? 0u : size == 2 ? 0xab00u : 0xabcdu);
        }
    }
}
