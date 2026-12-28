#include <set>
#include <thread>
#include "evm/evm.hpp"
#include "test_util.hpp"
#include "trie/mpt.hpp"
#include "trie/rlp.hpp"

using namespace guillotine;

namespace {
const Address sender = Address::from_word(0xaa);
const Address target = Address::from_word(0xcc);

Transaction transaction(TxType type = TxType::Legacy) {
    Transaction tx;
    tx.type = type;
    tx.sender = sender;
    tx.to = target;
    tx.gas_limit = 100000;
    return tx;
}

Bytes delegation(uint8_t destination) {
    Bytes code(23);
    code[0] = 0xef;
    code[1] = 1;
    code.back() = destination;
    return code;
}

Transaction blob_tx(size_t count) {
    auto tx = transaction(TxType::Blob);
    Hash256 hash;
    hash.b[0] = 1;
    tx.blob_hashes.assign(count, hash);
    return tx;
}
} // namespace

TEST_CASE(transaction_shared_state_fork) {
    State st;
    const auto code = gtest::unhex("6101003100");
    st.create_genesis_account(target, 1, {}, code);
    Evm osaka(st, Fork::Osaka), berlin(st, Fork::Berlin);
    for (Evm* vm : {&osaka, &berlin, &osaka}) {
        State independent;
        independent.create_genesis_account(target, 1, {}, code);
        Evm control(independent, vm->fork);
        vm->block.gas_limit = control.block.gas_limit = 100000;
        const auto cp = st.checkpoint();
        const auto r = vm->transact(transaction());
        CHECK_EQ(r.error, TxError::None);
        CHECK_EQ(r.gas_used, vm == &osaka ? 21103u : 23603u);
        CHECK_EQ(r.gas_used, control.transact(transaction()).gas_used);
        st.revert(cp);
    }
    State empty;
    Evm frontier(empty, Fork::Frontier), spurious(empty, Fork::SpuriousDragon);
    for (Evm* vm : {&frontier, &spurious, &frontier}) {
        vm->block.gas_limit = 100000;
        const auto cp = empty.checkpoint();
        CHECK_EQ(vm->transact(transaction()).error, TxError::None);
        CHECK_EQ(empty.exists(target), vm == &frontier);
        CHECK_EQ(empty.exists(vm->block.coinbase), vm == &frontier);
        empty.revert(cp);
    }
}

TEST_CASE(transaction_sender_visibility_and_delegation) {
    for (int mode = 0; mode < 4; ++mode) {
        State st;
        st.create_genesis_account(target, 1, {}, gtest::unhex("323f60005260206000f3"));
        Evm vm(st, Fork::Istanbul);
        vm.block.gas_limit = 100000;
        vm.enable_tier1 = mode != 0;
        vm.eager_tier1 = mode >= 2;
        vm.enable_fusion = mode != 3;
        const auto r = vm.transact(transaction());
        CHECK_EQ(r.error, TxError::None);
        CHECK_EQ(r.status, Status::Success);
        CHECK(r.output_size == 32 && !std::memcmp(r.output, kEmptyCodeHashBytes, 32));
    }
    State st;
    st.create_genesis_account(sender, 0, {}, delegation(1));
    Evm cancun(st, Fork::Cancun), prague(st, Fork::Prague);
    cancun.block.gas_limit = prague.block.gas_limit = 100000;
    CHECK_EQ(cancun.transact(transaction()).error, TxError::SenderNotEoa);
    CHECK_EQ(st.get(sender).nonce, 0u);
    CHECK_EQ(prague.transact(transaction()).error, TxError::None);
}

TEST_CASE(transaction_envelope) {
    State st;
    Evm vm(st, Fork::Osaka);
    vm.block.gas_limit = 100000;
    const auto before = state_root(st);
    const auto reject = [&](const Transaction& tx, TxError e = TxError::InvalidFields) {
        CHECK_EQ(vm.transact(tx).error, e);
        CHECK_EQ(state_root(st), before);
        CHECK_EQ(st.epoch, 1u);
    };
    reject(transaction(static_cast<TxType>(5)), TxError::TypeNotSupported);
    auto tx = transaction();
    tx.access_list.emplace_back();
    reject(tx);
    for (auto type : {TxType::Legacy, TxType::AccessList, TxType::DynamicFee, TxType::Blob, TxType::SetCode}) {
        tx = transaction(type);
        if (type < TxType::DynamicFee) tx.max_fee = 1;
        else tx.gas_price = 1;
        reject(tx);
        if (type != TxType::Blob) {
            tx = blob_tx(1);
            tx.type = type;
            reject(tx);
            tx.blob_hashes.clear();
            tx.max_fee_per_blob_gas = 1;
            reject(tx);
        }
        if (type != TxType::SetCode) {
            tx = transaction(type);
            tx.authorizations.emplace_back();
            reject(tx);
        }
    }
    tx = transaction(TxType::SetCode);
    auto& a = tx.authorizations.emplace_back();
    a.nonce = u256{0, 1, 0, 0};
    reject(tx, TxError::AuthorizationOverflow);
    a.nonce = 0;
    a.y_parity = 256;
    reject(tx, TxError::AuthorizationOverflow);
    a.y_parity = 2;
    const auto result = vm.transact(tx);
    CHECK_EQ(result.error, TxError::None);
    CHECK_EQ(result.gas_used, 46000u);
    CHECK_EQ(st.get(sender).nonce, 1u);
}

TEST_CASE(transaction_blob_schedule_and_context) {
    for (Fork fork : {Fork::Cancun, Fork::Prague, Fork::Osaka}) {
        State st;
        Evm vm(st, fork);
        vm.block.gas_limit = 100000;
        const size_t limit = fork == Fork::Prague ? 9 : 6;
        CHECK_EQ(vm.transact(blob_tx(limit + 1)).error, TxError::BlobTooMany);
        vm.block.max_blobs_per_block = 5;
        CHECK_EQ(vm.transact(blob_tx(6)).error, TxError::BlobTooMany);
        vm.block.max_blobs_per_block.reset();
        st.create_genesis_account(target, 1, {}, gtest::unhex("5f495f5260205ff3"));
        const auto r = vm.transact(blob_tx(limit));
        CHECK_EQ(r.error, TxError::None);
        CHECK(r.output_size == 32 && r.output[0] == 1);
        CHECK(vm.blob_hashes == nullptr);
        Message msg;
        msg.code_address = msg.recipient = target;
        msg.gas = 10000;
        const auto direct = vm.call(msg);
        CHECK(direct.output_size == 32 && u256::from_be(direct.output).is_zero());
    }
}

TEST_CASE(transaction_delegate_to_precompile) {
    for (const char* code : {"", "5f5f5f5f5f60dd5af15f5260205ff3", "5f5f5f5f60dd5afa5f5260205ff3"}) {
        State st;
        Evm vm(st, Fork::Prague);
        vm.block.gas_limit = 100000;
        st.create_genesis_account(Address::from_word(4), 1, {}, gtest::unhex("5f5ffd"));
        st.create_genesis_account(Address::from_word(0xdd), 1, {}, delegation(4));
        auto tx = transaction();
        if (*code) st.create_genesis_account(target, 1, {}, gtest::unhex(code));
        else tx.to = Address::from_word(0xdd);
        const auto r = vm.transact(tx);
        CHECK_EQ(r.error, TxError::None);
        CHECK_EQ(r.status, Status::Success);
        if (*code) {
            CHECK(r.output_size == 32 && u256::from_be(r.output) == u256{1});
            // Cold delegator (2600) plus warm precompile (100), no child gas.
            CHECK_EQ(r.gas_used, std::string_view(code).find("5af1") != std::string_view::npos ? 23728u : 23726u);
        } else CHECK(r.output_size == 0 && r.gas_used == 21000);
    }
}

TEST_CASE(direct_message_checks) {
    State st;
    Evm vm(st, Fork::Osaka);
    st.create_genesis_account(target, 1, {}, gtest::unhex("60015f5500"));
    const auto root = state_root(st);
    Message msg;
    msg.sender = sender;
    msg.code_address = msg.recipient = target;
    msg.gas = 50000;
    for (bool create : {false, true}) {
        msg.kind = create ? CallKind::Create : CallKind::Call;
        auto invoke = [&] { return create ? vm.create(msg, 0) : vm.call(msg); };
        msg.depth = 0;
        msg.value = 1;
        auto r = invoke();
        CHECK_EQ(r.status, Status::InsufficientBalance);
        CHECK_EQ(r.gas_left, msg.gas);
        msg.value = 0;
        msg.depth = 1025;
        r = invoke();
        CHECK_EQ(r.status, Status::DepthExceeded);
        CHECK_EQ(r.gas_left, msg.gas);
        CHECK_EQ(state_root(st), root);
    }
    msg.kind = CallKind::CallCode;
    msg.depth = 0;
    msg.value = 1;
    CHECK_EQ(vm.call(msg).status, Status::InsufficientBalance);
    msg.kind = CallKind::Call;
    msg.is_static = true;
    CHECK_EQ(vm.call(msg).status, Status::StaticViolation);
    msg.kind = CallKind::Create;
    CHECK_EQ(vm.create(msg, 0).status, Status::StaticViolation);
    msg.is_static = false;
    msg.value = 0;
    CHECK(st.find(sender) == nullptr);
    msg.kind = CallKind::StaticCall;
    const auto r = vm.call(msg);
    CHECK_EQ(r.status, Status::StaticViolation);
    CHECK_EQ(r.gas_left, 0);
    CHECK_EQ(state_root(st), root);
}

TEST_CASE(transaction_receipt_rollback) {
    State st;
    Evm vm(st, Fork::Cancun);
    vm.block.gas_limit = 100000;
    st.create_genesis_account(target, 1, {}, gtest::unhex("60ab5f5360205fa000"));
    const auto first = vm.transact(transaction());
    CHECK_EQ(first.error, TxError::None);
    CHECK_EQ(first.status, Status::Success);
    st.commit_all();
    const auto hash = logs_hash(st);
    const auto payload = to_hex(st.encoded_logs());
    CHECK_EQ(st.log_count, 1u);
    for (const char* code : {"00", "60015fa000", "60805fa000"}) {
        st.create_genesis_account(target, 1, {}, gtest::unhex(code));
        auto tx = transaction();
        tx.nonce = 1;
        const auto cp = st.checkpoint();
        CHECK_EQ(vm.transact(tx).error, TxError::None);
        CHECK(!(logs_hash(st) == hash));
        st.revert(cp);
        CHECK_EQ(st.log_count, 1u);
        CHECK_EQ(to_hex(st.encoded_logs()), payload);
        CHECK_EQ(logs_hash(st), hash);
    }
}

TEST_CASE(transaction_epoch_rollover) {
    State st;
    Evm vm(st, Fork::Berlin);
    vm.block.gas_limit = 100000;
    auto& a = st.create_genesis_account(target, 1, {}, gtest::unhex("60005400"));
    st.set_genesis_storage(a, 0, 7);
    auto& slot = a.storage.at(0);
    st.prewarm_account(a);
    st.prewarm_slot(a, 0);
    auto& cold = st.get(Address::from_word(0xab));
    st.prewarm_account(cold);
    st.tstore(a, 0, 9);
    st.touch(a);
    st.mark_created(a);
    CHECK(st.mark_destructed(a));
    st.set_storage(a, 0, 8);
    st.epoch = UINT64_MAX;
    CHECK_EQ(vm.transact(transaction()).gas_used, 23103u);
    CHECK_EQ(st.epoch, 1u);
    CHECK_EQ(st.original(slot), u256{8});
    CHECK_EQ(st.tload(a, 0), u256{});
    CHECK(!st.created_in_tx(a) && a.exists && a.touched_epoch == st.epoch);
    CHECK(st.mark_destructed(a));
    CHECK(st.warm_account(cold, Fork::Berlin));
}

TEST_CASE(transaction_commit_reclaims_empty_records) {
    State st;
    auto& a = st.create_genesis_account(target, 1, {}, {});
    st.set_genesis_storage(a, 0, 42);
    const auto root = state_root(st);
    for (uint64_t i = 1; i <= 100; ++i) {
        st.begin_transaction();
        auto& live = st.get(target);
        const auto checkpoint = st.checkpoint();
        auto& shell = st.get(Address::from_word(i + 1000));
        CHECK(st.warm_account(shell, Fork::Berlin));
        st.tstore(live, i, i);
        CHECK(st.warm_slot(live, live.storage.get(i + 100)));
        if (i % 2 == 0) st.revert(checkpoint);
        st.commit_all();
        CHECK_EQ(st.accounts().size(), 1u);
        CHECK_EQ(st.get(target).storage.slots().size(), 1u);
        CHECK_EQ(st.get_storage(target, 0), u256{42});
        CHECK_EQ(state_root(st), root);
    }
}

TEST_CASE(transaction_host_allocation_failure) {
    const auto fail = [](auto fn) {
        const auto saved = allocation::resize;
        allocation::resize = [](void*, size_t) -> void* { return nullptr; };
        bool thrown = false;
        try { fn(); } catch (const std::bad_alloc&) { thrown = true; }
        allocation::resize = saved;
        CHECK(thrown);
    };
    State st;
    auto& a = st.create_genesis_account(target, 1, {}, gtest::unhex("60015f5560016110005200"));
    const auto cp = st.checkpoint();
    st.set_nonce(a, 2);
    fail([&] { for (int i = 0; i < 256; ++i) st.set_nonce(a, 3); });
    st.set_nonce(a, 4);
    st.revert(cp);
    CHECK_EQ(a.nonce, 1u);
    fail([&] { st.set_code(a, CodeRef::make(nullptr, 0)); });
    Evm vm(st, Fork::Cancun);
    vm.block.gas_limit = 100000;
    // Prime the stack and the first frame allocation, then force a larger MSTORE.
    st.create_genesis_account(sender, 0, {}, {});
    const auto other = Address::from_word(0xdd);
    st.create_genesis_account(other, 1, {}, gtest::unhex("5f5f5200"));
    Message msg;
    msg.gas = 50000;
    msg.code_address = msg.recipient = other;
    CHECK_EQ(vm.call(msg).status, Status::Success);
    // A fresh thread has no spare stack. Journal and frame buffers already exist.
    std::thread([&] { fail([&] { (void)vm.call(msg); }); }).join();
    auto* old = vm.depth_slot(0).mem;
    const auto root = state_root(st);
    fail([&] { (void)vm.transact(transaction()); });
    CHECK_EQ(vm.depth_slot(0).mem, old);
    CHECK(vm.blob_hashes == nullptr);
    CHECK_EQ(state_root(st), root);
    CHECK_EQ(vm.transact(transaction()).status, Status::Success);
    CHECK_EQ(st.get_storage(target, 0), u256{1});
}

TEST_CASE(transaction_fee_arithmetic_boundaries) {
    const u256 max{~0ULL, ~0ULL, ~0ULL, ~0ULL};
    State state;
    state.create_genesis_account(sender, 7, max, {});
    Evm vm(state, Fork::Cancun);
    vm.block.gas_limit = 30000;
    vm.block.blob_base_fee = 1;
    const auto reject = [&](const Transaction& tx, TxError error) {
        CHECK_EQ(vm.transact(tx).error, error);
        CHECK_EQ(state.get(sender).nonce, 7u);
        CHECK(state.get(sender).balance == max);
        CHECK(!state.exists(target));
    };

    auto fee = transaction(TxType::DynamicFee);
    fee.nonce = 7;
    fee.gas_limit = 21000;
    fee.max_fee = max;
    reject(fee, TxError::GasPriceOverflow);

    auto blob = blob_tx(1);
    blob.nonce = 7;
    blob.gas_limit = 21000;
    // One blob costs 2^17 gas. At a cap of 2^238, adding 2^255 in value overflows.
    blob.max_fee_per_blob_gas = u256{0, 0, 0, 1ULL << 46};
    blob.value = u256{0, 0, 0, 1ULL << 63};
    reject(blob, TxError::InsufficientFunds);

    // One less fits exactly. Charge the actual blob base fee, not the cap.
    blob.value = sub(blob.value, u256{1});
    const auto result = vm.transact(blob);
    CHECK_EQ(result.error, TxError::None);
    CHECK_EQ(result.status, Status::Success);
    CHECK_EQ(state.get(sender).nonce, 8u);
    CHECK(state.get(target).balance == blob.value);
    CHECK(state.get(sender).balance == sub(sub(max, blob.value), u256{131072}));
}

TEST_CASE(transaction_admission_rollback) {
    State state;
    state.create_genesis_account(sender, 0, 1000000, {});
    Evm vm(state, Fork::Osaka);
    vm.block.gas_limit = 500000;
    const auto root = state_root(state);
    auto reject = [&](const Transaction& tx, TxError error) {
        const auto epoch = state.epoch;
        const auto result = vm.transact(tx);
        CHECK_EQ(result.error, error);
        CHECK_EQ(result.gas_used, 0u);
        CHECK_EQ(result.output_size, 0u);
        CHECK_EQ(state.epoch, epoch);
        CHECK_EQ(state_root(state), root);
        CHECK(!state.exists(target));
    };

    auto tx = transaction();
    tx.chain_id = 2;
    reject(tx, TxError::ChainIdMismatch);
    tx.chain_id = 1;
    tx.nonce = 1;
    reject(tx, TxError::NonceMismatch);
    tx.nonce = UINT64_MAX;
    reject(tx, TxError::NonceMax);
    tx.nonce = 0;
    tx.value = 1000001;
    reject(tx, TxError::InsufficientFunds);
    tx.value = 0;
    tx.gas_limit = 500001;
    reject(tx, TxError::GasLimitExceedsBlock);
    vm.block.gas_limit = 30000000;
    tx.gas_limit = 16777217;
    reject(tx, TxError::GasLimitExceedsCap);
    tx.to.reset();
    tx.gas_limit = 1000000;
    tx.data.resize(49153);
    reject(tx, TxError::InitcodeTooLarge);

    auto blob = blob_tx(0);
    reject(blob, TxError::BlobEmpty);
    blob.to.reset();
    reject(blob, TxError::BlobCreate);
    blob = blob_tx(1);
    blob.blob_hashes[0].b[0] = 2;
    reject(blob, TxError::BlobBadVersion);
    blob.blob_hashes[0].b[0] = 1;
    vm.block.blob_base_fee = 1;
    reject(blob, TxError::BlobFeeCapTooLow);

    auto set_code = transaction(TxType::SetCode);
    reject(set_code, TxError::SetCodeEmpty);
    set_code.to.reset();
    reject(set_code, TxError::SetCodeCreate);

    vm.block.base_fee = 1;
    reject(transaction(), TxError::FeeCapBelowBaseFee);
    auto dynamic = transaction(TxType::DynamicFee);
    reject(dynamic, TxError::FeeCapBelowBaseFee);
    dynamic.max_fee = 1;
    dynamic.max_priority_fee = 2;
    reject(dynamic, TxError::TipAboveFeeCap);

    // A valid transaction at the exact cap must still commit after every
    // rejection above. Only execution gas is charged, independent of the cap.
    vm.block.base_fee = 0;
    tx = transaction();
    tx.gas_limit = 16777216;
    const auto result = vm.transact(tx);
    CHECK_EQ(result.error, TxError::None);
    CHECK_EQ(result.status, Status::Success);
    CHECK_EQ(result.gas_used, 21000u);
    CHECK_EQ(state.get(sender).nonce, 1u);
}

TEST_CASE(transaction_data_costs_and_settlement) {
    // Count independent per-byte costs. Empty destinations and initcode
    // beginning with STOP consume only intrinsic gas or the calldata floor.
    uint32_t seed = 0x76233860;
    for (int f = 0; f < kForkCount; ++f) {
        const auto fork = static_cast<Fork>(f);
        for (const bool create : {false, true}) {
            for (size_t length : {0, 1, 2, 31, 32, 33, 63, 64, 65, 255, 256, 257}) {
                State state;
                state.create_genesis_account(sender, 0, 1000000, {});
                Evm vm(state, fork);
                vm.block.gas_limit = 1000000;
                vm.block.coinbase = Address::from_word(0xbb);
                vm.block.base_fee = fork >= Fork::London ? 1 : 0;
                auto tx = transaction();
                if (create) tx.to.reset();
                tx.value = 17;
                tx.gas_price = 2;

                uint64_t gas = create && fork >= Fork::Homestead ? 53000 : 21000;
                uint64_t floor = fork >= Fork::Prague ? 21000 : 0;
                for (size_t i = 0; i < length; ++i) {
                    seed = seed * 1664525u + 1013904223u;
                    const uint8_t byte = (create && i == 0) || (seed & 1) ? 0 : static_cast<uint8_t>(seed >> 24);
                    tx.data.push_back(byte);
                    gas += byte == 0 ? 4 : fork < Fork::Istanbul ? 68 : 16;
                    if (fork >= Fork::Prague) floor += byte == 0 ? 10 : 40;
                    if (create && fork >= Fork::Shanghai && i % 32 == 0) gas += 2;
                }
                const auto schedule = vm.intrinsic_gas(tx);
                CHECK_EQ(schedule.intrinsic, gas);
                CHECK_EQ(schedule.floor, floor);
                const uint64_t exact = gas > floor ? gas : floor;
                tx.gas_limit = exact - 1;
                const auto before = state_root(state);
                CHECK_EQ(vm.transact(tx).error, gas < floor ? TxError::FloorGasTooLow : TxError::IntrinsicGasTooLow);
                CHECK_EQ(state_root(state), before);

                tx.gas_limit = exact;
                const auto result = vm.transact(tx);
                CHECK_EQ(result.error, TxError::None);
                CHECK_EQ(result.status, Status::Success);
                CHECK_EQ(result.gas_used, exact);
                CHECK_EQ(state.get(sender).nonce, 1u);
                CHECK(state.get(sender).balance == u256{1000000 - 17 - exact * 2});
                CHECK(state.get(vm.block.coinbase).balance == u256{exact * (fork >= Fork::London ? 1u : 2u)});
                CHECK(state.get(create ? result.created : target).balance == u256{17});
            }
        }
    }
}

TEST_CASE(transaction_diagnostics_are_distinct) {
    // Every result must have a stable discriminator for host logging.
    std::set<std::string_view> statuses, errors;
    for (unsigned i = 0; i <= static_cast<unsigned>(Status::DepthExceeded); ++i)
        CHECK(statuses.insert(status_name(static_cast<Status>(i))).second);
    for (unsigned i = 0; i <= static_cast<unsigned>(TxError::AuthorizationOverflow); ++i)
        CHECK(errors.insert(tx_error_name(static_cast<TxError>(i))).second);
    for (const auto& names : {statuses, errors}) {
        CHECK(!names.contains(""));
        CHECK(!names.contains("unknown"));
    }
    CHECK_EQ(std::string_view{status_name(static_cast<Status>(255))}, "unknown");
    CHECK_EQ(std::string_view{tx_error_name(static_cast<TxError>(255))}, "unknown");
}

TEST_CASE(create_nonce_encoding_boundaries) {
    // Cross-check the specialized address path with the general RLP encoder
    // at the single-byte cutover and every change in encoded nonce length.
    const uint64_t nonces[] = {0, 1, 126, 127, 128, 255, 256, 65535, 65536,
                               1ULL << 24, 1ULL << 32, 1ULL << 40, 1ULL << 48,
                               1ULL << 56, UINT64_MAX};
    for (uint64_t nonce : nonces) {
        Bytes payload, encoded;
        rlp::encode_bytes(payload, sender.b, 20);
        rlp::encode_uint(payload, u256{nonce});
        rlp::encode_list(encoded, payload);
        CHECK_EQ(create_address(sender, nonce), Address::from_word(keccak(encoded).to_word()));
    }
}

TEST_CASE(create_deposit_failure_and_collision) {
    for (const auto fork : {Fork::Frontier, Fork::Homestead, Fork::Berlin, Fork::London, Fork::Osaka}) {
        for (const uint8_t byte : {0x00, 0xef}) {
            for (int64_t gas : {217, 218, 219}) {
                State state;
                state.create_genesis_account(sender, 128, 100, {});
                Evm vm(state, fork);
                // Store one byte and return it. Four PUSH1s, MSTORE8 and
                // memory expansion cost 18 gas. Code deposit costs 200.
                const Bytes init{0x60, byte, 0x60, 0, 0x53, 0x60, 1, 0x60, 0, 0xf3};
                Message msg;
                msg.kind = CallKind::Create;
                msg.sender = sender;
                msg.gas = gas;
                msg.value = 7;
                msg.input = init.data();
                msg.input_size = init.size();
                const auto before = state_root(state);
                const auto result = vm.create(msg, 128);
                CHECK_EQ(result.created, create_address(sender, 128));
                CHECK_EQ(result.output_size, 0u);
                const bool forbidden = fork >= Fork::London && byte == 0xef;
                const bool shortfall = gas < 218;
                if (forbidden || (shortfall && fork >= Fork::Homestead)) {
                    CHECK_EQ(result.status, forbidden ? Status::InvalidCode : Status::OutOfGas);
                    CHECK_EQ(result.gas_left, 0);
                    CHECK_EQ(state_root(state), before);
                    continue;
                }
                CHECK_EQ(result.status, Status::Success);
                CHECK_EQ(result.gas_left, shortfall ? gas - 18 : gas - 218);
                CHECK(state.get(sender).balance == u256{93});
                const auto& created = state.get(result.created);
                CHECK(created.balance == u256{7});
                CHECK_EQ(created.code.size(), shortfall ? 0u : 1u);
                if (!shortfall) {
                    CHECK_EQ(created.code_hash(), keccak(Bytes{byte}));
                    const auto committed = state_root(state);
                    const auto duplicate = vm.create(msg, 128);
                    CHECK_EQ(duplicate.status, Status::CreateCollision);
                    CHECK_EQ(duplicate.gas_left, 0);
                    CHECK_EQ(state_root(state), committed);
                }
            }
        }
    }
}

TEST_CASE(transaction_access_list_pricing_and_identity) {
    // Warm storage keys are charged once at execution but a duplicate in
    // the submitted list remains billable in intrinsic gas.
    for (int copies : {0, 1, 2}) {
        State state;
        auto& account = state.create_genesis_account(target, 1, {}, gtest::unhex("5f545f5260205ff3"));
        state.set_genesis_storage(account, {}, 42);
        Evm vm(state, Fork::Osaka);
        vm.block.gas_limit = 100000;
        auto tx = transaction(TxType::AccessList);
        for (int i = 0; i < copies; ++i) tx.access_list.push_back({target, {u256{}}});
        const auto result = vm.transact(tx);
        CHECK_EQ(result.error, TxError::None);
        CHECK_EQ(result.status, Status::Success);
        CHECK_EQ(result.gas_used, 21000u + 4300u * copies + (copies ? 100u : 2100u) + 15u);
        CHECK(result.output_size == 32 && u256::from_be(result.output) == u256{42});
    }

    State state;
    Evm vm(state, Fork::Osaka);
    Message msg;
    msg.code_address = msg.recipient = Address::from_word(4);
    for (unsigned n = 0; n <= 256; ++n) {
        Bytes input(n);
        for (unsigned i = 0; i < n; ++i) input[i] = static_cast<uint8_t>(i + n);
        msg.input = input.data();
        msg.input_size = n;
        msg.gas = 15 + 3 * ((n + 31) / 32);
        const auto result = vm.call(msg);
        CHECK_EQ(result.status, Status::Success);
        CHECK_EQ(result.gas_left, 0);
        CHECK_EQ(result.output_size, n);
        CHECK(!n || (result.output_size == n && std::memcmp(input.data(), result.output, n) == 0));
        --msg.gas;
        const auto shortfall = vm.call(msg);
        CHECK_EQ(shortfall.status, Status::PrecompileFailure);
        CHECK_EQ(shortfall.gas_left, 0);
        CHECK_EQ(shortfall.output_size, 0u);
    }
}
