#include "evm/evm.hpp"

#include <cstdio>
#include <cstdlib>

#include "evm/analysis.hpp"
#include "precompiles/precompiles.hpp"
#include "trie/rlp.hpp"

namespace guillotine {

const char* status_name(Status s) noexcept {
    switch (s) {
    case Status::Success: return "success";
    case Status::Revert: return "revert";
    case Status::OutOfGas: return "out of gas";
    case Status::InvalidOpcode: return "invalid opcode";
    case Status::StackUnderflow: return "stack underflow";
    case Status::StackOverflow: return "stack overflow";
    case Status::BadJump: return "bad jump destination";
    case Status::StaticViolation: return "state change in static call";
    case Status::ReturnDataOutOfBounds: return "return data out of bounds";
    case Status::InvalidCode: return "invalid deployed code";
    case Status::CreateCollision: return "create collision";
    case Status::PrecompileFailure: return "precompile failure";
    case Status::InsufficientBalance: return "insufficient balance";
    case Status::DepthExceeded: return "call depth exceeded";
    }
    return "unknown";
}

const char* tx_error_name(TxError e) noexcept {
    switch (e) {
    case TxError::None: return "none";
    case TxError::IntrinsicGasTooLow: return "intrinsic gas too low";
    case TxError::FloorGasTooLow: return "gas limit below the calldata floor";
    case TxError::GasLimitExceedsBlock: return "gas limit exceeds the block gas limit";
    case TxError::GasLimitExceedsCap: return "gas limit exceeds the transaction gas cap";
    case TxError::NonceMismatch: return "nonce mismatch";
    case TxError::NonceMax: return "nonce is at its maximum";
    case TxError::SenderNotEoa: return "sender is not an EOA";
    case TxError::InsufficientFunds: return "insufficient funds";
    case TxError::FeeCapBelowBaseFee: return "fee cap below the base fee";
    case TxError::TipAboveFeeCap: return "priority fee above the fee cap";
    case TxError::InitcodeTooLarge: return "initcode too large";
    case TxError::TypeNotSupported: return "transaction type not supported at this fork";
    case TxError::BlobCreate: return "blob transaction cannot create a contract";
    case TxError::BlobEmpty: return "blob transaction without blobs";
    case TxError::BlobTooMany: return "too many blobs";
    case TxError::BlobBadVersion: return "invalid blob versioned hash";
    case TxError::BlobFeeCapTooLow: return "blob fee cap below the blob base fee";
    case TxError::SetCodeCreate: return "set-code transaction cannot create a contract";
    case TxError::SetCodeEmpty: return "set-code transaction without authorizations";
    case TxError::ChainIdMismatch: return "chain id mismatch";
    case TxError::GasPriceOverflow: return "gas limit times price overflows";
    }
    return "unknown";
}

// ------------------------------------------------------------------ depth slots

DepthSlot::DepthSlot() {
    stack_alloc = static_cast<u256*>(std::aligned_alloc(64, sizeof(u256) * 1088));
}

DepthSlot::~DepthSlot() {
    std::free(stack_alloc);
    std::free(mem);
}

namespace {

// Thread-local slab of depth slots: a new Evm reuses the stacks and frame memory of
// earlier ones instead of allocating (and page-faulting) fresh ones.
struct SlotPool {
    std::vector<std::unique_ptr<DepthSlot>> free;
};
SlotPool& slot_pool() {
    static thread_local SlotPool pool;
    return pool;
}
constexpr size_t kMaxPooledSlots = 1100;
constexpr uint64_t kMaxPooledMemory = 1u << 20; // larger frame memories are released

} // namespace

DepthSlot& Evm::depth_slot(uint32_t depth) {
    if (depth >= slots_.size()) [[unlikely]] slots_.resize(static_cast<size_t>(depth) + 1);
    auto& p = slots_[depth];
    if (!p) [[unlikely]] {
        SlotPool& pool = slot_pool();
        if (!pool.free.empty()) {
            p = std::move(pool.free.back());
            pool.free.pop_back();
        } else {
            p = std::make_unique<DepthSlot>();
        }
    }
    return *p;
}

// ------------------------------------------------------------------ construction

Evm::Evm(State& st, Fork fk) : state(st), fork(fk) {
    state.fork = fk;
    if (fork >= Fork::Berlin && !state.precompile_accounts_ready) {
        state.precompile_accounts.clear();
        Address a;
        for (int i = 1; i <= 0x11; ++i) {
            a.b[19] = static_cast<uint8_t>(i);
            if (precompiles::is_precompile(fork, a.b)) state.precompile_accounts.push_back(&state.get(a));
        }
        a.b[19] = 0;
        a.b[18] = 1; // 0x100: P256VERIFY
        if (precompiles::is_precompile(fork, a.b)) state.precompile_accounts.push_back(&state.get(a));
        state.precompile_accounts_ready = true;
    }
}

Evm::~Evm() {
    SlotPool& pool = slot_pool();
    for (auto& p : slots_) {
        if (!p || pool.free.size() >= kMaxPooledSlots) continue;
        if (p->mem_cap > kMaxPooledMemory) {
            std::free(p->mem);
            p->mem = nullptr;
            p->mem_cap = 0;
        }
        pool.free.push_back(std::move(p));
    }
}

Hash256 Evm::get_block_hash(uint64_t number) const {
    if (block.block_hash != nullptr) return block.block_hash(block.block_hash_ctx, number);
    char buf[32];
    const int n = std::snprintf(buf, sizeof buf, "%llu", static_cast<unsigned long long>(number));
    return keccak(ByteView(reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(n)));
}

// ------------------------------------------------------------------ addresses

Address create_address(const Address& sender, uint64_t nonce) noexcept {
    uint8_t buf[1 + 21 + 9];
    size_t n = 1;
    buf[n++] = 0x94;
    std::memcpy(buf + n, sender.b, 20);
    n += 20;
    if (nonce == 0) {
        buf[n++] = 0x80;
    } else if (nonce < 0x80) {
        buf[n++] = static_cast<uint8_t>(nonce);
    } else {
        const unsigned len = (64 - static_cast<unsigned>(std::countl_zero(nonce)) + 7) / 8;
        buf[n++] = static_cast<uint8_t>(0x80 + len);
        for (unsigned i = 0; i < len; ++i) buf[n++] = static_cast<uint8_t>(nonce >> (8 * (len - 1 - i)));
    }
    buf[0] = static_cast<uint8_t>(0xc0 + (n - 1));
    uint8_t h[32];
    keccak256(buf, n, h);
    Address out;
    std::memcpy(out.b, h + 12, 20);
    return out;
}

Address create2_address(const Address& sender, const u256& salt, const Hash256& initcode_hash) noexcept {
    uint8_t buf[85];
    buf[0] = 0xff;
    std::memcpy(buf + 1, sender.b, 20);
    salt.to_be(buf + 21);
    std::memcpy(buf + 53, initcode_hash.b, 32);
    uint8_t h[32];
    keccak256(buf, sizeof buf, h);
    Address out;
    std::memcpy(out.b, h + 12, 20);
    return out;
}

// ------------------------------------------------------------------ frames

CallResult Evm::run_code(const Message& msg, Account& acct, Code* code, bool) {
    DepthSlot& slot = depth_slot(msg.depth);
    Frame f;
    f.stack = slot.stack_alloc + 1;
    f.mem = slot.mem;
    f.mem_size = 0;
    f.evm = this;
    f.state = &state;
    f.acct = &acct;
    f.code = code->bytes;
    f.code_obj = code;
    f.code_size = code->size;
    f.input = msg.input;
    f.input_size = msg.input_size;
    f.ret_data = nullptr;
    f.ret_size = 0;
    f.gas = msg.gas;
    f.out_off = 0;
    f.out_size = 0;
    f.slot = &slot;
    f.value = msg.value;
    f.address = msg.recipient;
    f.caller = msg.sender;
    f.depth = msg.depth;
    f.fork = fork;
    f.status = Status::Success;
    f.is_static = msg.is_static;

    run_frame(f);

    CallResult r;
    r.status = f.status;
    if (f.status == Status::Success || f.status == Status::Revert) {
        r.gas_left = f.gas;
        r.output = f.mem + f.out_off;
        r.output_size = f.out_size;
    }
    return r;
}

CallResult Evm::call(const Message& msg) {
    const Checkpoint cp = state.checkpoint();
    Account& recipient = state.get(msg.recipient);

    if (msg.kind == CallKind::Call) {
        // Before Spurious Dragon every call brings its target into existence. From Spurious
        // Dragon a zero-value call to a non-existent account leaves no trace.
        if (fork < Fork::SpuriousDragon || recipient.exists || !msg.value.is_zero()) state.touch(recipient);
        if (!msg.value.is_zero()) {
            state.sub_balance(state.get(msg.sender), msg.value);
            state.set_balance(recipient, add(recipient.balance, msg.value));
        }
    } else if (msg.kind == CallKind::StaticCall) {
        if (recipient.exists) state.touch(recipient);
    }

    if (precompiles::is_precompile(fork, msg.code_address.b)) {
        DepthSlot& slot = depth_slot(msg.depth);
        const auto pr = precompiles::execute(fork, msg.code_address.b, ByteView(msg.input, msg.input_size),
                                             static_cast<uint64_t>(msg.gas), slot.out);
        CallResult r;
        if (!pr.ok) {
            state.revert(cp);
            r.status = Status::PrecompileFailure;
            return r;
        }
        r.gas_left = msg.gas - static_cast<int64_t>(pr.gas_cost);
        r.output = slot.out.data();
        r.output_size = slot.out.size();
        return r;
    }

    Code* code = msg.code;
    if (!msg.code_resolved) {
        code = state.get(msg.code_address).code.get();
        if (fork >= Fork::Prague && code != nullptr && code->is_delegation())
            code = state.get(code->delegation_target()).code.get();
    }
    if (code == nullptr || code->size == 0) {
        CallResult r;
        r.gas_left = msg.gas;
        return r;
    }

    CallResult r = run_code(msg, recipient, code, false);
    if (r.status != Status::Success) state.revert(cp);
    return r;
}

CallResult Evm::create(const Message& msg, uint64_t sender_nonce) {
    Address addr;
    if (msg.kind == CallKind::Create2) {
        addr = create2_address(msg.sender, msg.salt, keccak(ByteView(msg.input, msg.input_size)));
    } else {
        addr = create_address(msg.sender, sender_nonce);
    }

    Account& acct = state.get(addr);
    if (fork >= Fork::Berlin) (void)state.warm_account(acct);

    CallResult r;
    r.created = addr;
    // EIP-684 / EIP-7610: an address with a nonce, code, or storage cannot be created over.
    if (acct.nonce != 0 || acct.has_code() || acct.storage.has_nonzero()) {
        r.status = Status::CreateCollision;
        return r;
    }

    const Checkpoint cp = state.checkpoint();
    state.touch(acct);
    state.mark_created(acct);
    if (fork >= Fork::SpuriousDragon) state.set_nonce(acct, 1);
    if (!msg.value.is_zero()) {
        state.sub_balance(state.get(msg.sender), msg.value);
        state.set_balance(acct, add(acct.balance, msg.value));
    }

    if (msg.input_size == 0) {
        r.gas_left = msg.gas;
        return r;
    }

    Message m = msg;
    m.recipient = addr;
    m.input = nullptr;
    m.input_size = 0;
    const CodeRef initcode = CodeRef::make(msg.input, msg.input_size);
    r = run_code(m, acct, initcode.get(), true);
    r.created = addr;

    if (r.status == Status::Success) {
        const size_t size = r.output_size;
        if (fork >= Fork::SpuriousDragon && size > 24576) {
            r.status = Status::InvalidCode; // EIP-170
        } else if (fork >= Fork::London && size != 0 && r.output[0] == 0xef) {
            r.status = Status::InvalidCode; // EIP-3541
        } else {
            const int64_t deposit = 200 * static_cast<int64_t>(size);
            if (r.gas_left < deposit) {
                // Frontier keeps the account with empty code; later forks fail the creation.
                if (fork >= Fork::Homestead) r.status = Status::OutOfGas;
            } else {
                r.gas_left -= deposit;
                if (size != 0) state.set_code(acct, CodeRef::make(r.output, size));
            }
        }
        r.output_size = 0;
    }
    if (r.status != Status::Success) {
        state.revert(cp);
        if (r.status != Status::Revert) {
            r.gas_left = 0;
            r.output_size = 0;
        }
    }
    return r;
}

// ------------------------------------------------------------------ transactions

Evm::IntrinsicGas Evm::intrinsic_gas(const Transaction& tx) const noexcept {
    const bool is_create = !tx.to.has_value();
    uint64_t zeros = 0;
    for (uint8_t b : tx.data) zeros += b == 0;
    const uint64_t nonzeros = tx.data.size() - zeros;

    uint64_t gas = 21000;
    if (is_create && fork >= Fork::Homestead) gas += 32000;
    gas += zeros * 4 + nonzeros * (fork >= Fork::Istanbul ? 16 : 68);
    for (const auto& e : tx.access_list) gas += 2400 + 1900 * e.keys.size();
    if (is_create && fork >= Fork::Shanghai) gas += 2 * ((tx.data.size() + 31) / 32);
    gas += 25000 * tx.authorizations.size();

    uint64_t floor = 0;
    if (fork >= Fork::Prague) floor = 21000 + 10 * (zeros + 4 * nonzeros); // EIP-7623
    return {gas, floor};
}

namespace {

// a * b, reporting overflow past 256 bits.
bool mul_overflow(const u256& a, const u256& b, u256& out) noexcept {
    uint64_t p[8];
    mul_wide(a, b, p);
    out = u256{p[0], p[1], p[2], p[3]};
    return (p[4] | p[5] | p[6] | p[7]) != 0;
}

bool add_overflow(const u256& a, const u256& b, u256& out) noexcept {
    uint64_t carry;
    out = add_carry(a, b, carry);
    return carry != 0;
}

constexpr uint64_t kGasPerBlob = 131072;
constexpr uint64_t kTxGasCap = 16777216; // EIP-7825

// Half of the secp256k1 group order: signatures with s above it are malleable.
const u256 kSecp256k1HalfN{0xDFE92F46681B20A0ULL, 0x5D576E7357A4501DULL, 0xFFFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL};

} // namespace

int64_t Evm::apply_authorizations(const Transaction& tx) {
    int64_t refund = 0;
    Address ecrecover;
    ecrecover.b[19] = 1;
    Bytes payload, encoded, recovered;
    for (const Authorization& auth : tx.authorizations) {
        if (!auth.chain_id.is_zero() && !(auth.chain_id == block.chain_id)) continue;
        if (!auth.nonce.fits_u64() || auth.nonce.w[0] == UINT64_MAX) continue;
        if (!auth.y_parity.fits_u64() || auth.y_parity.w[0] > 1) continue;
        if (auth.r.is_zero() || auth.s.is_zero() || gt(auth.s, kSecp256k1HalfN)) continue;

        // authority = ecrecover(keccak(0x05 || rlp([chain_id, address, nonce])), y_parity, r, s)
        payload.clear();
        rlp::encode_uint(payload, auth.chain_id);
        rlp::encode_bytes(payload, auth.address.b, 20);
        rlp::encode_uint(payload, auth.nonce);
        encoded.clear();
        encoded.push_back(0x05);
        rlp::encode_list(encoded, payload);
        uint8_t input[128] = {};
        keccak256(encoded.data(), encoded.size(), input);
        input[63] = static_cast<uint8_t>(27 + auth.y_parity.w[0]);
        auth.r.to_be(input + 64);
        auth.s.to_be(input + 96);
        const auto pr = precompiles::execute(fork, ecrecover.b, ByteView(input, 128), 3000, recovered);
        if (!pr.ok || recovered.size() != 32) continue;
        Address authority;
        std::memcpy(authority.b, recovered.data() + 12, 20);

        Account& a = state.get(authority);
        (void)state.warm_account(a);
        if (a.has_code() && !a.code->is_delegation()) continue;
        if (a.nonce != auth.nonce.w[0]) continue;
        if (a.exists) refund += 12500; // PER_EMPTY_ACCOUNT_COST - PER_AUTH_BASE_COST

        state.touch(a);
        if (auth.address.is_zero()) {
            state.set_code(a, CodeRef{});
        } else {
            uint8_t designator[23] = {0xef, 0x01, 0x00};
            std::memcpy(designator + 3, auth.address.b, 20);
            state.set_code(a, CodeRef::make(designator, sizeof designator));
        }
        state.set_nonce(a, a.nonce + 1);
    }
    return refund;
}

TxResult Evm::transact(const Transaction& tx) {
    TxResult res;
    const auto invalid = [&res](TxError e) {
        res.error = e;
        return res;
    };
    const bool is_create = !tx.to.has_value();

    // ---- validity
    if ((tx.type == TxType::AccessList && fork < Fork::Berlin) || (tx.type == TxType::DynamicFee && fork < Fork::London) ||
        (tx.type == TxType::Blob && fork < Fork::Cancun) || (tx.type == TxType::SetCode && fork < Fork::Prague))
        return invalid(TxError::TypeNotSupported);
    if (tx.chain_id.has_value() && !(*tx.chain_id == block.chain_id)) return invalid(TxError::ChainIdMismatch);

    const IntrinsicGas ig = intrinsic_gas(tx);
    if (tx.gas_limit < ig.intrinsic) return invalid(TxError::IntrinsicGasTooLow);
    if (tx.gas_limit < ig.floor) return invalid(TxError::FloorGasTooLow);
    if (fork >= Fork::Osaka && tx.gas_limit > kTxGasCap) return invalid(TxError::GasLimitExceedsCap);
    if (tx.gas_limit > block.gas_limit) return invalid(TxError::GasLimitExceedsBlock);
    if (is_create && fork >= Fork::Shanghai && tx.data.size() > 49152) return invalid(TxError::InitcodeTooLarge);

    u256 fee_cap, effective_price;
    if (tx.type >= TxType::DynamicFee) {
        fee_cap = tx.max_fee;
        if (lt(tx.max_fee, block.base_fee)) return invalid(TxError::FeeCapBelowBaseFee);
        if (gt(tx.max_priority_fee, tx.max_fee)) return invalid(TxError::TipAboveFeeCap);
        const u256 room = sub(tx.max_fee, block.base_fee);
        effective_price = add(block.base_fee, lt(tx.max_priority_fee, room) ? tx.max_priority_fee : room);
    } else {
        fee_cap = tx.gas_price;
        if (fork >= Fork::London && lt(tx.gas_price, block.base_fee)) return invalid(TxError::FeeCapBelowBaseFee);
        effective_price = tx.gas_price;
    }

    const uint64_t blob_gas = kGasPerBlob * tx.blob_hashes.size();
    if (tx.type == TxType::Blob) {
        if (is_create) return invalid(TxError::BlobCreate);
        if (tx.blob_hashes.empty()) return invalid(TxError::BlobEmpty);
        if (tx.blob_hashes.size() > tx.max_blobs_per_block) return invalid(TxError::BlobTooMany);
        if (fork >= Fork::Osaka && tx.blob_hashes.size() > 6) return invalid(TxError::BlobTooMany); // EIP-7594
        for (const auto& h : tx.blob_hashes)
            if (h.b[0] != 0x01) return invalid(TxError::BlobBadVersion);
        if (lt(tx.max_fee_per_blob_gas, block.blob_base_fee)) return invalid(TxError::BlobFeeCapTooLow);
    }
    if (tx.type == TxType::SetCode) {
        if (is_create) return invalid(TxError::SetCodeCreate);
        if (tx.authorizations.empty()) return invalid(TxError::SetCodeEmpty);
    }

    Account& sender = state.get(tx.sender);
    if (tx.nonce == UINT64_MAX) return invalid(TxError::NonceMax);
    if (sender.nonce != tx.nonce) return invalid(TxError::NonceMismatch);
    if (sender.has_code() && !sender.code->is_delegation()) return invalid(TxError::SenderNotEoa); // EIP-3607

    // The sender must cover gas at the fee cap, the value, and blob gas at the blob fee cap.
    u256 max_cost;
    if (mul_overflow(u256{tx.gas_limit}, fee_cap, max_cost)) return invalid(TxError::GasPriceOverflow);
    if (add_overflow(max_cost, tx.value, max_cost)) return invalid(TxError::InsufficientFunds);
    if (blob_gas != 0) {
        u256 blob_cost;
        if (mul_overflow(u256{blob_gas}, tx.max_fee_per_blob_gas, blob_cost)) return invalid(TxError::InsufficientFunds);
        if (add_overflow(max_cost, blob_cost, max_cost)) return invalid(TxError::InsufficientFunds);
    }
    if (lt(sender.balance, max_cost)) return invalid(TxError::InsufficientFunds);

    // ---- execution
    state.begin_transaction();
    origin = tx.sender;
    gas_price = effective_price;
    blob_hashes = &tx.blob_hashes;

    u256 upfront = mul(u256{tx.gas_limit}, effective_price);
    if (blob_gas != 0) upfront = add(upfront, mul(u256{blob_gas}, block.blob_base_fee));
    state.sub_balance(sender, upfront);
    state.set_nonce(sender, tx.nonce + 1);

    if (fork >= Fork::Berlin) {
        state.prewarm_account(sender);
        for (Account* p : state.precompile_accounts) state.prewarm_account(*p);
        for (const auto& e : tx.access_list) {
            Account& a = state.get(e.address);
            state.prewarm_account(a);
            for (const u256& k : e.keys) state.prewarm_slot(a, k);
        }
        if (fork >= Fork::Shanghai) state.prewarm_account(state.get(block.coinbase)); // EIP-3651
    }

    if (tx.type == TxType::SetCode) state.refund += apply_authorizations(tx);

    const int64_t gas = static_cast<int64_t>(tx.gas_limit - ig.intrinsic);
    CallResult r;
    Message msg;
    msg.depth = 0;
    msg.gas = gas;
    msg.sender = tx.sender;
    msg.value = tx.value;
    msg.input = tx.data.data();
    msg.input_size = tx.data.size();
    if (is_create) {
        msg.kind = CallKind::Create;
        r = create(msg, tx.nonce);
        res.created = r.created;
    } else {
        msg.kind = CallKind::Call;
        msg.recipient = *tx.to;
        msg.code_address = *tx.to;
        Account& target = state.get(*tx.to);
        if (fork >= Fork::Berlin) state.prewarm_account(target);
        if (fork >= Fork::Prague && target.has_code() && target.code->is_delegation())
            state.prewarm_account(state.get(target.code->delegation_target()));
        r = call(msg);
    }

    uint64_t gas_used = tx.gas_limit - static_cast<uint64_t>(r.gas_left);
    const uint64_t refund_cap = gas_used / (fork >= Fork::London ? 5 : 2);
    const uint64_t counter = state.refund > 0 ? static_cast<uint64_t>(state.refund) : 0;
    gas_used -= counter < refund_cap ? counter : refund_cap;
    if (gas_used < ig.floor) gas_used = ig.floor;

    // Return unused gas to the sender and pay the coinbase its tip.
    state.add_balance(sender, mul(u256{tx.gas_limit - gas_used}, effective_price));
    const u256 tip = fork >= Fork::London ? sub(effective_price, block.base_fee) : effective_price;
    state.add_balance(state.get(block.coinbase), mul(u256{gas_used}, tip));

    state.finalize_transaction();

    res.status = r.status;
    res.gas_used = gas_used;
    res.output = r.output;
    res.output_size = r.output_size;
    return res;
}

} // namespace guillotine
