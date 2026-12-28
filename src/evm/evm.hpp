// The Guillotine EVM: execution context, call frames, message calls, contract creation,
// and transaction processing for Frontier through Osaka.
#pragma once
#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <vector>

#include "base/fork.hpp"
#include "base/types.hpp"
#include "state/state.hpp"

namespace guillotine {

enum class Status : uint8_t {
    Success = 0,
    Revert,
    OutOfGas,
    InvalidOpcode,
    StackUnderflow,
    StackOverflow,
    BadJump,
    StaticViolation,
    ReturnDataOutOfBounds,
    InvalidCode,       // deployed code rejected (size limit, 0xEF prefix)
    CreateCollision,
    PrecompileFailure,
    InsufficientBalance,
    DepthExceeded,
};

const char* status_name(Status s) noexcept;

struct BlockContext {
    Address coinbase;
    uint64_t number = 0;
    uint64_t timestamp = 0;
    uint64_t gas_limit = 0;
    u256 prevrandao; // DIFFICULTY before Paris
    u256 base_fee;
    u256 blob_base_fee;
    u256 chain_id{1};
    // BLOCKHASH source for the 256 most recent blocks; when null, the state-test convention
    // keccak256(decimal block number) is used.
    Hash256 (*block_hash)(void* ctx, uint64_t number) = nullptr;
    void* block_hash_ctx = nullptr;
    std::optional<uint32_t> max_blobs_per_block; // optional custom blob schedule
    uint32_t blob_limit(Fork fork) const noexcept {
        return max_blobs_per_block.value_or(fork >= Fork::Prague ? 9u : 6u);
    }
};

struct AccessListEntry {
    Address address;
    std::vector<u256> keys;
};

struct Authorization {
    u256 chain_id;
    Address address;
    u256 nonce;
    u256 y_parity;
    u256 r;
    u256 s;
};

enum class TxType : uint8_t { Legacy = 0, AccessList = 1, DynamicFee = 2, Blob = 3, SetCode = 4 };

struct Transaction {
    TxType type = TxType::Legacy;
    Address sender;
    std::optional<Address> to; // empty: contract creation
    u256 value;
    Bytes data;
    uint64_t gas_limit = 0; // at most INT64_MAX may remain after intrinsic gas
    uint64_t nonce = 0;
    u256 gas_price;        // legacy and access-list transactions
    u256 max_fee;          // EIP-1559 fee cap
    u256 max_priority_fee; // EIP-1559 tip cap
    std::vector<AccessListEntry> access_list;
    std::vector<Hash256> blob_hashes;
    u256 max_fee_per_blob_gas;
    std::vector<Authorization> authorizations;
    std::optional<u256> chain_id;
};

enum class TxError : uint8_t {
    None = 0,
    IntrinsicGasTooLow,
    FloorGasTooLow,
    GasLimitExceedsBlock,
    GasLimitExceedsCap,
    NonceMismatch,
    NonceMax,
    SenderNotEoa,
    InsufficientFunds,
    FeeCapBelowBaseFee,
    TipAboveFeeCap,
    InitcodeTooLarge,
    TypeNotSupported,
    BlobCreate,
    BlobEmpty,
    BlobTooMany,
    BlobBadVersion,
    BlobFeeCapTooLow,
    SetCodeCreate,
    SetCodeEmpty,
    InvalidSignature,
    ChainIdMismatch,
    GasPriceOverflow,
    InvalidFields,
    AuthorizationOverflow,
    GasLimitUnsupported, // execution gas does not fit the interpreter's int64_t counter
};

const char* tx_error_name(TxError e) noexcept;

struct TxResult {
    TxError error = TxError::None; // != None: the transaction is invalid and changed nothing
    Status status = Status::Success;
    uint64_t gas_used = 0;
    const uint8_t* output = nullptr; // valid until the next call into the Evm
    size_t output_size = 0;
    Address created;
};

enum class CallKind : uint8_t { Call, CallCode, DelegateCall, StaticCall, Create, Create2 };

struct Message {
    CallKind kind = CallKind::Call;
    bool is_static = false;
    uint32_t depth = 0;
    int64_t gas = 0;
    Address recipient;    // account whose storage and balance the code runs against
    Address sender;       // msg.sender
    Address code_address; // account the code is loaded from (CALL family)
    u256 value;
    const uint8_t* input = nullptr; // calldata, or initcode for creation
    size_t input_size = 0;
    u256 salt;                 // CREATE2
    Code* code = nullptr;      // resolved code to execute (CALL family); null: load from code_address
    bool code_resolved = false;
    u256* stack_base = nullptr; // nested interpreter calls borrow the unused tail of their parent's region
};

struct CallResult {
    Status status = Status::Success;
    int64_t gas_left = 0;
    const uint8_t* output = nullptr;
    size_t output_size = 0;
    Address created;
};

class Evm;
struct Program;
union Item;

// Per-call-depth frame memory and precompile output.
struct DepthSlot {
    uint8_t* mem = nullptr;
    uint64_t mem_cap = 0;
    Bytes out; // precompile output buffer
    DepthSlot() = default;
    ~DepthSlot();
    DepthSlot(const DepthSlot&) = delete;
    DepthSlot& operator=(const DepthSlot&) = delete;
};

// One executing call frame. Hot fields first.
struct Frame {
#ifdef GUILLOTINE_OPSTATS
    uint32_t stats_recent = 0;
    uint8_t stats_length = 0;
#endif
#ifdef GUILLOTINE_TRACE
    // Child frames have independent opcode history. A parent resumes its
    // history after returning from a child.
    uint32_t trace_recent = 0;
    uint8_t trace_recent_length = 0;
#endif
    u256* stack; // element 0
    uint8_t* mem;
    uint64_t mem_size; // bytes, a multiple of 32
    const void* tbl0;  // Tier 0 dispatch table for the fork
    const uint16_t* gas_tbl;
    Evm* evm;
    State* state;
    Account* acct;
    const uint8_t* code;
    Code* code_obj;
    TierCache* tier_cache;
    Program* prog;
    const Item* const* t1_jump_map; // Tier 1: pc -> compiled JUMPDEST block
    const uint8_t* input;
    uint64_t input_size;
    const uint8_t* ret_data; // return data of the last sub-call
    uint64_t ret_size;
    int64_t gas;
    uint64_t out_off;
    uint64_t out_size;
    DepthSlot* slot;
    u256 value;
    Address address;
    Address caller;
    uint32_t code_size;
    uint32_t depth;
    Fork fork;
    Status status;
    bool is_static;
};

class Evm {
public:
    Evm(State& state, Fork fork);
    ~Evm();
    Evm(const Evm&) = delete;
    Evm& operator=(const Evm&) = delete;

    State& state;
    const Fork fork;
    BlockContext block;

    // Transaction context visible to opcodes.
    Address origin;
    u256 gas_price;
    const std::vector<Hash256>* blob_hashes = nullptr;

    // When set, code is analyzed into the Tier 1 schedule on first execution instead of
    // starting in Tier 0.
    bool eager_tier1 = false;
    // When false, code never leaves Tier 0.
    bool enable_tier1 = true;
    // When false, the Tier 1 analyzer emits one handler per opcode (no superinstructions).
    bool enable_fusion = true;

    // Validates and executes a transaction against the state. The state changes stay in the
    // journal: the caller commits them (State::commit_all) or reverts to a checkpoint.
    TxResult transact(const Transaction& tx);

    // One delegation hop. Nested calls also charge access to the delegate.
    Code* resolve_code(Account& target, uint64_t* access_cost = nullptr);
    CallResult call(const Message& msg);
    CallResult create(const Message& msg, uint64_t sender_nonce);

    Hash256 get_block_hash(uint64_t number) const;

    DepthSlot& depth_slot(uint32_t depth);

    // Intrinsic gas and the EIP-7623 floor for a transaction at this fork.
    struct IntrinsicGas {
        uint64_t intrinsic;
        uint64_t floor;
    };
    IntrinsicGas intrinsic_gas(const Transaction& tx) const noexcept;

private:
    CallResult run_code(const Message& msg, Account& acct, Code* code, bool is_create);
    int64_t apply_authorizations(const Transaction& tx);

    DepthSlot root_slot_;
    std::vector<std::unique_ptr<DepthSlot>> child_slots_;

};

// Runs a prepared frame to completion (interp.cpp).
void run_frame(Frame& f);

// Writes executed-opcode counts as JSON. False if unavailable or writing failed.
bool opstats_dump(std::FILE* out);

// Address derivation.
Address create_address(const Address& sender, uint64_t nonce) noexcept;
Address create2_address(const Address& sender, const u256& salt, const Hash256& initcode_hash) noexcept;

} // namespace guillotine
