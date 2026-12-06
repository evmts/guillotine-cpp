// The adaptive two-tier interpreter.
//
// Tier 0 executes raw bytecode: per-opcode gas and stack checks, lazy JUMPDEST scanning,
// no preprocessing. Tier 1 executes the analyzed dispatch schedule: gas and stack bounds
// are checked once per basic block, static jumps are pre-resolved, and common opcode
// sequences run as single superinstructions. Opcode semantics are written once as
// templates and instantiated for both tiers.
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <utility>
#include <vector>

#include "base/fork.hpp"
#include "base/types.hpp"
#include "evm/analysis.hpp"
#include "evm/evm.hpp"
#include "evm/optable.hpp"

namespace guillotine {

namespace {

#define PN __attribute__((preserve_none))
#define MUSTTAIL [[clang::musttail]]
#define ALWAYS_INLINE [[gnu::always_inline]] inline
#define NOINLINE [[gnu::noinline]]

#define ARGS const Item* ip, u256* sp, int64_t gas, Frame* f, uint64_t t0, uint64_t t1, uint64_t t2, uint64_t t3
#define PASS ip, sp, gas, f, t0, t1, t2, t3

struct T0 {
    static constexpr bool tier0 = true;
};
struct T1 {
    static constexpr bool tier0 = false;
};

// Largest memory offset or size the interpreter accepts; anything larger costs more gas
// than any transaction can carry.
constexpr uint64_t kMemLimit = 1ULL << 32;

// Tier promotion policy.
constexpr uint32_t kTier1CallThreshold = 2; // calls of the same code that stay in Tier 0
constexpr uint32_t kTier1BackedgeThreshold = 4; // taken backward jumps in one Tier 0 frame

#define TOS (u256{t0, t1, t2, t3})
#define SET(expr)                                                                                                      \
    do {                                                                                                               \
        const u256 r_ = (expr);                                                                                        \
        t0 = r_.w[0];                                                                                                  \
        t1 = r_.w[1];                                                                                                  \
        t2 = r_.w[2];                                                                                                  \
        t3 = r_.w[3];                                                                                                  \
    } while (0)
#define SET64(v)                                                                                                       \
    do {                                                                                                               \
        t0 = (v);                                                                                                      \
        t1 = 0;                                                                                                        \
        t2 = 0;                                                                                                        \
        t3 = 0;                                                                                                        \
    } while (0)
// Writes the cached top into its stack slot.
#define SPILL()                                                                                                        \
    do {                                                                                                               \
        sp->w[0] = t0;                                                                                                 \
        sp->w[1] = t1;                                                                                                 \
        sp->w[2] = t2;                                                                                                 \
        sp->w[3] = t3;                                                                                                 \
    } while (0)
// Reloads the cached top from its stack slot.
#define LOAD()                                                                                                         \
    do {                                                                                                               \
        t0 = sp->w[0];                                                                                                 \
        t1 = sp->w[1];                                                                                                 \
        t2 = sp->w[2];                                                                                                 \
        t3 = sp->w[3];                                                                                                 \
    } while (0)
#define PUSH_SLOT()                                                                                                    \
    do {                                                                                                               \
        SPILL();                                                                                                       \
        ++sp;                                                                                                          \
    } while (0)

#define FAIL(st)                                                                                                       \
    do {                                                                                                               \
        f->status = (st);                                                                                              \
        return;                                                                                                        \
    } while (0)

#define PC0 (reinterpret_cast<const uint8_t*>(ip))
#define DISPATCH0() MUSTTAIL return static_cast<const Handler*>(f->tbl0)[*PC0](PASS)
#define DISPATCH1() MUSTTAIL return ip->fn(PASS)

// Tier 0 per-instruction checks: static gas, stack underflow, stack overflow.
#define PRELUDE(OPC, IN, GROW)                                                                                         \
    if constexpr (T::tier0) {                                                                                          \
        gas -= f->gas_tbl[(OPC)];                                                                                      \
        if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);                                                              \
        if ((IN) > 0 && (sp - f->stack) < (IN)-1) [[unlikely]] FAIL(Status::StackUnderflow);                           \
        if ((GROW) > 0 && (sp - f->stack) >= 1024 - (GROW)) [[unlikely]] FAIL(Status::StackOverflow);                  \
    }

// Advance past the current instruction: L0 bytecode bytes in Tier 0, L1 items in Tier 1.
#define NEXT(L0, L1)                                                                                                   \
    if constexpr (T::tier0) {                                                                                          \
        ip = reinterpret_cast<const Item*>(PC0 + (L0));                                                                \
        DISPATCH0();                                                                                                   \
    } else {                                                                                                           \
        ip += (L1);                                                                                                    \
        DISPATCH1();                                                                                                   \
    }

#define HANDLER(name)                                                                                                  \
    template <class T>                                                                                                 \
    PN void name(ARGS)

// ------------------------------------------------------------------ memory

ALWAYS_INLINE uint64_t memory_cost(uint64_t words) noexcept { return 3 * words + words * words / 512; }

// Grows frame memory to cover [0, end) and charges the expansion. Returns the remaining
// gas: negative when the expansion is unaffordable.
NOINLINE int64_t grow_memory(Frame* f, int64_t gas, uint64_t end) noexcept {
    const uint64_t new_words = (end + 31) / 32;
    const uint64_t old_words = f->mem_size / 32;
    const uint64_t cost = memory_cost(new_words) - memory_cost(old_words);
    if (cost > static_cast<uint64_t>(gas)) return -1;
    gas -= static_cast<int64_t>(cost);
    const uint64_t new_size = new_words * 32;
    DepthSlot* slot = f->slot;
    if (new_size > slot->mem_cap) {
        uint64_t cap = slot->mem_cap == 0 ? 4096 : slot->mem_cap * 2;
        while (cap < new_size) cap *= 2;
        uint8_t* p = static_cast<uint8_t*>(std::realloc(slot->mem, cap));
        if (p == nullptr) return -1;
        slot->mem = p;
        slot->mem_cap = cap;
        f->mem = p;
    }
    std::memset(f->mem + f->mem_size, 0, new_size - f->mem_size);
    f->mem_size = new_size;
    return gas;
}

ALWAYS_INLINE bool fail(Frame* f, Status s) noexcept {
    f->status = s;
    return false;
}

// Validates a (offset, size) memory operand pair and expands memory, charging f->gas.
ALWAYS_INLINE bool mem_region(Frame* f, const u256& off, const u256& size, uint64_t& o, uint64_t& n) noexcept {
    if (size.is_zero()) {
        o = 0;
        n = 0;
        return true;
    }
    if (!size.fits_u64() || !off.fits_u64() || size.w[0] > kMemLimit || off.w[0] > kMemLimit) [[unlikely]]
        return fail(f, Status::OutOfGas);
    o = off.w[0];
    n = size.w[0];
    if (o + n > f->mem_size) {
        f->gas = grow_memory(f, f->gas, o + n);
        if (f->gas < 0) [[unlikely]] return fail(f, Status::OutOfGas);
    }
    return true;
}

ALWAYS_INLINE bool charge(Frame* f, uint64_t cost) noexcept {
    if (cost > static_cast<uint64_t>(f->gas)) [[unlikely]] {
        f->gas = -1;
        return fail(f, Status::OutOfGas);
    }
    f->gas -= static_cast<int64_t>(cost);
    return true;
}

ALWAYS_INLINE uint64_t to_words(uint64_t n) noexcept { return (n + 31) / 32; }

// ------------------------------------------------------------------ program cache

NOINLINE Program* ensure_program(Frame* f) {
    Code* c = f->code_obj;
    if (c->program == nullptr || c->program_fork != f->fork) {
        if (c->program != nullptr) destroy_program(c->program);
        c->program = analyze(c->bytes, c->size, f->fork, f->evm->enable_fusion);
        c->program_fork = f->fork;
    }
    f->prog = c->program;
    return c->program;
}

// ------------------------------------------------------------------ halting

HANDLER(op_stop) {
    PRELUDE(op::STOP, 0, 0);
    f->gas = gas;
    f->out_size = 0;
    f->status = Status::Success;
}

HANDLER(op_invalid) { FAIL(Status::InvalidOpcode); }

// ------------------------------------------------------------------ arithmetic

#define BINARY(name, OPC, expr)                                                                                        \
    HANDLER(name) {                                                                                                    \
        PRELUDE(OPC, 2, 0);                                                                                            \
        const u256 a = TOS;                                                                                            \
        --sp;                                                                                                          \
        const u256 b = *sp;                                                                                            \
        SET(expr);                                                                                                     \
        NEXT(1, 1);                                                                                                    \
    }

#define BINARY_BOOL(name, OPC, expr)                                                                                   \
    HANDLER(name) {                                                                                                    \
        PRELUDE(OPC, 2, 0);                                                                                            \
        const u256 a = TOS;                                                                                            \
        --sp;                                                                                                          \
        const u256 b = *sp;                                                                                            \
        SET64(static_cast<uint64_t>(expr));                                                                            \
        NEXT(1, 1);                                                                                                    \
    }

#define UNARY(name, OPC, expr)                                                                                         \
    HANDLER(name) {                                                                                                    \
        PRELUDE(OPC, 1, 0);                                                                                            \
        const u256 a = TOS;                                                                                            \
        SET(expr);                                                                                                     \
        NEXT(1, 1);                                                                                                    \
    }

#define TERNARY(name, OPC, expr)                                                                                       \
    HANDLER(name) {                                                                                                    \
        PRELUDE(OPC, 3, 0);                                                                                            \
        const u256 a = TOS;                                                                                            \
        const u256 b = sp[-1];                                                                                         \
        const u256 c = sp[-2];                                                                                         \
        sp -= 2;                                                                                                       \
        SET(expr);                                                                                                     \
        NEXT(1, 1);                                                                                                    \
    }

BINARY(op_add, op::ADD, add(a, b))
BINARY(op_mul, op::MUL, mul(a, b))
BINARY(op_sub, op::SUB, sub(a, b))
BINARY(op_div, op::DIV, div(a, b))
BINARY(op_sdiv, op::SDIV, sdiv(a, b))
BINARY(op_mod, op::MOD, mod(a, b))
BINARY(op_smod, op::SMOD, smod(a, b))
TERNARY(op_addmod, op::ADDMOD, addmod(a, b, c))
TERNARY(op_mulmod, op::MULMOD, mulmod(a, b, c))
BINARY(op_signextend, op::SIGNEXTEND, signextend(a, b))

BINARY_BOOL(op_lt, op::LT, lt(a, b))
BINARY_BOOL(op_gt, op::GT, gt(a, b))
BINARY_BOOL(op_slt, op::SLT, slt(a, b))
BINARY_BOOL(op_sgt, op::SGT, sgt(a, b))
BINARY_BOOL(op_eq, op::EQ, a == b)
BINARY(op_and, op::AND, bit_and(a, b))
BINARY(op_or, op::OR, bit_or(a, b))
BINARY(op_xor, op::XOR, bit_xor(a, b))
BINARY(op_byte, op::BYTE, byte_at(a, b))
BINARY(op_shl, op::SHL, shl(a, b))
BINARY(op_shr, op::SHR, shr(a, b))
BINARY(op_sar, op::SAR, sar(a, b))
UNARY(op_not, op::NOT, bit_not(a))
UNARY(op_iszero, op::ISZERO, u256{static_cast<uint64_t>(a.is_zero())})
UNARY(op_clz, op::CLZ, u256{static_cast<uint64_t>(clz(a))})

HANDLER(op_exp) {
    PRELUDE(op::EXP, 2, 0);
    const u256 base = TOS;
    --sp;
    const u256 exponent = *sp;
    const int64_t byte_cost = f->fork >= Fork::SpuriousDragon ? 50 : 10;
    gas -= byte_cost * static_cast<int64_t>(byte_length(exponent));
    if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    SET(exp(base, exponent));
    NEXT(1, 1);
}

// ------------------------------------------------------------------ stack

HANDLER(op_pop) {
    PRELUDE(op::POP, 1, 0);
    --sp;
    LOAD();
    NEXT(1, 1);
}

template <class T, int N>
PN void op_dup(ARGS) {
    PRELUDE(op::DUP1 + N - 1, N, 1);
    if (N == 1) {
        PUSH_SLOT();
    } else {
        const u256 v = sp[-(N - 1)];
        PUSH_SLOT();
        SET(v);
    }
    NEXT(1, 1);
}

template <class T, int N>
PN void op_swap(ARGS) {
    PRELUDE(op::SWAP1 + N - 1, N + 1, 0);
    const u256 v = sp[-N];
    sp[-N] = TOS;
    SET(v);
    NEXT(1, 1);
}

// Tier 0 PUSH0..PUSH32: the immediate is read straight from the bytecode.
template <class T, int N>
PN void op_push(ARGS) {
    PRELUDE(op::PUSH0 + N, 0, 1);
    PUSH_SLOT();
    if (N == 0) {
        SET64(0);
    } else if (N <= 8) {
        uint64_t v;
        std::memcpy(&v, PC0 + 1, 8);
        SET64(__builtin_bswap64(v) >> (64 - 8 * N));
    } else {
        SET(u256::from_be_partial(PC0 + 1, N));
    }
    ip = reinterpret_cast<const Item*>(PC0 + 1 + N);
    DISPATCH0();
}

// ------------------------------------------------------------------ memory opcodes

HANDLER(op_mload) {
    PRELUDE(op::MLOAD, 1, 0);
    if ((t1 | t2 | t3) != 0 || t0 > kMemLimit) [[unlikely]] FAIL(Status::OutOfGas);
    const uint64_t o = t0;
    if (o + 32 > f->mem_size) [[unlikely]] {
        gas = grow_memory(f, gas, o + 32);
        if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    }
    SET(u256::from_be(f->mem + o));
    NEXT(1, 1);
}

HANDLER(op_mstore) {
    PRELUDE(op::MSTORE, 2, 0);
    if ((t1 | t2 | t3) != 0 || t0 > kMemLimit) [[unlikely]] FAIL(Status::OutOfGas);
    const uint64_t o = t0;
    if (o + 32 > f->mem_size) [[unlikely]] {
        gas = grow_memory(f, gas, o + 32);
        if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    }
    sp[-1].to_be(f->mem + o);
    sp -= 2;
    LOAD();
    NEXT(1, 1);
}

HANDLER(op_mstore8) {
    PRELUDE(op::MSTORE8, 2, 0);
    if ((t1 | t2 | t3) != 0 || t0 > kMemLimit) [[unlikely]] FAIL(Status::OutOfGas);
    const uint64_t o = t0;
    if (o + 1 > f->mem_size) [[unlikely]] {
        gas = grow_memory(f, gas, o + 1);
        if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    }
    f->mem[o] = static_cast<uint8_t>(sp[-1].w[0]);
    sp -= 2;
    LOAD();
    NEXT(1, 1);
}

HANDLER(op_msize) {
    PRELUDE(op::MSIZE, 0, 1);
    PUSH_SLOT();
    SET64(f->mem_size);
    NEXT(1, 1);
}

// ------------------------------------------------------------------ environment pushes

#define PUSHER(name, OPC, expr)                                                                                        \
    HANDLER(name) {                                                                                                    \
        PRELUDE(OPC, 0, 1);                                                                                            \
        PUSH_SLOT();                                                                                                   \
        SET(expr);                                                                                                     \
        NEXT(1, 1);                                                                                                    \
    }

PUSHER(op_address, op::ADDRESS, f->address.to_word())
PUSHER(op_origin, op::ORIGIN, f->evm->origin.to_word())
PUSHER(op_caller, op::CALLER, f->caller.to_word())
PUSHER(op_callvalue, op::CALLVALUE, f->value)
PUSHER(op_calldatasize, op::CALLDATASIZE, u256{f->input_size})
PUSHER(op_codesize, op::CODESIZE, u256{f->code_size})
PUSHER(op_gasprice, op::GASPRICE, f->evm->gas_price)
PUSHER(op_returndatasize, op::RETURNDATASIZE, u256{f->ret_size})
PUSHER(op_coinbase, op::COINBASE, f->evm->block.coinbase.to_word())
PUSHER(op_timestamp, op::TIMESTAMP, u256{f->evm->block.timestamp})
PUSHER(op_number, op::NUMBER, u256{f->evm->block.number})
PUSHER(op_prevrandao, op::PREVRANDAO, f->evm->block.prevrandao)
PUSHER(op_gaslimit, op::GASLIMIT, u256{f->evm->block.gas_limit})
PUSHER(op_chainid, op::CHAINID, f->evm->block.chain_id)
PUSHER(op_selfbalance, op::SELFBALANCE, f->acct->balance)
PUSHER(op_basefee, op::BASEFEE, f->evm->block.base_fee)
PUSHER(op_blobbasefee, op::BLOBBASEFEE, f->evm->block.blob_base_fee)
PUSHER(op_gas, op::GAS, u256{static_cast<uint64_t>(gas)})

HANDLER(op_calldataload) {
    PRELUDE(op::CALLDATALOAD, 1, 0);
    const uint64_t size = f->input_size;
    if ((t1 | t2 | t3) != 0 || t0 >= size) {
        SET64(0);
    } else if (t0 + 32 <= size) [[likely]] {
        SET(u256::from_be(f->input + t0));
    } else {
        uint8_t buf[32] = {};
        std::memcpy(buf, f->input + t0, size - t0);
        SET(u256::from_be(buf));
    }
    NEXT(1, 1);
}

// ------------------------------------------------------------------ slow-path opcodes
//
// Each takes the frame and the in-memory stack (sp[0] is the top, sp[-1] the next, ...),
// charges dynamic gas against f->gas, and writes its result to the slot that becomes the
// new top. Returns false after setting f->status on an exceptional halt.

bool slow_keccak(Frame* f, u256* sp) {
    uint64_t o, n;
    if (!mem_region(f, sp[0], sp[-1], o, n)) return false;
    if (!charge(f, 6 * to_words(n))) return false;
    uint8_t h[32];
    if (n == 32) keccak256_32(f->mem + o, h);
    else if (n == 64) keccak256_64(f->mem + o, h);
    else keccak256(f->mem + o, n, h);
    sp[-1] = u256::from_be(h);
    return true;
}

// Charges the EIP-2929 cold-account surcharge; the table already holds the warm cost.
ALWAYS_INLINE bool access_account(Frame* f, Account& a) {
    if (f->fork >= Fork::Berlin && f->state->warm_account(a)) return charge(f, 2500);
    return true;
}

bool slow_balance(Frame* f, u256* sp) {
    Account& a = f->state->get(Address::from_word(sp[0]));
    if (!access_account(f, a)) return false;
    sp[0] = a.balance;
    return true;
}

bool slow_extcodesize(Frame* f, u256* sp) {
    Account& a = f->state->get(Address::from_word(sp[0]));
    if (!access_account(f, a)) return false;
    sp[0] = u256{a.code.size()};
    return true;
}

bool slow_extcodehash(Frame* f, u256* sp) {
    Account& a = f->state->get(Address::from_word(sp[0]));
    if (!access_account(f, a)) return false;
    sp[0] = State::is_dead(a) ? u256{} : a.code_hash().to_word();
    return true;
}

// Copies src[src_off .. src_off+n) into memory at o, zero-filling past the end of src.
ALWAYS_INLINE void copy_padded(Frame* f, uint64_t o, const u256& src_off, uint64_t n, const uint8_t* src,
                               uint64_t src_size) noexcept {
    if (n == 0) return;
    const uint64_t s = (!src_off.fits_u64() || src_off.w[0] > src_size) ? src_size : src_off.w[0];
    const uint64_t avail = src_size - s;
    const uint64_t copy = n < avail ? n : avail;
    if (copy != 0) std::memcpy(f->mem + o, src + s, copy);
    if (copy < n) std::memset(f->mem + o + copy, 0, n - copy);
}

bool slow_calldatacopy(Frame* f, u256* sp) {
    uint64_t o, n;
    if (!mem_region(f, sp[0], sp[-2], o, n)) return false;
    if (!charge(f, 3 * to_words(n))) return false;
    copy_padded(f, o, sp[-1], n, f->input, f->input_size);
    return true;
}

bool slow_codecopy(Frame* f, u256* sp) {
    uint64_t o, n;
    if (!mem_region(f, sp[0], sp[-2], o, n)) return false;
    if (!charge(f, 3 * to_words(n))) return false;
    copy_padded(f, o, sp[-1], n, f->code, f->code_size);
    return true;
}

bool slow_extcodecopy(Frame* f, u256* sp) {
    Account& a = f->state->get(Address::from_word(sp[0]));
    uint64_t o, n;
    if (!mem_region(f, sp[-1], sp[-3], o, n)) return false;
    if (!charge(f, 3 * to_words(n))) return false;
    if (!access_account(f, a)) return false;
    copy_padded(f, o, sp[-2], n, a.code ? a.code->bytes : nullptr, a.code.size());
    return true;
}

bool slow_returndatacopy(Frame* f, u256* sp) {
    uint64_t o, n;
    if (!mem_region(f, sp[0], sp[-2], o, n)) return false;
    if (!charge(f, 3 * to_words(n))) return false;
    const u256& src = sp[-1];
    if (!src.fits_u64() || src.w[0] > f->ret_size || n > f->ret_size - src.w[0]) [[unlikely]]
        return fail(f, Status::ReturnDataOutOfBounds);
    if (n != 0) std::memcpy(f->mem + o, f->ret_data + src.w[0], n);
    return true;
}

bool slow_mcopy(Frame* f, u256* sp) {
    const u256& size = sp[-2];
    if (size.is_zero()) return true;
    if (!size.fits_u64() || size.w[0] > kMemLimit || !sp[0].fits_u64() || sp[0].w[0] > kMemLimit ||
        !sp[-1].fits_u64() || sp[-1].w[0] > kMemLimit) [[unlikely]]
        return fail(f, Status::OutOfGas);
    const uint64_t dst = sp[0].w[0], src = sp[-1].w[0], n = size.w[0];
    const uint64_t end = (dst > src ? dst : src) + n;
    if (end > f->mem_size) {
        f->gas = grow_memory(f, f->gas, end);
        if (f->gas < 0) return fail(f, Status::OutOfGas);
    }
    if (!charge(f, 3 * to_words(n))) return false;
    std::memmove(f->mem + dst, f->mem + src, n);
    return true;
}

bool slow_blockhash(Frame* f, u256* sp) {
    const uint64_t current = f->evm->block.number;
    if (!sp[0].fits_u64() || sp[0].w[0] >= current || current - sp[0].w[0] > 256) {
        sp[0] = u256{};
        return true;
    }
    sp[0] = f->evm->get_block_hash(sp[0].w[0]).to_word();
    return true;
}

bool slow_blobhash(Frame* f, u256* sp) {
    const auto* hashes = f->evm->blob_hashes;
    if (hashes == nullptr || !sp[0].fits_u64() || sp[0].w[0] >= hashes->size()) {
        sp[0] = u256{};
        return true;
    }
    sp[0] = (*hashes)[sp[0].w[0]].to_word();
    return true;
}

bool slow_sload(Frame* f, u256* sp) {
    Account& a = *f->acct;
    const uint32_t idx = a.storage.get(sp[0]);
    if (f->fork >= Fork::Berlin && f->state->warm_slot(a, idx)) {
        if (!charge(f, 2000)) return false;
    }
    sp[0] = a.storage.at(idx).value;
    return true;
}

bool slow_sstore(Frame* f, u256* sp) {
    if (f->is_static) [[unlikely]] return fail(f, Status::StaticViolation);
    const Fork fork = f->fork;
    State& st = *f->state;
    Account& a = *f->acct;
    const u256& value = sp[-1];

    // EIP-2200: SSTORE needs more than the call stipend left.
    if (fork >= Fork::Istanbul && f->gas <= 2300) [[unlikely]] return fail(f, Status::OutOfGas);

    const uint32_t idx = a.storage.get(sp[0]);
    uint64_t cost = 0;
    if (fork >= Fork::Berlin && st.warm_slot(a, idx)) cost = 2100;
    Slot& s = a.storage.at(idx);
    const u256 current = s.value;

    const bool net_metered = fork >= Fork::Istanbul || fork == Fork::Constantinople;
    if (!net_metered) {
        // Frontier .. Byzantium, and Petersburg.
        if (current.is_zero() && !value.is_zero()) cost += 20000;
        else cost += 5000;
        if (!current.is_zero() && value.is_zero()) st.refund += 15000;
    } else {
        const int64_t warm_read = fork >= Fork::Berlin ? 100 : (fork >= Fork::Istanbul ? 800 : 200);
        const int64_t reset = fork >= Fork::Berlin ? 2900 : 5000;
        const int64_t clear_refund = fork >= Fork::London ? 4800 : 15000;
        const u256 original = st.original(s);
        if (current == value) {
            cost += static_cast<uint64_t>(warm_read);
        } else if (original == current) {
            cost += original.is_zero() ? 20000 : static_cast<uint64_t>(reset);
            if (!original.is_zero() && value.is_zero()) st.refund += clear_refund;
        } else {
            cost += static_cast<uint64_t>(warm_read);
            if (!original.is_zero()) {
                if (current.is_zero()) st.refund -= clear_refund;
                else if (value.is_zero()) st.refund += clear_refund;
            }
            if (original == value) {
                if (original.is_zero()) st.refund += 20000 - warm_read;
                else st.refund += reset - warm_read;
            }
        }
    }
    if (!charge(f, cost)) return false;
    if (!(current == value)) st.set_storage(a, idx, value);
    return true;
}

bool slow_tload(Frame* f, u256* sp) {
    sp[0] = f->state->tload(*f->acct, sp[0]);
    return true;
}

bool slow_tstore(Frame* f, u256* sp) {
    if (f->is_static) [[unlikely]] return fail(f, Status::StaticViolation);
    f->state->tstore(*f->acct, sp[0], sp[-1]);
    return true;
}

template <int N>
bool slow_log(Frame* f, u256* sp) {
    if (f->is_static) [[unlikely]] return fail(f, Status::StaticViolation);
    uint64_t o, n;
    if (!mem_region(f, sp[0], sp[-1], o, n)) return false;
    if (!charge(f, 8 * n)) return false;
    u256 topics[4];
    for (int i = 0; i < N; ++i) topics[i] = sp[-2 - i];
    f->state->add_log(f->address, topics, N, f->mem + o, n);
    return true;
}

bool slow_return(Frame* f, u256* sp) {
    uint64_t o, n;
    if (!mem_region(f, sp[0], sp[-1], o, n)) return false;
    f->out_off = o;
    f->out_size = n;
    f->status = Status::Success;
    return true;
}

bool slow_revert(Frame* f, u256* sp) {
    uint64_t o, n;
    if (!mem_region(f, sp[0], sp[-1], o, n)) return false;
    f->out_off = o;
    f->out_size = n;
    f->status = Status::Revert;
    return true;
}

bool slow_selfdestruct(Frame* f, u256* sp) {
    if (f->is_static) [[unlikely]] return fail(f, Status::StaticViolation);
    const Fork fork = f->fork;
    State& st = *f->state;
    Account& self = *f->acct;
    Account& beneficiary = st.get(Address::from_word(sp[0]));

    if (fork >= Fork::Berlin && st.warm_account(beneficiary)) {
        if (!charge(f, 2600)) return false;
    }
    if (fork >= Fork::SpuriousDragon) {
        if (!self.balance.is_zero() && State::is_dead(beneficiary)) {
            if (!charge(f, 25000)) return false;
        }
    } else if (fork >= Fork::TangerineWhistle) {
        if (!beneficiary.exists) {
            if (!charge(f, 25000)) return false;
        }
    }

    const u256 balance = self.balance;
    if (fork >= Fork::Cancun && !st.created_in_tx(self)) {
        // EIP-6780: only the balance moves; the account stays.
        if (&beneficiary != &self) {
            st.sub_balance(self, balance);
            st.add_balance(beneficiary, balance);
        }
    } else {
        st.add_balance(beneficiary, balance);
        st.set_balance(self, u256{});
        if (st.mark_destructed(self) && fork < Fork::London) st.refund += 24000;
    }
    f->out_size = 0;
    f->status = Status::Success;
    return true;
}

template <CallKind K>
bool slow_call(Frame* f, u256* sp) {
    const bool has_value = K == CallKind::Call || K == CallKind::CallCode;
    const Fork fork = f->fork;
    State& st = *f->state;

    const u256& gas_arg = sp[0];
    const Address dst = Address::from_word(sp[-1]);
    const u256 value = has_value ? sp[-2] : u256{};
    const int base = has_value ? 3 : 2;
    const u256& in_off = sp[-base];
    const u256& in_size = sp[-base - 1];
    const u256& out_off = sp[-base - 2];
    const u256& out_size = sp[-base - 3];
    u256& result = sp[-base - 3];

    if (K == CallKind::Call && f->is_static && !value.is_zero()) [[unlikely]] return fail(f, Status::StaticViolation);

    uint64_t in_o, in_n, out_o, out_n;
    if (!mem_region(f, in_off, in_size, in_o, in_n)) return false;
    if (!mem_region(f, out_off, out_size, out_o, out_n)) return false;

    Account& target = st.get(dst);
    uint64_t cost = 0;
    if (fork >= Fork::Berlin && st.warm_account(target)) cost += 2500;

    // EIP-7702: a delegated account runs the code of its delegate.
    Code* code = target.code.get();
    if (fork >= Fork::Prague && code != nullptr && code->is_delegation()) {
        Account& delegate = st.get(code->delegation_target());
        cost += st.warm_account(delegate) ? 2600 : 100;
        code = delegate.code.get();
    }

    if (!value.is_zero()) cost += 9000;
    if (K == CallKind::Call) {
        if (fork >= Fork::SpuriousDragon) {
            if (!value.is_zero() && State::is_dead(target)) cost += 25000;
        } else if (!target.exists) {
            cost += 25000;
        }
    }
    if (!charge(f, cost)) return false;

    int64_t forwarded;
    if (fork >= Fork::TangerineWhistle) {
        const int64_t cap = f->gas - f->gas / 64;
        forwarded = (gas_arg.fits_u64() && gas_arg.w[0] < static_cast<uint64_t>(cap)) ? static_cast<int64_t>(gas_arg.w[0])
                                                                                      : cap;
    } else {
        if (!gas_arg.fits_u64() || gas_arg.w[0] > static_cast<uint64_t>(f->gas)) [[unlikely]]
            return fail(f, Status::OutOfGas);
        forwarded = static_cast<int64_t>(gas_arg.w[0]);
    }
    f->gas -= forwarded;
    if (!value.is_zero()) forwarded += 2300; // call stipend

    f->ret_size = 0;
    if (f->depth >= 1024 || (has_value && lt(f->acct->balance, value))) {
        f->gas += forwarded;
        result = u256{};
        return true;
    }

    Message msg;
    msg.kind = K;
    msg.depth = f->depth + 1;
    msg.gas = forwarded;
    msg.code_address = dst;
    msg.input = f->mem + in_o;
    msg.input_size = in_n;
    msg.code = code;
    msg.code_resolved = true;
    switch (K) {
    case CallKind::Call:
        msg.recipient = dst;
        msg.sender = f->address;
        msg.value = value;
        msg.is_static = f->is_static;
        break;
    case CallKind::CallCode:
        msg.recipient = f->address;
        msg.sender = f->address;
        msg.value = value;
        msg.is_static = f->is_static;
        break;
    case CallKind::DelegateCall:
        msg.recipient = f->address;
        msg.sender = f->caller;
        msg.value = f->value;
        msg.is_static = f->is_static;
        break;
    default:
        msg.recipient = dst;
        msg.sender = f->address;
        msg.is_static = true;
        break;
    }

    const CallResult r = f->evm->call(msg);
    f->gas += r.gas_left;
    f->ret_data = r.output;
    f->ret_size = r.output_size;
    const uint64_t copy = out_n < r.output_size ? out_n : r.output_size;
    if (copy != 0) std::memcpy(f->mem + out_o, r.output, copy);
    result = u256{static_cast<uint64_t>(r.status == Status::Success)};
    return true;
}

template <bool Create2>
bool slow_create(Frame* f, u256* sp) {
    if (f->is_static) [[unlikely]] return fail(f, Status::StaticViolation);
    const Fork fork = f->fork;
    State& st = *f->state;
    const u256 value = sp[0];
    u256& result = Create2 ? sp[-3] : sp[-2];

    uint64_t o, n;
    if (!mem_region(f, sp[-1], sp[-2], o, n)) return false;
    if (fork >= Fork::Shanghai) {
        if (n > 49152) [[unlikely]] return fail(f, Status::OutOfGas); // EIP-3860
        if (!charge(f, 2 * to_words(n))) return false;
    }
    if (Create2 && !charge(f, 6 * to_words(n))) return false;

    f->ret_size = 0;
    Account& self = *f->acct;
    if (f->depth >= 1024 || lt(self.balance, value) || self.nonce == UINT64_MAX) {
        result = u256{};
        return true;
    }

    int64_t forwarded = f->gas;
    if (fork >= Fork::TangerineWhistle) forwarded -= forwarded / 64;
    f->gas -= forwarded;

    const uint64_t nonce = self.nonce;
    st.set_nonce(self, nonce + 1);

    Message msg;
    msg.kind = Create2 ? CallKind::Create2 : CallKind::Create;
    msg.depth = f->depth + 1;
    msg.gas = forwarded;
    msg.sender = f->address;
    msg.value = value;
    msg.input = f->mem + o;
    msg.input_size = n;
    if (Create2) msg.salt = sp[-3];

    const CallResult r = f->evm->create(msg, nonce);
    f->gas += r.gas_left;
    if (r.status == Status::Success) {
        result = r.created.to_word();
    } else {
        result = u256{};
        if (r.status == Status::Revert) {
            f->ret_data = r.output;
            f->ret_size = r.output_size;
        }
    }
    return true;
}

// Wraps a slow-path opcode: spills the cached top, runs it against the in-memory stack,
// then reloads the new top.
template <class T, uint8_t OPC, int IN, int OUT, bool (*FN)(Frame*, u256*)>
PN void op_slow(ARGS) {
    PRELUDE(OPC, IN, OUT > IN ? OUT - IN : 0);
    SPILL();
    f->gas = gas;
    if (!FN(f, sp)) [[unlikely]] return;
    gas = f->gas;
    sp += OUT - IN;
    LOAD();
    NEXT(1, 1);
}

// Wraps a halting slow-path opcode (RETURN, REVERT, SELFDESTRUCT).
template <class T, uint8_t OPC, int IN, bool (*FN)(Frame*, u256*)>
PN void op_halt(ARGS) {
    PRELUDE(OPC, IN, 0);
    SPILL();
    f->gas = gas;
    (void)FN(f, sp);
}

// ------------------------------------------------------------------ Tier 0 control flow

// Continues a taken Tier 0 jump to `target`: either dispatches in Tier 0 or, once the
// frame has taken enough backward jumps, promotes into the Tier 1 schedule.
#define T0_TAKE_JUMP(target)                                                                                           \
    do {                                                                                                               \
        const uint8_t* dst_ = f->code + (target);                                                                      \
        if (dst_ <= PC0 && ++f->backedges >= kTier1BackedgeThreshold && f->evm->enable_tier1) [[unlikely]] {           \
            const Program* p_ = ensure_program(f);                                                                     \
            ip = p_->items + (p_->jump_map[(target)] - 1);                                                             \
            DISPATCH1();                                                                                               \
        }                                                                                                              \
        ip = reinterpret_cast<const Item*>(dst_);                                                                      \
        DISPATCH0();                                                                                                   \
    } while (0)

PN void t0_jump(ARGS) {
    using T = T0;
    PRELUDE(op::JUMP, 1, 0);
    const u256 target = TOS;
    --sp;
    LOAD();
    if (!target.fits_u64() || !f->code_obj->is_jumpdest(target.w[0])) [[unlikely]] FAIL(Status::BadJump);
    T0_TAKE_JUMP(target.w[0]);
}

PN void t0_jumpi(ARGS) {
    using T = T0;
    PRELUDE(op::JUMPI, 2, 0);
    const u256 target = TOS;
    const bool taken = !sp[-1].is_zero();
    sp -= 2;
    LOAD();
    if (!taken) {
        ip = reinterpret_cast<const Item*>(PC0 + 1);
        DISPATCH0();
    }
    if (!target.fits_u64() || !f->code_obj->is_jumpdest(target.w[0])) [[unlikely]] FAIL(Status::BadJump);
    T0_TAKE_JUMP(target.w[0]);
}

PN void t0_jumpdest(ARGS) {
    using T = T0;
    PRELUDE(op::JUMPDEST, 0, 0);
    ip = reinterpret_cast<const Item*>(PC0 + 1);
    DISPATCH0();
}

PN void t0_pc(ARGS) {
    using T = T0;
    PRELUDE(op::PC, 0, 1);
    PUSH_SLOT();
    SET64(static_cast<uint64_t>(PC0 - f->code));
    ip = reinterpret_cast<const Item*>(PC0 + 1);
    DISPATCH0();
}

// ------------------------------------------------------------------ Tier 1 handlers

// Basic-block entry: charges the block's static gas and validates its stack bounds once.
PN void t1_block(ARGS) {
    const BlockInfo b = ip[1].blk;
    gas -= b.gas;
    if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    const int64_t height = (sp - f->stack) + 1;
    if (height < b.req) [[unlikely]] FAIL(Status::StackUnderflow);
    if (height + b.grow > 1024) [[unlikely]] FAIL(Status::StackOverflow);
    ip += 2;
    DISPATCH1();
}

PN void t1_push_small(ARGS) {
    PUSH_SLOT();
    SET64(ip[1].u);
    ip += 2;
    DISPATCH1();
}

PN void t1_push_full(ARGS) {
    PUSH_SLOT();
    t0 = ip[1].u;
    t1 = ip[2].u;
    t2 = ip[3].u;
    t3 = ip[4].u;
    ip += 5;
    DISPATCH1();
}

PN void t1_pc(ARGS) {
    PUSH_SLOT();
    SET64(ip[1].u);
    ip += 2;
    DISPATCH1();
}

ALWAYS_INLINE const Item* resolve_jump(const Frame* f, uint64_t a, uint64_t b, uint64_t c, uint64_t d) noexcept {
    const Program* p = f->prog;
    if ((b | c | d) != 0 || a >= p->code_size) [[unlikely]] return nullptr;
    const uint32_t idx = p->jump_map[a];
    if (idx == 0) [[unlikely]] return nullptr;
    return p->items + (idx - 1);
}

PN void t1_jump(ARGS) {
    const Item* dst = resolve_jump(f, t0, t1, t2, t3);
    if (dst == nullptr) [[unlikely]] FAIL(Status::BadJump);
    --sp;
    LOAD();
    ip = dst;
    DISPATCH1();
}

PN void t1_jumpi(ARGS) {
    const bool taken = !sp[-1].is_zero();
    if (taken) {
        const Item* dst = resolve_jump(f, t0, t1, t2, t3);
        if (dst == nullptr) [[unlikely]] FAIL(Status::BadJump);
        sp -= 2;
        LOAD();
        ip = dst;
        DISPATCH1();
    }
    sp -= 2;
    LOAD();
    ip += 1;
    DISPATCH1();
}

PN void t1_bad_jump(ARGS) { FAIL(Status::BadJump); }

// PUSH target; JUMP with a valid constant target.
PN void t1_jump_static(ARGS) {
    ip = ip[1].target;
    DISPATCH1();
}

// PUSH target; JUMPI. Valid=false: the constant target is not a JUMPDEST.
template <bool Valid>
PN void t1_jumpi_static(ARGS) {
    const bool taken = (t0 | t1 | t2 | t3) != 0;
    --sp;
    LOAD();
    if (taken) {
        if (!Valid) FAIL(Status::BadJump);
        ip = ip[1].target;
        DISPATCH1();
    }
    ip += 2;
    DISPATCH1();
}

// ISZERO; PUSH target; JUMPI.
template <bool Valid>
PN void t1_iszero_jumpi(ARGS) {
    const bool taken = (t0 | t1 | t2 | t3) == 0;
    --sp;
    LOAD();
    if (taken) {
        if (!Valid) FAIL(Status::BadJump);
        ip = ip[1].target;
        DISPATCH1();
    }
    ip += 2;
    DISPATCH1();
}

enum class Cmp { Lt, Gt, Eq };

// LT/GT/EQ; PUSH target; JUMPI.
template <Cmp C, bool Valid>
PN void t1_cmp_jumpi(ARGS) {
    const u256 a = TOS;
    const u256 b = sp[-1];
    const bool taken = C == Cmp::Lt ? lt(a, b) : (C == Cmp::Gt ? gt(a, b) : a == b);
    sp -= 2;
    LOAD();
    if (taken) {
        if (!Valid) FAIL(Status::BadJump);
        ip = ip[1].target;
        DISPATCH1();
    }
    ip += 2;
    DISPATCH1();
}

// PUSH imm64; <binary op>. The pushed constant is the first operand.
#define PUSH_OP(name, expr)                                                                                            \
    PN void name(ARGS) {                                                                                               \
        const u256 a{ip[1].u};                                                                                         \
        const u256 b = TOS;                                                                                            \
        SET(expr);                                                                                                     \
        ip += 2;                                                                                                       \
        DISPATCH1();                                                                                                   \
    }

PUSH_OP(t1_push_add, add(a, b))
PUSH_OP(t1_push_sub, sub(a, b))
PUSH_OP(t1_push_mul, mul(a, b))
PUSH_OP(t1_push_div, div(a, b))
PUSH_OP(t1_push_and, bit_and(a, b))
PUSH_OP(t1_push_or, bit_or(a, b))
PUSH_OP(t1_push_xor, bit_xor(a, b))
PUSH_OP(t1_push_shl, shl(a, b))
PUSH_OP(t1_push_shr, shr(a, b))
PUSH_OP(t1_push_lt, u256{static_cast<uint64_t>(lt(a, b))})
PUSH_OP(t1_push_gt, u256{static_cast<uint64_t>(gt(a, b))})
PUSH_OP(t1_push_eq, u256{static_cast<uint64_t>(a == b)})

// ------------------------------------------------------------------ dispatch tables

template <class T, size_t... I>
void fill_dup_swap(Handler* t, std::index_sequence<I...>) {
    ((t[op::DUP1 + I] = op_dup<T, static_cast<int>(I) + 1>), ...);
    ((t[op::SWAP1 + I] = op_swap<T, static_cast<int>(I) + 1>), ...);
}

template <class T, size_t... I>
void fill_push(Handler* t, std::index_sequence<I...>) {
    ((t[op::PUSH0 + I] = op_push<T, static_cast<int>(I)>), ...);
}

template <class T>
void fill_table(Handler* t) {
    for (int i = 0; i < 256; ++i) t[i] = op_invalid<T>;
    t[op::STOP] = op_stop<T>;
    t[op::ADD] = op_add<T>;
    t[op::MUL] = op_mul<T>;
    t[op::SUB] = op_sub<T>;
    t[op::DIV] = op_div<T>;
    t[op::SDIV] = op_sdiv<T>;
    t[op::MOD] = op_mod<T>;
    t[op::SMOD] = op_smod<T>;
    t[op::ADDMOD] = op_addmod<T>;
    t[op::MULMOD] = op_mulmod<T>;
    t[op::EXP] = op_exp<T>;
    t[op::SIGNEXTEND] = op_signextend<T>;
    t[op::LT] = op_lt<T>;
    t[op::GT] = op_gt<T>;
    t[op::SLT] = op_slt<T>;
    t[op::SGT] = op_sgt<T>;
    t[op::EQ] = op_eq<T>;
    t[op::ISZERO] = op_iszero<T>;
    t[op::AND] = op_and<T>;
    t[op::OR] = op_or<T>;
    t[op::XOR] = op_xor<T>;
    t[op::NOT] = op_not<T>;
    t[op::BYTE] = op_byte<T>;
    t[op::SHL] = op_shl<T>;
    t[op::SHR] = op_shr<T>;
    t[op::SAR] = op_sar<T>;
    t[op::CLZ] = op_clz<T>;
    t[op::KECCAK256] = op_slow<T, op::KECCAK256, 2, 1, slow_keccak>;
    t[op::ADDRESS] = op_address<T>;
    t[op::BALANCE] = op_slow<T, op::BALANCE, 1, 1, slow_balance>;
    t[op::ORIGIN] = op_origin<T>;
    t[op::CALLER] = op_caller<T>;
    t[op::CALLVALUE] = op_callvalue<T>;
    t[op::CALLDATALOAD] = op_calldataload<T>;
    t[op::CALLDATASIZE] = op_calldatasize<T>;
    t[op::CALLDATACOPY] = op_slow<T, op::CALLDATACOPY, 3, 0, slow_calldatacopy>;
    t[op::CODESIZE] = op_codesize<T>;
    t[op::CODECOPY] = op_slow<T, op::CODECOPY, 3, 0, slow_codecopy>;
    t[op::GASPRICE] = op_gasprice<T>;
    t[op::EXTCODESIZE] = op_slow<T, op::EXTCODESIZE, 1, 1, slow_extcodesize>;
    t[op::EXTCODECOPY] = op_slow<T, op::EXTCODECOPY, 4, 0, slow_extcodecopy>;
    t[op::RETURNDATASIZE] = op_returndatasize<T>;
    t[op::RETURNDATACOPY] = op_slow<T, op::RETURNDATACOPY, 3, 0, slow_returndatacopy>;
    t[op::EXTCODEHASH] = op_slow<T, op::EXTCODEHASH, 1, 1, slow_extcodehash>;
    t[op::BLOCKHASH] = op_slow<T, op::BLOCKHASH, 1, 1, slow_blockhash>;
    t[op::COINBASE] = op_coinbase<T>;
    t[op::TIMESTAMP] = op_timestamp<T>;
    t[op::NUMBER] = op_number<T>;
    t[op::PREVRANDAO] = op_prevrandao<T>;
    t[op::GASLIMIT] = op_gaslimit<T>;
    t[op::CHAINID] = op_chainid<T>;
    t[op::SELFBALANCE] = op_selfbalance<T>;
    t[op::BASEFEE] = op_basefee<T>;
    t[op::BLOBHASH] = op_slow<T, op::BLOBHASH, 1, 1, slow_blobhash>;
    t[op::BLOBBASEFEE] = op_blobbasefee<T>;
    t[op::POP] = op_pop<T>;
    t[op::MLOAD] = op_mload<T>;
    t[op::MSTORE] = op_mstore<T>;
    t[op::MSTORE8] = op_mstore8<T>;
    t[op::SLOAD] = op_slow<T, op::SLOAD, 1, 1, slow_sload>;
    t[op::SSTORE] = op_slow<T, op::SSTORE, 2, 0, slow_sstore>;
    t[op::MSIZE] = op_msize<T>;
    t[op::GAS] = op_gas<T>;
    t[op::TLOAD] = op_slow<T, op::TLOAD, 1, 1, slow_tload>;
    t[op::TSTORE] = op_slow<T, op::TSTORE, 2, 0, slow_tstore>;
    t[op::MCOPY] = op_slow<T, op::MCOPY, 3, 0, slow_mcopy>;
    fill_dup_swap<T>(t, std::make_index_sequence<16>{});
    t[op::LOG0 + 0] = op_slow<T, op::LOG0 + 0, 2, 0, slow_log<0>>;
    t[op::LOG0 + 1] = op_slow<T, op::LOG0 + 1, 3, 0, slow_log<1>>;
    t[op::LOG0 + 2] = op_slow<T, op::LOG0 + 2, 4, 0, slow_log<2>>;
    t[op::LOG0 + 3] = op_slow<T, op::LOG0 + 3, 5, 0, slow_log<3>>;
    t[op::LOG0 + 4] = op_slow<T, op::LOG0 + 4, 6, 0, slow_log<4>>;
    t[op::CREATE] = op_slow<T, op::CREATE, 3, 1, slow_create<false>>;
    t[op::CALL] = op_slow<T, op::CALL, 7, 1, slow_call<CallKind::Call>>;
    t[op::CALLCODE] = op_slow<T, op::CALLCODE, 7, 1, slow_call<CallKind::CallCode>>;
    t[op::RETURN] = op_halt<T, op::RETURN, 2, slow_return>;
    t[op::DELEGATECALL] = op_slow<T, op::DELEGATECALL, 6, 1, slow_call<CallKind::DelegateCall>>;
    t[op::CREATE2] = op_slow<T, op::CREATE2, 4, 1, slow_create<true>>;
    t[op::STATICCALL] = op_slow<T, op::STATICCALL, 6, 1, slow_call<CallKind::StaticCall>>;
    t[op::REVERT] = op_halt<T, op::REVERT, 2, slow_revert>;
    t[op::SELFDESTRUCT] = op_halt<T, op::SELFDESTRUCT, 1, slow_selfdestruct>;
}

struct Tables {
    Handler t0[kForkCount][256];
    uint16_t gas[kForkCount][256];
    Handler t1[256];

    Tables() {
        Handler base[256];
        fill_table<T0>(base);
        fill_push<T0>(base, std::make_index_sequence<33>{});
        base[op::JUMP] = t0_jump;
        base[op::JUMPI] = t0_jumpi;
        base[op::JUMPDEST] = t0_jumpdest;
        base[op::PC] = t0_pc;
        for (int fk = 0; fk < kForkCount; ++fk) {
            const OpTable& info = op_table(static_cast<Fork>(fk));
            for (int o = 0; o < 256; ++o) {
                const bool defined = info[static_cast<size_t>(o)].gas >= 0;
                t0[fk][o] = defined ? base[o] : op_invalid<T0>;
                gas[fk][o] = defined ? static_cast<uint16_t>(info[static_cast<size_t>(o)].gas) : 0;
            }
        }
        fill_table<T1>(t1);
    }
};

const Tables& tables() {
    static const Tables t;
    return t;
}

// ------------------------------------------------------------------ Tier 1 analysis

struct Analyzer {
    const uint8_t* code;
    uint32_t size;
    const OpTable& info;
    const Tables& tbl;
    bool fusion;

    std::vector<Item> items;
    std::vector<uint32_t> jump_map;
    struct Fixup {
        uint32_t item;   // index of the handler item; its immediate follows
        uint32_t target; // bytecode pc of the jump target
        Handler bad;     // handler to substitute when the target is not a JUMPDEST
    };
    std::vector<Fixup> fixups;
    uint32_t fused = 0;

    // Open basic block.
    bool open = false;
    uint32_t block_item = 0;
    uint32_t block_ops = 0;
    uint64_t block_gas = 0;
    int delta = 0;
    int req = 0;
    int grow = 0;

    Analyzer(const uint8_t* c, uint32_t n, Fork fork, bool fuse)
        : code(c), size(n), info(op_table(fork)), tbl(tables()), fusion(fuse) {
        items.reserve(static_cast<size_t>(n) + 16);
        jump_map.assign(n, 0);
    }

    void emit(Handler h) {
        Item it;
        it.fn = h;
        items.push_back(it);
    }
    void emit_u(uint64_t v) {
        Item it;
        it.u = v;
        items.push_back(it);
    }

    void open_block() {
        block_item = static_cast<uint32_t>(items.size());
        emit(t1_block);
        emit_u(0);
        open = true;
        block_ops = 0;
        block_gas = 0;
        delta = 0;
        req = 0;
        grow = 0;
    }

    void close_block() {
        if (!open) return;
        BlockInfo b;
        b.gas = static_cast<uint32_t>(block_gas);
        b.req = static_cast<uint16_t>(req > 1025 ? 1025 : req);
        b.grow = static_cast<uint16_t>(grow > 1025 ? 1025 : grow);
        items[block_item + 1].blk = b;
        open = false;
    }

    // Adds one instruction's static gas and stack effect to the open block.
    void account(uint8_t o) {
        const OpInfo& i = info[o];
        block_gas += static_cast<uint64_t>(i.gas);
        ++block_ops;
        const int need = static_cast<int>(i.in) - delta;
        if (need > req) req = need;
        delta += static_cast<int>(i.out) - static_cast<int>(i.in);
        if (delta > grow) grow = delta;
    }

    bool defined(uint8_t o) const { return info[o].gas >= 0; }

    void emit_static_jump(Handler good, Handler bad, const u256& target) {
        const uint32_t pc = (target.fits_u64() && target.w[0] < size) ? static_cast<uint32_t>(target.w[0]) : UINT32_MAX;
        fixups.push_back({static_cast<uint32_t>(items.size()), pc, bad});
        emit(good);
        emit_u(0);
        ++fused;
    }

    Handler push_op_handler(uint8_t next) const {
        switch (next) {
        case op::ADD: return t1_push_add;
        case op::SUB: return t1_push_sub;
        case op::MUL: return t1_push_mul;
        case op::DIV: return t1_push_div;
        case op::AND: return t1_push_and;
        case op::OR: return t1_push_or;
        case op::XOR: return t1_push_xor;
        case op::SHL: return t1_push_shl;
        case op::SHR: return t1_push_shr;
        case op::LT: return t1_push_lt;
        case op::GT: return t1_push_gt;
        case op::EQ: return t1_push_eq;
        default: return nullptr;
        }
    }

    Program* run() {
        open_block();
        uint32_t pc = 0;
        while (pc < size) {
            const uint8_t o = code[pc];
            const bool is_push = o >= op::PUSH1 && o <= op::PUSH32;
            const uint32_t push_len = is_push ? static_cast<uint32_t>(o - op::PUSH0) : 0;

            if (o == op::JUMPDEST) {
                // A JUMPDEST starts a block; an empty open block is reused for it.
                if (!open || block_ops != 0) {
                    close_block();
                    open_block();
                }
                jump_map[pc] = block_item + 1;
                account(o);
                ++pc;
                continue;
            }
            if (!open) { // unreachable code after a terminator
                pc += 1 + push_len;
                continue;
            }
            // Keep the block's static gas within 32 bits: split oversized straight-line code.
            if (block_gas > 0x40000000ULL) {
                close_block();
                open_block();
            }
            if (!defined(o)) {
                emit(op_invalid<T1>);
                close_block();
                ++pc;
                continue;
            }

            if (is_push || o == op::PUSH0) {
                const u256 value = push_len == 0 ? u256{} : u256::from_be_partial(code + pc + 1, push_len);
                const uint32_t next_pc = pc + 1 + push_len;
                const uint8_t next = code[next_pc]; // padding makes this read safe
                account(o);
                if (fusion && next_pc < size && defined(next)) {
                    if (next == op::JUMP) {
                        account(next);
                        emit_static_jump(t1_jump_static, t1_bad_jump, value);
                        close_block();
                        pc = next_pc + 1;
                        continue;
                    }
                    if (next == op::JUMPI) {
                        account(next);
                        emit_static_jump(t1_jumpi_static<true>, t1_jumpi_static<false>, value);
                        close_block();
                        open_block();
                        pc = next_pc + 1;
                        continue;
                    }
                    if (value.fits_u64()) {
                        if (Handler h = push_op_handler(next)) {
                            account(next);
                            emit(h);
                            emit_u(value.w[0]);
                            ++fused;
                            pc = next_pc + 1;
                            continue;
                        }
                    }
                }
                if (value.fits_u64()) {
                    emit(t1_push_small);
                    emit_u(value.w[0]);
                } else {
                    emit(t1_push_full);
                    emit_u(value.w[0]);
                    emit_u(value.w[1]);
                    emit_u(value.w[2]);
                    emit_u(value.w[3]);
                }
                pc = next_pc;
                continue;
            }

            // <ISZERO|LT|GT|EQ>; PUSH target; JUMPI.
            if (fusion && (o == op::ISZERO || o == op::LT || o == op::GT || o == op::EQ)) {
                const uint8_t p = code[pc + 1];
                if (p >= op::PUSH1 && p <= op::PUSH32) {
                    const uint32_t n = static_cast<uint32_t>(p - op::PUSH0);
                    const uint32_t jpc = pc + 2 + n;
                    if (jpc < size && code[jpc] == op::JUMPI) {
                        const u256 target = u256::from_be_partial(code + pc + 2, n);
                        account(o);
                        account(p);
                        account(op::JUMPI);
                        switch (o) {
                        case op::ISZERO: emit_static_jump(t1_iszero_jumpi<true>, t1_iszero_jumpi<false>, target); break;
                        case op::LT:
                            emit_static_jump(t1_cmp_jumpi<Cmp::Lt, true>, t1_cmp_jumpi<Cmp::Lt, false>, target);
                            break;
                        case op::GT:
                            emit_static_jump(t1_cmp_jumpi<Cmp::Gt, true>, t1_cmp_jumpi<Cmp::Gt, false>, target);
                            break;
                        default:
                            emit_static_jump(t1_cmp_jumpi<Cmp::Eq, true>, t1_cmp_jumpi<Cmp::Eq, false>, target);
                            break;
                        }
                        close_block();
                        open_block();
                        pc = jpc + 1;
                        continue;
                    }
                }
            }

            account(o);
            switch (o) {
            case op::JUMP:
                emit(t1_jump);
                close_block();
                break;
            case op::JUMPI:
                emit(t1_jumpi);
                close_block();
                open_block();
                break;
            case op::PC:
                emit(t1_pc);
                emit_u(pc);
                break;
            case op::STOP:
            case op::RETURN:
            case op::REVERT:
            case op::SELFDESTRUCT:
                emit(tbl.t1[o]);
                close_block();
                break;
            // Instructions that observe the gas counter end their block so that the
            // counter is exact when they run.
            case op::GAS:
            case op::SSTORE:
            case op::CALL:
            case op::CALLCODE:
            case op::DELEGATECALL:
            case op::STATICCALL:
            case op::CREATE:
            case op::CREATE2:
                emit(tbl.t1[o]);
                close_block();
                open_block();
                break;
            default: emit(tbl.t1[o]); break;
            }
            ++pc;
        }
        // Running off the end of the code is STOP.
        emit(op_stop<T1>);
        close_block();

        auto* p = new Program;
        p->item_count = static_cast<uint32_t>(items.size());
        p->items = static_cast<Item*>(std::malloc(sizeof(Item) * items.size()));
        std::memcpy(p->items, items.data(), sizeof(Item) * items.size());
        p->code_size = size;
        p->jump_map = static_cast<uint32_t*>(std::malloc(sizeof(uint32_t) * (static_cast<size_t>(size) + 1)));
        if (size != 0) std::memcpy(p->jump_map, jump_map.data(), sizeof(uint32_t) * size);
        p->fused = fused;
        for (const Fixup& fx : fixups) {
            const uint32_t idx = fx.target < size ? jump_map[fx.target] : 0;
            if (idx != 0) p->items[fx.item + 1].target = p->items + (idx - 1);
            else p->items[fx.item].fn = fx.bad;
        }
        return p;
    }
};

} // namespace

Program* analyze(const uint8_t* code, uint32_t size, Fork fork, bool fusion) {
    Analyzer a(code, size, fork, fusion);
    return a.run();
}

void destroy_program(Program* p) noexcept {
    if (p == nullptr) return;
    std::free(p->items);
    std::free(p->jump_map);
    delete p;
}

void run_frame(Frame& f) {
    const Tables& tbl = tables();
    const size_t fk = static_cast<size_t>(f.fork);
    f.tbl0 = tbl.t0[fk];
    f.gas_tbl = tbl.gas[fk];
    f.backedges = 0;
    f.prog = nullptr;
    u256* sp = f.stack - 1;
    Code* c = f.code_obj;
    const Evm& evm = *f.evm;
    if (evm.enable_tier1) {
        const bool cached = c->program != nullptr && c->program_fork == f.fork;
        if (cached || evm.eager_tier1 || ++c->calls > kTier1CallThreshold) {
            const Program* p = ensure_program(&f);
            p->items[0].fn(p->items, sp, f.gas, &f, 0, 0, 0, 0);
            return;
        }
    }
    tbl.t0[fk][f.code[0]](reinterpret_cast<const Item*>(f.code), sp, f.gas, &f, 0, 0, 0, 0);
}

} // namespace guillotine
