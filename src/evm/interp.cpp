// The adaptive two-tier interpreter.
//
// Tier 0 executes raw bytecode: per-opcode gas and stack checks, lazy JUMPDEST scanning,
// no preprocessing. Tier 1 executes the analyzed dispatch schedule: gas and stack bounds
// are checked once per basic block, static jumps are pre-resolved, and common opcode
// sequences run as single superinstructions. Opcode semantics are written once as
// templates and instantiated for both tiers.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

#if defined(__AVX2__)
#include <immintrin.h>
#endif
#ifdef GUILLOTINE_OPSTATS
#include <map>
#endif
#include <utility>
#include <vector>

#include "base/fork.hpp"
#include "base/types.hpp"
#include "evm/analysis.hpp"
#include "evm/evm.hpp"
#include "evm/optable.hpp"

#ifdef GUILLOTINE_TRACE
#include "evm/trace.hpp"
#define OBSERVE_RAW() trace::raw(*f, PC0, sp, gas, TOS)
#define OBSERVE_SCHEDULE() trace::scheduled(*f, ip)
#else
#define OBSERVE_RAW() ((void)0)
#define OBSERVE_SCHEDULE() ((void)0)
#endif

namespace guillotine {

namespace {

#define PN __attribute__((preserve_none))
#define MUSTTAIL [[clang::musttail]]
#define ALWAYS_INLINE [[gnu::always_inline]] inline
#define NOINLINE [[gnu::noinline]]

#define ARGS const Item* ip, u256* sp, int64_t gas, Frame* f, uint64_t t0, uint64_t t1, uint64_t t2, uint64_t t3
#define PASS ip, sp, gas, f, t0, t1, t2, t3

#ifdef GUILLOTINE_OPSTATS
// Executed-opcode n-gram counters (Tier 0 only), used to choose superinstructions.
thread_local std::map<uint32_t, uint64_t> g_unigrams, g_bigrams, g_trigrams;
thread_local uint64_t g_opcount = 0;
inline void opstats_record(Frame& f, const uint8_t* pc) {
    if (pc >= f.code + f.code_size) return;
    ++g_opcount;
    ++g_unigrams[*pc];
    f.stats_recent = ((f.stats_recent << 8) | *pc) & 0xffffff;
    if (f.stats_length) ++g_bigrams[f.stats_recent & 0xffff];
    if (f.stats_length == 2) ++g_trigrams[f.stats_recent];
    else ++f.stats_length;
}
#endif

struct T0 {
    static constexpr bool tier0 = true;
};
struct T1 {
    static constexpr bool tier0 = false;
};

// Largest memory offset or size the interpreter accepts; anything larger costs more gas
// than any transaction can carry.
constexpr uint64_t kMemLimit = 1ULL << 32;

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
// Spills the cached top with one 32-byte store. Used before slow paths, which may read
// the slot with either 8-byte or 32-byte loads: both forward from a single wide store.
#if defined(__AVX2__)
#define SPILL_WIDE()                                                                                                   \
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(sp),                                                                \
                        _mm256_set_epi64x(static_cast<long long>(t3), static_cast<long long>(t2),                      \
                                          static_cast<long long>(t1), static_cast<long long>(t0)))
#else
#define SPILL_WIDE() SPILL()
#endif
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
#ifdef GUILLOTINE_OPSTATS
#define OPSTAT(pc) opstats_record(*f, pc)
#else
#define OPSTAT(pc) ((void)0)
#endif
#define DISPATCH0()                                                                                                    \
    do {                                                                                                               \
        OBSERVE_RAW();                                                                                                 \
        OPSTAT(PC0);                                                                                                   \
        MUSTTAIL return static_cast<const Handler*>(f->tbl0)[*PC0](PASS);                                              \
    } while (0)
#define DISPATCH1() do { OBSERVE_SCHEDULE(); MUSTTAIL return ip->fn(PASS); } while (0)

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
NOINLINE int64_t grow_memory(Frame* f, int64_t gas, uint64_t end) {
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
        uint8_t* p = allocation::grow(slot->mem, cap);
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
ALWAYS_INLINE bool mem_region(Frame* f, const u256& off, const u256& size, uint64_t& o, uint64_t& n) {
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

void attach_program(Frame* f, Program* p) {
    f->prog = p;
    f->t1_jump_map = p->jump_map.get();
}

NOINLINE const Item* compile_region(Frame* f, uint32_t pc);

// pc is either zero at frame entry or a proven instruction boundary at a
// JUMPDEST. Counters saturate by becoming direct links to compiled code.
ALWAYS_INLINE const Item* visit_region(Frame* f, uint32_t pc) {
    TierCache& cache = *f->tier_cache;
    if (Program* p = cache.program) {
        if (f->prog != p) attach_program(f, p); // a recursive child may have compiled first
        if (pc == 0 && p->entry) return p->entry;
        if (const Item* block = p->jump_map[pc]) return block;
    }
    if (!cache.hot(pc, f->code_size)) return nullptr;
    return compile_region(f, pc);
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
    if constexpr (N == 0) {
        SET64(0);
    } else if constexpr (N <= 8) {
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
    load_scalar(sp[-1]).to_be(f->mem + o);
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
    if (f->fork >= Fork::Berlin && f->state->warm_account(a, f->fork)) return charge(f, 2500);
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
    if (n == 32) { // one word: copy through a register pair instead of calling memmove
        uint8_t word[32];
        std::memcpy(word, f->mem + src, 32);
        std::memcpy(f->mem + dst, word, 32);
    } else {
        std::memmove(f->mem + dst, f->mem + src, n);
    }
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

[[gnu::noinline]] bool slow_sload(Frame* f, u256* sp, uint32_t idx) {
    Account& a = *f->acct;
    if (idx == SlotStore::missing) idx = a.storage.get(sp[0]);
    if (f->fork >= Fork::Berlin && f->state->warm_slot(a, idx) && !charge(f, 2000)) return false;
    sp[0] = a.storage.at(idx).value;
    return true;
}

bool slow_sstore(Frame* f, u256* sp) {
    if (f->is_static) [[unlikely]] return fail(f, Status::StaticViolation);
    const Fork fork = f->fork;
    State& st = *f->state;
    Account& a = *f->acct;
    const u256 value = load_scalar(sp[-1]);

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

template <int N>
bool slow_log(Frame* f, u256* sp) {
    if (f->is_static) [[unlikely]] return fail(f, Status::StaticViolation);
    uint64_t o, n;
    if (!mem_region(f, sp[0], sp[-1], o, n)) return false;
    if (!charge(f, 8 * n)) return false;
    const std::span<const u256> topics(sp - (N + 1), N);
    f->state->add_log(f->address, topics, n == 0 ? nullptr : f->mem + o, n);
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

    if (fork >= Fork::Berlin && st.warm_account(beneficiary, fork)) {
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
    if (fork >= Fork::Berlin && st.warm_account(target, fork)) cost += 2500;

    Code* code = f->evm->resolve_code(target, &cost);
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
    msg.stack_base = &result + 2; // one sentinel between the surviving parent words and the child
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
    msg.stack_base = &result + 2; // one sentinel between the surviving parent words and the child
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
    SPILL_WIDE();
    f->gas = gas;
    if (!FN(f, sp)) [[unlikely]] return;
    gas = f->gas;
    sp += OUT - IN;
    LOAD();
    NEXT(1, 1);
}

HANDLER(op_sload) {
    PRELUDE(op::SLOAD, 1, 0);
    Account& a = *f->acct;
    const uint32_t idx = a.storage.lookup<false>(TOS);
    if (idx != SlotStore::missing) [[likely]] {
        const Slot& slot = a.storage.at(idx);
        if (slot.warm_epoch == f->state->epoch || f->fork < Fork::Berlin) [[likely]] {
            SET(slot.value);
            NEXT(1, 1);
        }
    }
    SPILL_WIDE();
    f->gas = gas;
    if (!slow_sload(f, sp, idx)) [[unlikely]] return;
    gas = f->gas;
    LOAD();
    NEXT(1, 1);
}

HANDLER(op_tload) {
    PRELUDE(op::TLOAD, 1, 0);
    SET(f->state->tload(*f->acct, TOS));
    NEXT(1, 1);
}

HANDLER(op_tstore) {
    PRELUDE(op::TSTORE, 2, 0);
    if (f->is_static) [[unlikely]] FAIL(Status::StaticViolation);
    f->state->tstore(*f->acct, TOS, load_scalar(sp[-1]));
    sp -= 2;
    LOAD();
    NEXT(1, 1);
}

// Wraps a halting slow-path opcode (RETURN, REVERT, SELFDESTRUCT).
template <class T, uint8_t OPC, int IN, bool (*FN)(Frame*, u256*)>
PN void op_halt(ARGS) {
    PRELUDE(OPC, IN, 0);
    SPILL_WIDE();
    f->gas = gas;
    (void)FN(f, sp);
}

// ------------------------------------------------------------------ Tier 0 control flow

PN void t0_jump(ARGS) {
    using T = T0;
    PRELUDE(op::JUMP, 1, 0);
    const u256 target = TOS;
    --sp;
    LOAD();
    if (!target.fits_u64() || !f->code_obj->is_jumpdest(target.w[0])) [[unlikely]] FAIL(Status::BadJump);
    ip = reinterpret_cast<const Item*>(f->code + target.w[0]);
    DISPATCH0();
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
    ip = reinterpret_cast<const Item*>(f->code + target.w[0]);
    DISPATCH0();
}

PN void t0_jumpdest(ARGS) {
    using T = T0;
    if (f->tier_cache) {
        if (const Item* block = visit_region(f, static_cast<uint32_t>(PC0 - f->code))) {
#ifdef GUILLOTINE_TRACE
            // The raw handler performed a tier check. The schedule charges this JUMPDEST.
            if (trace::active && trace::active->pass == trace::Pass::Dispatches) --trace::active->tier0_ops;
#endif
            ip = block;
            DISPATCH1();
        }
    }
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
    // One comparison covers both underflow (wraps to a huge value) and overflow.
    if (static_cast<uint64_t>(height - b.req) > b.span) [[unlikely]] {
        FAIL(height < b.req ? Status::StackUnderflow : Status::StackOverflow);
    }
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

// Cold cross-region edges return to the raw JUMPDEST handler, which owns
// the visit counter and can switch the live frame back to Tier 1.
#define T1_LAND(target)                                                                    \
    do {                                                                                   \
        const uint64_t pc_ = (target);                                                     \
        if (pc_ >= f->code_size) [[unlikely]] FAIL(Status::BadJump);                       \
        if (const Item* block_ = f->t1_jump_map[pc_]) {                                    \
            ip = block_;                                                                   \
            DISPATCH1();                                                                    \
        }                                                                                  \
        if (!f->code_obj->is_jumpdest(pc_)) [[unlikely]] FAIL(Status::BadJump);            \
        ip = reinterpret_cast<const Item*>(f->code + pc_);                                 \
        DISPATCH0();                                                                        \
    } while (0)

PN void t1_jump(ARGS) {
    if ((t1 | t2 | t3) != 0) [[unlikely]] FAIL(Status::BadJump);
    const uint64_t target = t0;
    --sp;
    LOAD();
    T1_LAND(target);
}

PN void t1_jumpi(ARGS) {
    if (!sp[-1].is_zero()) {
        if ((t1 | t2 | t3) != 0) [[unlikely]] FAIL(Status::BadJump);
        const uint64_t target = t0;
        sp -= 2;
        LOAD();
        T1_LAND(target);
    }
    sp -= 2;
    LOAD();
    ip += 1;
    DISPATCH1();
}

// A forward static edge initially points to this stub. Once its
// destination has compiled, patch the source immediate to jump there directly.
PN void t1_link(ARGS) {
    const uint32_t pc = static_cast<uint32_t>(ip[1].u);
    if (const Item* block = f->t1_jump_map[pc]) {
        ip[2].patch->target = block;
        ip = block;
        DISPATCH1();
    }
    if (!f->code_obj->is_jumpdest(pc)) [[unlikely]] FAIL(Status::BadJump);
    ip = reinterpret_cast<const Item*>(f->code + pc);
    DISPATCH0();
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

template <Cmp C>
ALWAYS_INLINE bool compare(const u256& a, const u256& b) noexcept {
    return C == Cmp::Lt ? lt(a, b) : (C == Cmp::Gt ? gt(a, b) : a == b);
}

// LT/GT/EQ; [ISZERO;] PUSH target; JUMPI. Neg: the comparison is inverted by an ISZERO.
template <Cmp C, bool Neg, bool Valid>
PN void t1_cmp_jumpi(ARGS) {
    const u256 a = TOS;
    const u256 b = sp[-1];
    const bool taken = compare<C>(a, b) != Neg;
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

// DUP1; PUSH imm64; LT/GT/EQ; PUSH target; JUMPI: the selector-dispatch idiom. The
// stack is left unchanged.
template <Cmp C, bool Valid>
PN void t1_dup_push_cmp_jumpi(ARGS) {
    const bool taken = compare<C>(u256{ip[1].u}, TOS);
    if (taken) {
        if (!Valid) FAIL(Status::BadJump);
        ip = ip[2].target;
        DISPATCH1();
    }
    ip += 3;
    DISPATCH1();
}

// Compare two existing stack entries without materializing the two DUP results.
template <Cmp C, bool Valid>
PN void t1_dup_pair_jumpi(ARGS) {
    const unsigned depths = static_cast<unsigned>(ip[2].u);
    const auto& a = sp[-static_cast<int>(depths >> 8)];
    const auto& b = sp[-static_cast<int>(depths & 255)];
    if (compare<C>(load_scalar(a), load_scalar(b))) {
        if (!Valid) FAIL(Status::BadJump);
        ip = ip[1].target;
    } else {
        ip += 3;
    }
    DISPATCH1();
}

// PUSH a; PUSH b (both fit 64 bits).
PN void t1_push2(ARGS) {
    SPILL();
    sp[1] = u256{ip[1].u};
    sp += 2;
    SET64(ip[2].u);
    ip += 3;
    DISPATCH1();
}

// DUP1; PUSH imm64.
PN void t1_dup1_push(ARGS) {
    SPILL();
    sp[1] = TOS;
    sp += 2;
    SET64(ip[1].u);
    ip += 2;
    DISPATCH1();
}

// PUSH x; SWAP1; SUB: top - x.
PN void t1_push_swap1_sub(ARGS) {
    SET(sub(TOS, u256{ip[1].u}));
    ip += 2;
    DISPATCH1();
}

// PUSH c; SWAP1; DIV with a non-zero 64-bit constant: top / c through the reciprocal
// computed at analysis time, so the division needs no hardware divide.
PN void t1_push_swap1_div(ARGS) {
    const u256 a = TOS;
    if ((t1 | t2 | t3) == 0) {
        SET64(t0 / (ip[1].u >> ip[3].u));
    } else {
        SET(div_limb(a, ip[1].u, ip[2].u, static_cast<unsigned>(ip[3].u)));
    }
    ip += 4;
    DISPATCH1();
}

// SWAP1; SUB: second - top.
PN void t1_swap1_sub(ARGS) {
    --sp;
    SET(sub(*sp, TOS));
    ip += 1;
    DISPATCH1();
}

// SWAP1; POP: drops the second item.
PN void t1_swap1_pop(ARGS) {
    --sp;
    ip += 1;
    DISPATCH1();
}

// SWAP2; POP: the top replaces the third item.
PN void t1_swap2_pop(ARGS) {
    sp[-2] = TOS;
    --sp;
    LOAD();
    ip += 1;
    DISPATCH1();
}

// POP x N.
template <int N>
PN void t1_pop_n(ARGS) {
    sp -= N;
    LOAD();
    ip += 1;
    DISPATCH1();
}

// DUPn; ADD: top += the n-th item.
template <int N>
PN void t1_dup_add(ARGS) {
    SET(add(TOS, sp[-(N - 1)]));
    ip += 1;
    DISPATCH1();
}

// DUP2; LT: the top becomes (second < top); the second item stays.
PN void t1_dup2_lt(ARGS) {
    SET64(static_cast<uint64_t>(lt(sp[-1], TOS)));
    ip += 1;
    DISPATCH1();
}

// DUP2; MSTORE: stores the top at the offset in the second item, which stays.
PN void t1_dup2_mstore(ARGS) {
    const u256 off = sp[-1];
    if (!off.fits_u64() || off.w[0] > kMemLimit) [[unlikely]] FAIL(Status::OutOfGas);
    const uint64_t o = off.w[0];
    if (o + 32 > f->mem_size) [[unlikely]] {
        gas = grow_memory(f, gas, o + 32);
        if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    }
    TOS.to_be(f->mem + o);
    --sp;
    LOAD();
    ip += 1;
    DISPATCH1();
}

// PUSH offset; MSTORE with a constant offset.
PN void t1_push_mstore(ARGS) {
    const uint64_t o = ip[1].u;
    if (o + 32 > f->mem_size) [[unlikely]] {
        gas = grow_memory(f, gas, o + 32);
        if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    }
    TOS.to_be(f->mem + o);
    --sp;
    LOAD();
    ip += 2;
    DISPATCH1();
}

// PUSH offset; MLOAD with a constant offset.
PN void t1_push_mload(ARGS) {
    const uint64_t o = ip[1].u;
    if (o + 32 > f->mem_size) [[unlikely]] {
        gas = grow_memory(f, gas, o + 32);
        if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    }
    PUSH_SLOT();
    SET(u256::from_be(f->mem + o));
    ip += 2;
    DISPATCH1();
}

// DUPn; ADD; MLOAD. The base stays on the stack and the address lives in registers.
PN void t1_dup_add_mload(ARGS) {
    const u256 off = add(TOS, sp[-static_cast<int>(ip[1].u)]);
    if (!off.fits_u64() || off.w[0] > kMemLimit) [[unlikely]] FAIL(Status::OutOfGas);
    if (off.w[0] + 32 > f->mem_size) [[unlikely]] {
        gas = grow_memory(f, gas, off.w[0] + 32);
        if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    }
    SET(u256::from_be(f->mem + off.w[0]));
    ip += 2;
    DISPATCH1();
}

// MLOAD; PUSH shift; SAR for shifts in [192,255]. Only the high limb survives,
// but memory expansion must still cover the entire 32-byte MLOAD.
PN void t1_mload_signed_high(ARGS) {
    if ((t1 | t2 | t3) != 0 || t0 > kMemLimit) [[unlikely]] FAIL(Status::OutOfGas);
    if (t0 + 32 > f->mem_size) [[unlikely]] {
        gas = grow_memory(f, gas, t0 + 32);
        if (gas < 0) [[unlikely]] FAIL(Status::OutOfGas);
    }
    uint64_t high;
    std::memcpy(&high, f->mem + t0, sizeof high);
    const int64_t value = static_cast<int64_t>(__builtin_bswap64(high)) >> ip[1].u;
    t0 = static_cast<uint64_t>(value);
    t1 = t2 = t3 = static_cast<uint64_t>(value >> 63);
    ip += 2;
    DISPATCH1();
}

PN void t1_mul_add(ARGS) {
    const u256 product = mul(TOS, sp[-1]);
    sp -= 2;
    SET(add(product, *sp));
    ++ip;
    DISPATCH1();
}

PN void t1_dup1_swap2_mul(ARGS) {
    const u256 other = sp[-1];
    sp[-1] = TOS;
    SET(mul(TOS, other));
    ++ip;
    DISPATCH1();
}

PN void t1_sar_high(ARGS) {
    const int64_t value = static_cast<int64_t>(t3) >> ip[1].u;
    t0 = static_cast<uint64_t>(value);
    t1 = t2 = t3 = static_cast<uint64_t>(value >> 63);
    ip += 2;
    DISPATCH1();
}

// Small immediate shifts, including array-index scaling, need no whole-limb moves.
PN void t1_shl_subword(ARGS) {
    const unsigned shift = static_cast<unsigned>(ip[1].u);
    t3 = (t3 << shift) | (t2 >> (64 - shift));
    t2 = (t2 << shift) | (t1 >> (64 - shift));
    t1 = (t1 << shift) | (t0 >> (64 - shift));
    t0 <<= shift;
    ip += 2;
    DISPATCH1();
}

// PUSH20 0xff..ff; AND: truncation to an address.
PN void t1_and_mask160(ARGS) {
    t2 &= 0xffffffffULL;
    t3 = 0;
    ip += 1;
    DISPATCH1();
}

// PUSH <wide constant>; AND.
PN void t1_push_and_wide(ARGS) {
    t0 &= ip[1].u;
    t1 &= ip[2].u;
    t2 &= ip[3].u;
    t3 &= ip[4].u;
    ip += 5;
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
PUSH_OP(t1_push_sar, sar(a, b))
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
    t[op::SLOAD] = op_sload<T>;
    t[op::SSTORE] = op_slow<T, op::SSTORE, 2, 0, slow_sstore>;
    t[op::MSIZE] = op_msize<T>;
    t[op::GAS] = op_gas<T>;
    t[op::TLOAD] = op_tload<T>;
    t[op::TSTORE] = op_tstore<T>;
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
    std::vector<std::pair<uint32_t, uint32_t>> jumpdests; // full analyzer only: {pc, block index}
#ifdef GUILLOTINE_TRACE
    std::vector<std::pair<uint32_t, uint64_t>> fusion_keys;
#endif
    struct Fixup {
        uint32_t item;   // index of the handler item
        uint32_t target; // bytecode pc of the jump target
        Handler bad;     // handler to substitute when the target is not a JUMPDEST
        uint32_t slot = 1; // offset of the target immediate from the handler item
        uint32_t stub = 0; // cold edge handler appended after the region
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

    Analyzer(const uint8_t* c, uint32_t n, Fork fork, bool fuse, const Program& p)
        : code(c), size(n), info(op_table(fork)), tbl(tables()), fusion(fuse) {
        items.reserve(p.partial ? 16 : 3 * static_cast<size_t>(n) + 16);
    }

    uint32_t count() const { return static_cast<uint32_t>(items.size()); }
    ALWAYS_INLINE void emit(Handler h) { items.push_back(Item{.fn = h}); }
    ALWAYS_INLINE void emit_u(uint64_t v) { items.push_back(Item{.u = v}); }

    void open_block() {
#ifdef GUILLOTINE_TRACE
        trace::block_compiled();
#endif
        block_item = count();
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
        if (req + grow > 1024) {
            // No entry height satisfies the block: it always fails its stack check.
            b.req = 2048;
            b.span = 0;
        } else {
            b.req = static_cast<uint16_t>(req);
            b.span = static_cast<uint16_t>(1024 - grow - req);
        }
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
        fixups.push_back({count(), pc, bad, 1});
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
        case op::SAR: return t1_push_sar;
        case op::LT: return t1_push_lt;
        case op::GT: return t1_push_gt;
        case op::EQ: return t1_push_eq;
        default: return nullptr;
        }
    }

    // Opcode at pc, or STOP past the end (never a fusion candidate).
    uint8_t at(uint32_t pc) const { return pc < size ? code[pc] : 0; }

    // Decodes a PUSH0..PUSH32 at pc. Returns the instruction length, or 0 when the opcode
    // at pc is not a PUSH defined at this fork.
    uint32_t push_at(uint32_t pc, u256& value) const {
        if (pc >= size) return 0;
        const uint8_t o = code[pc];
        if (o < op::PUSH0 || o > op::PUSH32 || !defined(o)) return 0;
        const uint32_t n = static_cast<uint32_t>(o - op::PUSH0);
        const uint32_t available = size - pc - 1;
        if (available >= n) {
            value = u256::from_be_partial(code + pc + 1, n);
        } else {
            uint8_t padded[32]{};
            std::memcpy(padded + 32 - n, code + pc + 1, available);
            value = u256::from_be(padded);
        }
        return 1 + n;
    }

    // True when a PUSH followed by `next` is emitted as one superinstruction, so the PUSH
    // should not be paired with whatever precedes it.
    bool push_fuses_with(uint8_t next, uint32_t after) const {
        if (!defined(next)) return false;
        switch (next) {
        case op::JUMP:
        case op::JUMPI:
        case op::MSTORE:
        case op::MLOAD: return true;
        case op::SWAP1: return at(after) == op::SUB || at(after) == op::DIV;
        default: return push_op_handler(next) != nullptr;
        }
    }

    void emit_cmp_jump(uint8_t cmp, bool neg, const u256& target) {
        switch (cmp) {
        case op::LT:
            if (neg) emit_static_jump(t1_cmp_jumpi<Cmp::Lt, true, true>, t1_cmp_jumpi<Cmp::Lt, true, false>, target);
            else emit_static_jump(t1_cmp_jumpi<Cmp::Lt, false, true>, t1_cmp_jumpi<Cmp::Lt, false, false>, target);
            break;
        case op::GT:
            if (neg) emit_static_jump(t1_cmp_jumpi<Cmp::Gt, true, true>, t1_cmp_jumpi<Cmp::Gt, true, false>, target);
            else emit_static_jump(t1_cmp_jumpi<Cmp::Gt, false, true>, t1_cmp_jumpi<Cmp::Gt, false, false>, target);
            break;
        default:
            if (neg) emit_static_jump(t1_cmp_jumpi<Cmp::Eq, true, true>, t1_cmp_jumpi<Cmp::Eq, true, false>, target);
            else emit_static_jump(t1_cmp_jumpi<Cmp::Eq, false, true>, t1_cmp_jumpi<Cmp::Eq, false, false>, target);
            break;
        }
    }

    // Tries to emit a superinstruction starting at pc. Returns the number of bytecode bytes
    // consumed, or 0 when no pattern matches. Sets `ends_block` / `reopen` for sequences
    // that end in a jump.
    uint32_t fuse(uint32_t pc, bool& ends_block, bool& reopen) {
        const uint8_t o = code[pc];
        u256 v;

        if (const uint32_t len = push_at(pc, v)) {
            const uint32_t npc = pc + len;
            const uint8_t next = at(npc);
            if (npc >= size || !defined(next)) return 0;
            if (next == op::JUMP) {
                account(o);
                account(next);
                emit_static_jump(t1_jump_static, t1_bad_jump, v);
                ends_block = true;
                return len + 1;
            }
            if (next == op::JUMPI) {
                account(o);
                account(next);
                emit_static_jump(t1_jumpi_static<true>, t1_jumpi_static<false>, v);
                ends_block = reopen = true;
                return len + 1;
            }
            if (next == op::AND && !v.fits_u64()) {
                account(o);
                account(next);
                if (v == u256{~0ULL, ~0ULL, 0xffffffffULL, 0}) {
                    emit(t1_and_mask160);
                } else {
                    emit(t1_push_and_wide);
                    emit_u(v.w[0]);
                    emit_u(v.w[1]);
                    emit_u(v.w[2]);
                    emit_u(v.w[3]);
                }
                ++fused;
                return len + 1;
            }
            if (!v.fits_u64()) return 0;
            if (next == op::SWAP1 && at(npc + 1) == op::DIV && v.w[0] != 0) {
                account(o);
                account(op::SWAP1);
                account(op::DIV);
                const LimbDivisor d = LimbDivisor::make(v.w[0]);
                emit(t1_push_swap1_div);
                emit_u(d.dn);
                emit_u(d.recip);
                emit_u(d.shift);
                ++fused;
                return len + 2;
            }
            if (next == op::SWAP1 && at(npc + 1) == op::SUB) {
                account(o);
                account(op::SWAP1);
                account(op::SUB);
                emit(t1_push_swap1_sub);
                emit_u(v.w[0]);
                ++fused;
                return len + 2;
            }
            if ((next == op::MSTORE || next == op::MLOAD) && v.w[0] <= kMemLimit) {
                account(o);
                account(next);
                emit(next == op::MSTORE ? t1_push_mstore : t1_push_mload);
                emit_u(v.w[0]);
                ++fused;
                return len + 1;
            }
            if (Handler h = push_op_handler(next)) {
                if (next == op::SHL && v.w[0] > 0 && v.w[0] < 64) h = t1_shl_subword;
                if (next == op::SAR && v.w[0] >= 192 && v.w[0] < 256) {
                    h = t1_sar_high;
                    v.w[0] -= 192;
                }
                account(o);
                account(next);
                emit(h);
                emit_u(v.w[0]);
                ++fused;
                return len + 1;
            }
            // PUSH a; PUSH b, unless the second PUSH starts a better superinstruction.
            u256 v2;
            if (const uint32_t len2 = push_at(npc, v2)) {
                const uint32_t after = npc + len2;
                if (v2.fits_u64() && !push_fuses_with(at(after), after + 1)) {
                    account(o);
                    account(next);
                    emit(t1_push2);
                    emit_u(v.w[0]);
                    emit_u(v2.w[0]);
                    ++fused;
                    return len + len2;
                }
            }
            return 0;
        }

        // DUPn; DUPm; LT/EQ; PUSH target; JUMPI. The second DUP sees a
        // stack one element taller. Both source slots below the cached top are live.
        if (o >= op::DUP2 && o <= op::DUP16 && at(pc + 1) >= op::DUP3 && at(pc + 1) <= op::DUP16) {
            const uint8_t second = at(pc + 1), cmp = at(pc + 2);
            if (cmp == op::LT || cmp == op::EQ) {
                const uint32_t len = push_at(pc + 3, v);
                if (len && at(pc + 3 + len) == op::JUMPI) {
                    account(o);
                    account(second);
                    account(cmp);
                    account(at(pc + 3));
                    account(op::JUMPI);
                    if (cmp == op::LT)
                        emit_static_jump(t1_dup_pair_jumpi<Cmp::Lt, true>, t1_dup_pair_jumpi<Cmp::Lt, false>, v);
                    else
                        emit_static_jump(t1_dup_pair_jumpi<Cmp::Eq, true>, t1_dup_pair_jumpi<Cmp::Eq, false>, v);
                    emit_u((second - op::DUP2) * 256 + (o - op::DUP1));
                    ends_block = reopen = true;
                    return 4 + len;
                }
            }
        }
        if (o >= op::DUP2 && o <= op::DUP16 && at(pc + 1) == op::ADD && at(pc + 2) == op::MLOAD) {
            account(o);
            account(op::ADD);
            account(op::MLOAD);
            emit(t1_dup_add_mload);
            emit_u(o - op::DUP1);
            ++fused;
            return 3;
        }
        if (o == op::MLOAD) {
            const uint32_t len = push_at(pc + 1, v);
            if (len && at(pc + 1 + len) == op::SAR && defined(op::SAR) &&
                v.fits_u64() && v.w[0] >= 192 && v.w[0] < 256) {
                account(o);
                account(at(pc + 1));
                account(op::SAR);
                emit(t1_mload_signed_high);
                emit_u(v.w[0] - 192);
                ++fused;
                return len + 2;
            }
        }
        if (o == op::MUL && at(pc + 1) == op::ADD) {
            account(o);
            account(op::ADD);
            emit(t1_mul_add);
            ++fused;
            return 2;
        }
        if (o == op::DUP1 && at(pc + 1) == op::SWAP2 && at(pc + 2) == op::MUL) {
            account(o);
            account(op::SWAP2);
            account(op::MUL);
            emit(t1_dup1_swap2_mul);
            ++fused;
            return 3;
        }

        switch (o) {
        case op::ISZERO:
        case op::LT:
        case op::GT:
        case op::EQ: {
            // <cmp>; [ISZERO;] PUSH target; JUMPI
            uint32_t q = pc + 1;
            bool neg = false;
            if (at(q) == op::ISZERO) {
                neg = true;
                ++q;
            }
            const uint32_t len = push_at(q, v);
            if (len == 0 || at(q + len) != op::JUMPI) return 0;
            account(o);
            if (neg) account(op::ISZERO);
            account(code[q]);
            account(op::JUMPI);
            if (o == op::ISZERO) {
                // ISZERO ISZERO is "non-zero": the plain conditional jump.
                if (neg) emit_static_jump(t1_jumpi_static<true>, t1_jumpi_static<false>, v);
                else emit_static_jump(t1_iszero_jumpi<true>, t1_iszero_jumpi<false>, v);
            } else {
                emit_cmp_jump(o, neg, v);
            }
            ends_block = reopen = true;
            return q + len + 1 - pc;
        }
        case op::DUP1: {
            const uint32_t len = push_at(pc + 1, v);
            if (len == 0 || !v.fits_u64()) return 0;
            const uint32_t cpc = pc + 1 + len;
            const uint8_t cmp = at(cpc);
            // DUP1; PUSH v; <cmp>; PUSH target; JUMPI
            if (cmp == op::EQ || cmp == op::LT || cmp == op::GT) {
                u256 target;
                const uint32_t tlen = push_at(cpc + 1, target);
                if (tlen != 0 && at(cpc + 1 + tlen) == op::JUMPI) {
                    account(o);
                    account(code[pc + 1]);
                    account(cmp);
                    account(code[cpc + 1]);
                    account(op::JUMPI);
                    const uint32_t tpc =
                        (target.fits_u64() && target.w[0] < size) ? static_cast<uint32_t>(target.w[0]) : UINT32_MAX;
                    Handler good, bad;
                    if (cmp == op::EQ) {
                        good = t1_dup_push_cmp_jumpi<Cmp::Eq, true>;
                        bad = t1_dup_push_cmp_jumpi<Cmp::Eq, false>;
                    } else if (cmp == op::LT) {
                        good = t1_dup_push_cmp_jumpi<Cmp::Lt, true>;
                        bad = t1_dup_push_cmp_jumpi<Cmp::Lt, false>;
                    } else {
                        good = t1_dup_push_cmp_jumpi<Cmp::Gt, true>;
                        bad = t1_dup_push_cmp_jumpi<Cmp::Gt, false>;
                    }
                    fixups.push_back({count(), tpc, bad, 2});
                    emit(good);
                    emit_u(v.w[0]);
                    emit_u(0);
                    ++fused;
                    ends_block = reopen = true;
                    return cpc + 1 + tlen + 1 - pc;
                }
            }
            if (push_fuses_with(cmp, cpc + 1)) return 0;
            account(o);
            account(code[pc + 1]);
            emit(t1_dup1_push);
            emit_u(v.w[0]);
            ++fused;
            return 1 + len;
        }
        case op::DUP2: {
            const uint8_t next = at(pc + 1);
            Handler h = next == op::MSTORE ? t1_dup2_mstore
                        : next == op::ADD ? t1_dup_add<2>
                        : next == op::LT  ? t1_dup2_lt
                                          : nullptr;
            if (h == nullptr) return 0;
            account(o);
            account(next);
            emit(h);
            ++fused;
            return 2;
        }
        case op::DUP3:
            if (at(pc + 1) != op::ADD) return 0;
            account(o);
            account(op::ADD);
            emit(t1_dup_add<3>);
            ++fused;
            return 2;
        case op::SWAP1: {
            const uint8_t next = at(pc + 1);
            if (next != op::SUB && next != op::POP) return 0;
            account(o);
            account(next);
            emit(next == op::SUB ? t1_swap1_sub : t1_swap1_pop);
            ++fused;
            return 2;
        }
        case op::SWAP2:
            if (at(pc + 1) != op::POP) return 0;
            account(o);
            account(op::POP);
            emit(t1_swap2_pop);
            ++fused;
            return 2;
        case op::POP: {
            uint32_t n = 1;
            while (n < 4 && at(pc + n) == op::POP) ++n;
            if (n == 1) return 0;
            for (uint32_t i = 0; i < n; ++i) account(op::POP);
            emit(n == 2 ? t1_pop_n<2> : (n == 3 ? t1_pop_n<3> : t1_pop_n<4>));
            ++fused;
            return n;
        }
        default: return 0;
        }
    }

    const Item* run(Program& p, uint32_t start) {
        open_block();
        uint32_t pc = start;
        while (pc < size) {
            const uint8_t o = code[pc];

            if (p.partial && pc != start) {
                // Only offset zero and JUMPDESTs are region entries. Each byte
                // belongs to at most one region irrespective of compilation order.
                if (!open) break;
                if (o == op::JUMPDEST) {
                    fixups.push_back({count(), pc, t1_bad_jump, 1});
                    emit(t1_jump_static);
                    emit_u(0);
                    close_block();
                    break;
                }
            }
            if (o == op::JUMPDEST) {
                // A JUMPDEST starts a block; an empty open block is reused for it.
                if (!open || block_ops != 0) {
                    close_block();
                    open_block();
                }
                if (!p.partial) jumpdests.emplace_back(pc, block_item);
                account(o);
                ++pc;
                continue;
            }
            if (!open) { // unreachable code after a terminator
                pc += (o >= op::PUSH1 && o <= op::PUSH32) ? 1 + static_cast<uint32_t>(o - op::PUSH0) : 1;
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

            if (fusion) {
                bool ends_block = false, reopen = false;
#ifdef GUILLOTINE_TRACE
                const uint32_t handler = count();
#endif
                if (const uint32_t used = fuse(pc, ends_block, reopen)) {
#ifdef GUILLOTINE_TRACE
                    const auto key = items[handler].fn == t1_and_mask160
                        ? trace::kMask160Fusion : trace::fusion_key(code, pc, pc + used);
                    fusion_keys.emplace_back(handler, key);
#endif
                    if (ends_block) {
                        close_block();
                        if (reopen) open_block();
                    }
                    pc += used;
                    continue;
                }
            }

            if (o >= op::PUSH0 && o <= op::PUSH32) {
                u256 value;
                const uint32_t len = push_at(pc, value);
                account(o);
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
                pc += len;
                continue;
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
        if (open) {
            // A short final PUSH can advance past the end of the byte array.
            emit(op_stop<T1>);
            close_block();
        }
        // Append stubs before taking addresses in this buffer. An edge can
        // point into this region, a previously compiled region, or a stub.
        if (p.partial) {
            for (Fixup& fx : fixups) {
                if (fx.target != start && fx.target < size && code[fx.target] == op::JUMPDEST &&
                    !p.jump_map[fx.target]) {
                    fx.stub = count();
                    emit(t1_link);
                    emit_u(fx.target);
                    emit_u(0);
                }
            }
        } else {
            items.shrink_to_fit();
        }
        Item* base = p.regions.emplace_back(std::move(items)).data();
        if (start == 0) p.entry = base;
        if (p.partial && code[start] == op::JUMPDEST) p.jump_map[start] = base;
        for (const auto& [pc, index] : jumpdests) p.jump_map[pc] = base + index;
        for (const Fixup& fx : fixups) {
            Item& immediate = base[fx.item + fx.slot];
            if (fx.target < size && p.jump_map[fx.target]) {
                immediate.target = p.jump_map[fx.target];
            } else if (fx.stub) {
                immediate.target = base + fx.stub;
                base[fx.stub + 2].patch = &immediate;
            } else {
                base[fx.item].fn = fx.bad;
            }
        }
#ifdef GUILLOTINE_TRACE
        for (const auto& [index, key] : fusion_keys) p.trace_fusions.emplace(base + index, key);
#endif
        p.item_count += static_cast<uint32_t>(p.regions.back().size());
        p.fused += fused;
        return base;
    }
};

Program* new_program(uint32_t n, bool partial) {
    auto p = std::make_unique<Program>();
    p->code_size = n;
    p->partial = partial;
    p->jump_map = std::make_unique<const Item*[]>(n);
    return p.release();
}

NOINLINE const Item* compile_region(Frame* f, uint32_t pc) {
#ifdef GUILLOTINE_TRACE
    trace::CompileTimer timer;
    trace::promoted();
#endif
    Code& c = *f->code_obj;
    TierCache& cache = *f->tier_cache;
    if (!cache.program) cache.program = new_program(c.size, true);
    Program& p = *cache.program;
    Analyzer a(c.bytes, c.size, f->fork, cache.fusion_enabled(), p);
    const Item* block = a.run(p, pc);
    attach_program(f, &p);
    return block;
}
} // namespace

Program* analyze(const uint8_t* code, uint32_t size, Fork fork, bool fusion) {
#ifdef GUILLOTINE_TRACE
    trace::CompileTimer timer;
    trace::promoted();
#endif
    std::unique_ptr<Program> p(new_program(size, false));
    Analyzer a(code, size, fork, fusion, *p);
    a.run(*p, 0);
    return p.release();
}

bool opstats_dump(std::FILE* out) {
#ifdef GUILLOTINE_OPSTATS
    std::fprintf(out, "{\"total\":%llu", static_cast<unsigned long long>(g_opcount));
    const auto emit = [&](const char* name, const auto& counts) {
        std::fprintf(out, ",\"%s\":[", name);
        bool first = true;
        for (const auto& [key, count] : counts) {
            std::fprintf(out, "%s[%u,%llu]", first ? "" : ",", key, static_cast<unsigned long long>(count));
            first = false;
        }
        std::fputc(']', out);
    };
    emit("unigrams", g_unigrams);
    emit("bigrams", g_bigrams);
    emit("trigrams", g_trigrams);
    std::fprintf(out, "}\n");
    return !std::ferror(out);
#else
    return false;
#endif
}

void destroy_program(Program* p) noexcept {
    delete p;
}

void run_frame(Frame& f) {
    const Tables& tbl = tables();
    const size_t fk = static_cast<size_t>(f.fork);
    f.tbl0 = tbl.t0[fk];
    f.gas_tbl = tbl.gas[fk];
    f.tier_cache = nullptr;
    f.prog = nullptr;
    u256* sp = f.stack - 1;
    Code* c = f.code_obj;
    const Evm& evm = *f.evm;
    if (evm.enable_tier1) {
        TierCache& cache = c->tiers.select(f.fork, evm.enable_fusion, evm.eager_tier1);
        f.tier_cache = &cache;
        const Item* entry = nullptr;
        if (evm.eager_tier1) {
            if (!cache.program) cache.program = analyze(c->bytes, c->size, f.fork, evm.enable_fusion);
            attach_program(&f, cache.program);
            entry = cache.program->entry;
        } else if (f.code[0] != op::JUMPDEST) {
            entry = visit_region(&f, 0);
        }
        if (entry) {
#ifdef GUILLOTINE_TRACE
            trace::scheduled(f, entry);
#endif
            entry->fn(entry, sp, f.gas, &f, 0, 0, 0, 0);
            return;
        }
    }
#ifdef GUILLOTINE_TRACE
    trace::raw(f, f.code, sp, f.gas, {});
#endif
#ifdef GUILLOTINE_OPSTATS
    opstats_record(f, f.code);
#endif
    tbl.t0[fk][f.code[0]](reinterpret_cast<const Item*>(f.code), sp, f.gas, &f, 0, 0, 0, 0);
}

} // namespace guillotine
