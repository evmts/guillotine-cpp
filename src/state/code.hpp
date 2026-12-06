// Contract code object: padded bytes, lazy hash, the lazy Tier 0 JUMPDEST bitmap,
// and the cached Tier 1 dispatch program.
#pragma once
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

#include "base/fork.hpp"
#include "base/types.hpp"

namespace guillotine {

struct Program; // Tier 1 dispatch schedule (evm/analysis.hpp)
void destroy_program(Program* p) noexcept;

struct Code {
    // Zero bytes after the end of the code: a PUSH32 at the last byte reads 32 of them, and
    // execution that runs off the end lands on STOP.
    static constexpr uint32_t kPadding = 40;

    uint32_t refs = 0;
    uint32_t size = 0;
    uint8_t* bytes = nullptr; // size + kPadding bytes

    // Tier 0: lazily built JUMPDEST bitmap. A set bit proves a valid JUMPDEST. Below
    // `jd_scanned` (always an instruction boundary) the bitmap is complete: a clear bit
    // there proves the pc is not a JUMPDEST.
    std::vector<uint64_t> jd_bits;
    uint32_t jd_scanned = 0;

    // Calls that entered this code; drives Tier 0 -> Tier 1 promotion.
    uint32_t calls = 0;
    Program* program = nullptr;
    Fork program_fork = Fork::Frontier;

    bool hash_valid = false;
    Hash256 hash_value;

    Code(const uint8_t* data, size_t n) : size(static_cast<uint32_t>(n)) {
        bytes = static_cast<uint8_t*>(std::malloc(n + kPadding));
        if (n != 0) std::memcpy(bytes, data, n);
        std::memset(bytes + n, 0, kPadding);
    }
    Code(const Code&) = delete;
    Code& operator=(const Code&) = delete;
    ~Code() {
        std::free(bytes);
        if (program != nullptr) destroy_program(program);
    }

    const Hash256& hash() noexcept {
        if (!hash_valid) {
            keccak256(bytes, size, hash_value.b);
            hash_valid = true;
        }
        return hash_value;
    }

    [[gnu::always_inline]] bool is_jumpdest(uint64_t target) noexcept {
        if (target >= size) [[unlikely]] return false;
        if (!jd_bits.empty() && ((jd_bits[target >> 6] >> (target & 63)) & 1)) [[likely]] return true;
        return prove_jumpdest(static_cast<uint32_t>(target));
    }

    // True when none of the 32 bytes before `pc` is a PUSHn opcode byte long enough to
    // reach it: then `pc` cannot be PUSH data, whatever the instruction boundaries are.
    [[gnu::always_inline]] bool unreachable_by_push(uint32_t pc) const noexcept {
#if defined(__AVX2__)
        if (pc >= 32) [[likely]] {
            // Byte i of the window sits at distance 32 - i. It reaches pc when it is a PUSH
            // opcode of at least that length: 0x5f + distance <= byte <= 0x7f. As signed
            // bytes that is byte > 0x5e + distance, which also rejects bytes >= 0x80.
            alignas(32) static constexpr int8_t kThreshold[32] = {
                0x7e, 0x7d, 0x7c, 0x7b, 0x7a, 0x79, 0x78, 0x77, 0x76, 0x75, 0x74, 0x73, 0x72, 0x71, 0x70, 0x6f,
                0x6e, 0x6d, 0x6c, 0x6b, 0x6a, 0x69, 0x68, 0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61, 0x60, 0x5f};
            const __m256i window = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(bytes + pc - 32));
            const __m256i limit = _mm256_load_si256(reinterpret_cast<const __m256i*>(kThreshold));
            return _mm256_movemask_epi8(_mm256_cmpgt_epi8(window, limit)) == 0;
        }
#endif
        const uint32_t reach = pc < 32 ? pc : 32;
        bool covered = false;
        for (uint32_t k = 1; k <= reach; ++k) {
            const uint8_t b = bytes[pc - k];
            covered |= (b >= 0x5f + k) & (b <= 0x7f);
        }
        return !covered;
    }

    [[gnu::always_inline]] bool bit(uint32_t pc) const noexcept { return (jd_bits[pc >> 6] >> (pc & 63)) & 1; }
    [[gnu::always_inline]] void set_bit(uint32_t pc) noexcept { jd_bits[pc >> 6] |= 1ULL << (pc & 63); }

    // Decides a jump target the bitmap does not yet cover, without scanning the whole code.
    // First the local test above. When that is inconclusive, walk backward to the nearest
    // certain instruction boundary (a proven JUMPDEST, a locally provable one, or the end
    // of the scanned prefix) and decode forward from there to the target.
    [[gnu::noinline]] bool prove_jumpdest(uint32_t target) noexcept {
        if (target < jd_scanned || bytes[target] != 0x5b) return false;
        if (jd_bits.empty()) jd_bits.assign((size + 63) / 64 + 1, 0);
        if (unreachable_by_push(target)) {
            set_bit(target);
            return true;
        }
        uint32_t start = jd_scanned;
        for (uint32_t p = target; p-- > jd_scanned;) {
            if (bit(p)) {
                start = p;
                break;
            }
            if (bytes[p] == 0x5b && unreachable_by_push(p)) {
                set_bit(p);
                start = p;
                break;
            }
        }
        uint32_t pc = start;
        while (pc < target) {
            const uint8_t op = bytes[pc];
            if (op == 0x5b) set_bit(pc);
            else if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
            ++pc;
        }
        if (start == jd_scanned) jd_scanned = pc < size ? pc : size;
        if (pc != target) return false;
        set_bit(target);
        return true;
    }

    // EIP-7702 delegation designator: 0xef0100 || address.
    bool is_delegation() const noexcept {
        return size == 23 && bytes[0] == 0xef && bytes[1] == 0x01 && bytes[2] == 0x00;
    }
    Address delegation_target() const noexcept {
        Address a;
        std::memcpy(a.b, bytes + 3, 20);
        return a;
    }
};

// Intrusive, non-atomic reference to a Code object (state is single-threaded per Evm).
class CodeRef {
public:
    CodeRef() noexcept = default;
    explicit CodeRef(Code* c) noexcept : p_(c) {
        if (p_) ++p_->refs;
    }
    CodeRef(const CodeRef& o) noexcept : p_(o.p_) {
        if (p_) ++p_->refs;
    }
    CodeRef(CodeRef&& o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    CodeRef& operator=(CodeRef o) noexcept {
        std::swap(p_, o.p_);
        return *this;
    }
    ~CodeRef() {
        if (p_ && --p_->refs == 0) delete p_;
    }
    static CodeRef make(const uint8_t* data, size_t n) { return CodeRef(new Code(data, n)); }

    Code* get() const noexcept { return p_; }
    Code* operator->() const noexcept { return p_; }
    explicit operator bool() const noexcept { return p_ != nullptr; }
    uint32_t size() const noexcept { return p_ ? p_->size : 0; }

private:
    Code* p_ = nullptr;
};

} // namespace guillotine
