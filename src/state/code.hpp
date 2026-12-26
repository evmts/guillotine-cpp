// Contract code object: padded bytes, lazy hash, the lazy Tier 0 JUMPDEST bitmap,
// and the cached Tier 1 dispatch program.
#pragma once
#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

#if defined(__AVX2__)
#include <immintrin.h>
#endif

#ifdef GUILLOTINE_TRACE
#include "evm/trace.hpp"
#endif

#include "base/allocation.hpp"
#include "base/fork.hpp"
#include "base/types.hpp"

namespace guillotine {

struct Program; // Tier 1 dispatch schedule (evm/analysis.hpp)
void destroy_program(Program* p) noexcept;

// A Code can be called by different EVMs from a host callback. Their
// schedules must keep stable addresses while the other frame is suspended.
struct TierCache {
    Program* program = nullptr;
    uint8_t key = UINT8_MAX;
    uint8_t entry_visits = 0;
    std::array<uint64_t, 8> inline_visits{};
    std::vector<uint8_t> visits; // two bits per bytecode offset after inline storage fills
    std::unique_ptr<TierCache> next;
    ~TierCache() { destroy_program(program); }

    bool fusion_enabled() const { return (key & 2) != 0; }

    TierCache& select(Fork fork, bool fusion, bool eager) {
        const auto wanted = static_cast<uint8_t>(4 * static_cast<unsigned>(fork) + 2 * fusion + eager);
        TierCache* cache = this;
        while (cache->key != wanted) {
            if (cache->key == UINT8_MAX) {
                cache->key = wanted;
                break;
            }
            if (!cache->next) cache->next = std::make_unique<TierCache>();
            cache = cache->next.get();
        }
        return *cache;
    }

    // Invoked only for entries without compiled code. Offset zero has a
    // dedicated counter; one-shot large contracts usually fit the inline set.
    bool hot(uint32_t pc, uint32_t code_size) {
        if (pc == 0) return ++entry_visits == 3;
        if (visits.empty()) {
            for (size_t probe = 0; probe < inline_visits.size(); ++probe) {
                auto& cell = inline_visits[(pc + probe) & (inline_visits.size() - 1)];
                if (cell == 0) {
                    cell = (uint64_t{pc} << 2) | 1;
                    return false;
                }
                if ((cell >> 2) == pc) return (++cell & 3) == 3;
            }
            visits.resize((static_cast<size_t>(code_size) + 3) / 4);
            for (const auto cell : inline_visits) {
                const auto old_pc = static_cast<uint32_t>(cell >> 2);
                visits[old_pc / 4] |= static_cast<uint8_t>((cell & 3) << (2 * (old_pc % 4)));
            }
        }
        const unsigned shift = 2 * (pc % 4);
        auto& packed = visits[pc / 4];
        packed += 1u << shift;
        return ((packed >> shift) & 3) == 3;
    }
};

struct Code {
    // Zero bytes after the end of the code: a PUSH32 at the last byte reads 32 of them, and
    // execution that runs off the end lands on STOP.
    static constexpr uint32_t kPadding = 40;

    uint32_t refs = 0;
    uint32_t size = 0;
    uint8_t* bytes = nullptr; // size + kPadding bytes

    // Short executions usually need only a handful of jump targets. An
    // exceptionally long chain of overlapping PUSH candidates uses a bitmap
    // for the decoded prefix, amortizing future proofs through the same bytes.
    std::array<uint32_t, 8> jump_memo{}; // valid target + 1, zero for empty
    std::vector<uint64_t> jd_bits;
    uint32_t jd_scanned = 0;

    TierCache tiers;

    bool hash_valid = false;
    Hash256 hash_value;

    Code(const uint8_t* data, size_t n) : size(static_cast<uint32_t>(n)) {
        if (n > UINT32_MAX || n > SIZE_MAX - kPadding) throw std::bad_array_new_length();
        bytes = allocation::grow<uint8_t>(nullptr, n + kPadding);
        if (n != 0) std::memcpy(bytes, data, n);
        std::memset(bytes + n, 0, kPadding);
    }
    Code(const Code&) = delete;
    Code& operator=(const Code&) = delete;
    ~Code() { std::free(bytes); }

    const Hash256& hash() noexcept {
        if (!hash_valid) {
            keccak256(bytes, size, hash_value.b);
            hash_valid = true;
        }
        return hash_value;
    }

    [[gnu::always_inline]] bool is_jumpdest(uint64_t target) {
        if (target >= size || bytes[target] != 0x5b) [[unlikely]] return false;
        const auto pc = static_cast<uint32_t>(target);
        auto& cached = jump_memo[(pc ^ (pc >> 5)) & (jump_memo.size() - 1)];
        if (cached == pc + 1) return true;
        if (pc < jd_scanned) return (jd_bits[pc >> 6] >> (pc & 63)) & 1;
#ifdef GUILLOTINE_TRACE
        trace::proof();
#endif
        if (!prove_jumpdest(pc)) return false;
        cached = pc + 1;
        return true;
    }

    // Distance to the nearest preceding byte that could start a PUSH whose
    // immediate covers pc. Zero establishes an instruction boundary at pc.
    [[gnu::always_inline]] uint32_t cover_backstep(uint32_t pc) const noexcept {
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
            const uint32_t mask = _mm256_movemask_epi8(_mm256_cmpgt_epi8(window, limit));
            return mask ? 1u + std::countl_zero(mask) : 0;
        }
#endif
        const uint32_t reach = pc < 32 ? pc : 32;
        for (uint32_t k = 1; k <= reach; ++k) {
            const uint8_t b = bytes[pc - k];
            if (b >= 0x5f + k && b <= 0x7f) return k;
        }
        return 0;
    }

    [[gnu::noinline]] bool prove_jumpdest(uint32_t target) {
        uint32_t pc = target;
        bool record_prefix = false;
        for (unsigned steps = 0; pc > jd_scanned; ++steps) {
            if (steps == 64) {
                pc = jd_scanned;
                record_prefix = true;
                jd_bits.resize((static_cast<size_t>(size) + 63) / 64);
                break;
            }
            const uint32_t back = cover_backstep(pc);
            if (!back) break;
            pc = std::max(jd_scanned, pc - back);
        }
        // Decode from the established boundary, skipping each PUSH payload.
        while (pc < target) {
            const uint8_t op = bytes[pc];
            if (record_prefix && op == 0x5b) jd_bits[pc >> 6] |= 1ULL << (pc & 63);
            pc += (op >= 0x60 && op <= 0x7f) ? op - 0x5e : 1;
        }
        if (record_prefix) jd_scanned = std::min(pc, size);
        return pc == target;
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
