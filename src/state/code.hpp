// Contract code object: padded bytes, lazy hash, the lazy Tier 0 JUMPDEST bitmap,
// and the cached Tier 1 dispatch program.
#pragma once
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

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

    // Tier 0: JUMPDEST bitmap, valid for pcs below `jd_scanned` (always an instruction boundary).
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

    // Extends the JUMPDEST bitmap through `target`, skipping PUSH immediates.
    [[gnu::noinline]] void scan_through(uint32_t target) noexcept {
        if (jd_bits.empty()) jd_bits.assign((size + 63) / 64 + 1, 0);
        uint32_t pc = jd_scanned;
        while (pc <= target && pc < size) {
            const uint8_t op = bytes[pc];
            if (op == 0x5b) jd_bits[pc >> 6] |= 1ULL << (pc & 63);
            else if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
            ++pc;
        }
        jd_scanned = pc;
    }

    bool is_jumpdest(uint64_t target) noexcept {
        if (target >= size) return false;
        if (target >= jd_scanned) scan_through(static_cast<uint32_t>(target));
        return (jd_bits[target >> 6] >> (target & 63)) & 1;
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
