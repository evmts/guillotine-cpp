// World state for one execution context: accounts, the per-account SlotStore, the
// UndoLog (journal) with checkpoint/revert, and EIP-2929 access tracking.
//
// Warmth, original values, transient storage, and per-transaction marks are stamped with
// a transaction epoch, so starting a transaction clears them all by bumping one counter.
#pragma once
#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <memory>
#include <string>
#include <vector>

#include "base/fork.hpp"
#include "base/types.hpp"
#include "state/code.hpp"
#include "precompiles/precompiles.hpp"

namespace guillotine {

struct Slot {
    u256 key;
    u256 value;
    u256 original;       // value at the start of the transaction; valid when orig_epoch == epoch
    u256 transient;      // live when transient_epoch == epoch
    uint64_t transient_epoch;
    uint64_t warm_epoch; // accessed in the transaction when == epoch
    uint64_t orig_epoch;
};

// Open-addressing slot table. Slots live in a dense vector; indexes stay valid as it grows.
class SlotStore {
public:
    // One multiply: keys are keccak outputs or small integers, and the multiply-shift below
    // takes its index from the high bits, which mixes both well.
    [[gnu::always_inline]] static uint64_t hash(const u256& k) noexcept {
        const uint64_t x = k.w[0] ^ std::rotl(k.w[1], 17) ^ std::rotl(k.w[2], 33) ^ std::rotl(k.w[3], 49);
        return x * 0x9E3779B97F4A7C15ULL;
    }

    static constexpr uint32_t missing = UINT32_MAX;

    int64_t find(const u256& key) const noexcept {
        if (index_.empty()) return -1;
        return static_cast<int64_t>(index_[bucket(key, hash(key))]) - 1;
    }

    // The first 64 index cells cache recent dense indices. They follow the
    // table on account destruction/rollback and occupy no space on empty accounts.
    template <bool Insert = true>
    [[gnu::always_inline]] uint32_t lookup(const u256& key) {
        const uint64_t h = hash(key);
        if (!index_.empty()) [[likely]] {
            auto& line = index_[h >> 58];
            if (line && slots_[line - 1].key == key) [[likely]] return line - 1;
            const auto pos = bucket(key, h);
            if (const uint32_t id = index_[pos]) {
                line = id;
                return id - 1;
            }
            if constexpr (Insert) return insert(key, h, pos);
        } else if constexpr (Insert) return insert(key, h, 0);
        return missing;
    }

    [[gnu::always_inline]] uint32_t get(const u256& key) { return lookup(key); }

    Slot& at(uint32_t i) noexcept { return slots_[i]; }
    const std::vector<Slot>& slots() const noexcept { return slots_; }
    bool has_nonzero() const noexcept {
        for (const auto& s : slots_)
            if (!s.value.is_zero()) return true;
        return false;
    }
    void reset_epochs() noexcept {
        for (auto& s : slots_) s.orig_epoch = s.warm_epoch = s.transient_epoch = 0;
    }

    // No live journal indexes at the commit boundary. Keep capacity for reuse.
    void compact() noexcept {
        if (!std::erase_if(slots_, [](const Slot& s) { return s.value.is_zero(); })) return;
        std::fill(index_.begin(), index_.end(), 0);
        for (uint32_t i = 0; i < slots_.size(); ++i)
            index_[bucket(slots_[i].key, hash(slots_[i].key))] = i + 1;
    }
    void clear() noexcept {
        slots_.clear();
        index_.clear();
    }
    void swap(SlotStore& o) noexcept {
        slots_.swap(o.slots_);
        index_.swap(o.index_);
        std::swap(shift_, o.shift_);
    }

private:
    static constexpr size_t memo_size = 64;
    size_t bucket(const u256& key, uint64_t hash_value) const noexcept {
        const size_t mask = index_.size() - memo_size - 1;
        size_t pos = hash_value >> shift_;
        const auto* table = index_.data() + memo_size;
        while (table[pos] && slots_[table[pos] - 1].key != key) pos = (pos + 1) & mask;
        return memo_size + pos;
    }

    [[gnu::noinline]] uint32_t insert(const u256& key, uint64_t h, size_t pos) {
        if (index_.empty() || (slots_.size() + 1) * 2 > index_.size() - memo_size) {
            grow();
            pos = bucket(key, h);
        }
        const uint32_t id = static_cast<uint32_t>(slots_.size()) + 1;
        slots_.push_back(Slot{.key = key, .value = {}, .original = {}, .transient = {},
                              .transient_epoch = 0, .warm_epoch = 0, .orig_epoch = 0});
        index_[pos] = id;
        index_[h >> 58] = id;
        return id - 1;
    }

    void grow() {
        const size_t n = index_.empty() ? 16 : (index_.size() - memo_size) * 2;
        index_.assign(memo_size + n, 0);
        shift_ = static_cast<unsigned>(64 - std::countr_zero(n));
        for (uint32_t i = 0; i < slots_.size(); ++i)
            index_[bucket(slots_[i].key, hash(slots_[i].key))] = i + 1;
    }

    std::vector<Slot> slots_;
    std::vector<uint32_t> index_; // memo, then power-of-two hash table. Zero denotes an empty cell.
    unsigned shift_ = 60;         // 64 - log2(number of hash buckets)
};

struct Account {
    Address addr;
    bool exists = false; // present in the state trie
    uint64_t nonce = 0;
    u256 balance;
    CodeRef code; // null when the account has no code
    uint64_t warm_epoch = 0;
    uint64_t created_epoch = 0;    // created by CREATE/CREATE2/creation tx in this transaction
    uint64_t destructed_epoch = 0; // scheduled for destruction in this transaction
    uint64_t touched_epoch = 0;    // EIP-161 touched in this transaction
    SlotStore storage;

    bool has_code() const noexcept { return code.size() != 0; }
    // EIP-161 emptiness.
    bool is_empty() const noexcept { return nonce == 0 && balance.is_zero() && !has_code(); }
    Hash256 code_hash() const noexcept { return has_code() ? code->hash() : empty_code_hash(); }
};

struct Checkpoint {
    size_t journal_size;
    size_t log_count;
    size_t log_payload_size;
    size_t log_start;
    int64_t refund;
};

class State {
public:
    State() { table_.assign(64, nullptr); }
    State(const State&) = delete;
    State& operator=(const State&) = delete;

    uint64_t epoch = 1;
    int64_t refund = 0;
    size_t log_count = 0;
    ByteView encoded_logs() const noexcept {
        return {reinterpret_cast<const uint8_t*>(log_payload_.data() + log_start_), log_payload_.size() - log_start_};
    }
    // ------------------------------------------------------------ accounts

    [[gnu::always_inline]] Account* find(const Address& a) const noexcept {
        const uint64_t mask = table_.size() - 1;
        for (uint64_t i = a.hash() & mask;; i = (i + 1) & mask) {
            Account* p = table_[i];
            if (p == nullptr) return nullptr;
            if (p->addr == a) return p;
        }
    }

    // The record for `a`, created as a non-existent shell when absent.
    [[gnu::always_inline]] Account& get(const Address& a) {
        if (Account* p = find(a)) [[likely]] return *p;
        return insert(a);
    }

    bool exists(const Address& a) const noexcept {
        const Account* p = find(a);
        return p != nullptr && p->exists;
    }
    // EIP-161 "dead": non-existent or empty.
    static bool is_dead(const Account& a) noexcept { return !a.exists || a.is_empty(); }

    const std::deque<Account>& accounts() const noexcept { return pool_; }
    std::deque<Account>& accounts() noexcept { return pool_; }

    // ------------------------------------------------------------ transaction lifecycle

    void begin_transaction() noexcept {
        if (++epoch == 0) reset_epochs();
        refund = 0;
        log_count = 0;
        log_start_ = log_payload_.size(); // earlier receipts remain available to checkpoints
        touched_.clear();
        destructed_.clear();
    }

    // End of a batch of transactions. Invalidates checkpoints, account references
    // and slot indexes. Reacquire them after compaction.
    void commit_all() noexcept;

    Checkpoint checkpoint() const noexcept {
        return {journal_.size(), log_count, log_payload_.size(), log_start_, refund};
    }

    void revert(const Checkpoint& cp) noexcept;

    // ------------------------------------------------------------ EIP-2929 access tracking

    [[gnu::always_inline]] bool is_warm(const Account& a, Fork fork) const noexcept {
        return a.warm_epoch == epoch || (fork >= Fork::Berlin && precompiles::is_precompile(fork, a.addr.b));
    }

    // Marks the account accessed. Returns true when it was cold.
    [[gnu::always_inline]] bool warm_account(Account& a, Fork fork) {
        if (is_warm(a, fork)) [[likely]] return false;
        journal_.push({Kind::WarmAccount, 0, &a, {}});
        a.warm_epoch = epoch;
        return true;
    }

    // Marks the slot accessed. Returns true when it was cold.
    [[gnu::always_inline]] bool warm_slot(Account& a, uint32_t idx) {
        Slot& s = a.storage.at(idx);
        if (s.warm_epoch == epoch) [[likely]] return false;
        journal_.push({Kind::WarmSlot, idx, &a, {}});
        s.warm_epoch = epoch;
        return true;
    }

    // Warm marks set before execution starts (access lists): never reverted.
    void prewarm_account(Account& a) noexcept { a.warm_epoch = epoch; }
    void prewarm_slot(Account& a, const u256& key) { a.storage.at(a.storage.get(key)).warm_epoch = epoch; }

    // ------------------------------------------------------------ storage

    // The slot's value at the start of the transaction.
    [[gnu::always_inline]] const u256& original(Slot& s) const noexcept {
        if (s.orig_epoch != epoch) {
            s.original = s.value;
            s.orig_epoch = epoch;
        }
        return s.original;
    }

    [[gnu::always_inline]] void set_storage(Account& a, uint32_t idx, const u256& value) {
        Slot& s = a.storage.at(idx);
        (void)original(s);
        journal_.push({Kind::Storage, idx, &a, s.value});
        s.value = value;
    }

    u256 get_storage(const Address& addr, const u256& key) const noexcept {
        const Account* a = find(addr);
        if (a == nullptr) return {};
        const int64_t i = a->storage.find(key);
        return i < 0 ? u256{} : a->storage.slots()[static_cast<size_t>(i)].value;
    }

    [[gnu::always_inline]] u256 tload(Account& a, const u256& key) {
        const uint32_t idx = a.storage.lookup<false>(key);
        if (idx == SlotStore::missing) return {};
        const Slot& s = a.storage.at(idx);
        return s.transient_epoch == epoch ? s.transient : u256{};
    }

    [[gnu::always_inline]] void tstore(Account& a, const u256& key, const u256& value) {
        const uint32_t idx = a.storage.get(key);
        Slot& s = a.storage.at(idx);
        const u256 prev = s.transient_epoch == epoch ? s.transient : u256{};
        journal_.push({Kind::Transient, idx, &a, prev});
        s.transient = value;
        s.transient_epoch = epoch;
    }

    // ------------------------------------------------------------ account mutation

    // EIP-161 touch: brings the account into existence and marks it for empty-account cleanup.
    void touch(Account& a) {
        if (!a.exists) {
            journal_.push({Kind::Exists, 0, &a, {}});
            a.exists = true;
        }
        if (a.touched_epoch != epoch) {
            journal_.push({Kind::Touched, 0, &a, {}});
            a.touched_epoch = epoch;
            touched_.push_back(&a);
        }
    }

    void set_balance(Account& a, const u256& v) {
        journal_.push({Kind::Balance, 0, &a, a.balance});
        a.balance = v;
    }
    void add_balance(Account& a, const u256& v) {
        touch(a);
        if (!v.is_zero()) set_balance(a, add(a.balance, v));
    }
    void sub_balance(Account& a, const u256& v) {
        if (!v.is_zero()) set_balance(a, sub(a.balance, v));
    }
    void set_nonce(Account& a, uint64_t n) {
        journal_.push({Kind::Nonce, 0, &a, u256{a.nonce}});
        a.nonce = n;
    }
    void set_code(Account& a, CodeRef code) {
        code_keepalive_.push_back(a.code);
        journal_.push({Kind::Code, static_cast<uint32_t>(code_keepalive_.size() - 1), &a, {}});
        a.code = std::move(code);
    }
    void mark_created(Account& a) {
        if (a.created_epoch == epoch) return;
        journal_.push({Kind::Created, 0, &a, {}});
        a.created_epoch = epoch;
    }
    bool created_in_tx(const Account& a) const noexcept { return a.created_epoch == epoch; }

    // Schedules the account for destruction at the end of the transaction.
    // Returns true the first time in this transaction.
    bool mark_destructed(Account& a) {
        if (a.destructed_epoch == epoch) return false;
        journal_.push({Kind::Destructed, 0, &a, {}});
        a.destructed_epoch = epoch;
        destructed_.push_back(&a);
        return true;
    }

    // Removes the account from the state (undoable).
    void destroy(Account& a);

    // End-of-transaction cleanup: destroys self-destructed accounts and, from Spurious
    // Dragon, touched empty accounts.
    void finalize_transaction(Fork fork);

    // ------------------------------------------------------------ logs

    void add_log(const Address& addr, std::span<const u256> stack_topics, const uint8_t* data, size_t size);

    // ------------------------------------------------------------ setup helpers (not journaled)

    Account& create_genesis_account(const Address& addr, uint64_t nonce, const u256& balance, ByteView code) {
        Account& a = get(addr);
        a.exists = true;
        a.nonce = nonce;
        a.balance = balance;
        a.code = code.empty() ? CodeRef{} : CodeRef::make(code.data(), code.size());
        return a;
    }
    void set_genesis_storage(Account& a, const u256& key, const u256& value) {
        a.storage.at(a.storage.get(key)).value = value;
    }

private:
    enum class Kind : uint8_t {
        Storage,
        Transient,
        WarmSlot,
        WarmAccount,
        Balance,
        Nonce,
        Code,
        Exists,
        Touched,
        Created,
        Destructed,
        Destroyed,
    };

    struct JournalEntry {
        Kind kind;
        uint32_t idx;
        Account* acct;
        u256 prev;
    };

    struct Grave {
        uint64_t nonce;
        u256 balance;
        CodeRef code;
        SlotStore storage;
    };

    [[gnu::noinline]] Account& insert(const Address& a);

    void reset_epochs() noexcept;
    size_t log_start_ = 0;
    std::string log_payload_; // concatenated RLP entries, without the outer list prefix
    std::vector<Account*> table_;
    std::deque<Account> pool_;
    // The UndoLog: an append-only array whose push is a bounds check and a store.
    class Journal {
    public:
        Journal() = default;
        Journal(const Journal&) = delete;
        Journal& operator=(const Journal&) = delete;
        ~Journal() { std::free(data_); }
        [[gnu::always_inline]] void push(const JournalEntry& e) {
            if (size_ == cap_) [[unlikely]] grow();
            data_[size_++] = e;
        }
        size_t size() const noexcept { return size_; }
        bool empty() const noexcept { return size_ == 0; }
        JournalEntry& back() noexcept { return data_[size_ - 1]; }
        void pop_back() noexcept { --size_; }
        void clear() noexcept { size_ = 0; }

    private:
        [[gnu::noinline]] void grow() {
            const size_t next = cap_ == 0 ? 256 : cap_ * 2;
            data_ = allocation::grow(data_, next);
            cap_ = next;
        }
        JournalEntry* data_ = nullptr;
        size_t size_ = 0;
        size_t cap_ = 0;
    };
    Journal journal_;
    std::vector<Grave> graveyard_;
    std::vector<CodeRef> code_keepalive_;
    std::vector<Account*> touched_;
    std::vector<Account*> destructed_;
};

} // namespace guillotine
