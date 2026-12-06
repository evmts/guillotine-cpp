// World state for one execution context: accounts, the per-account SlotStore, the
// UndoLog (journal) with checkpoint/revert, and EIP-2929 access tracking.
//
// Warmth, original values, transient storage, and per-transaction marks are stamped with
// a transaction epoch, so starting a transaction clears them all by bumping one counter.
#pragma once
#include <cstdint>
#include <deque>
#include <memory>
#include <vector>

#include "base/fork.hpp"
#include "base/types.hpp"
#include "state/code.hpp"

namespace guillotine {

struct Slot {
    u256 key;
    u256 value;
    u256 original;       // value at the start of the transaction; valid when orig_epoch == epoch
    uint32_t warm_epoch; // accessed in the transaction when == epoch
    uint32_t orig_epoch;
};

// Open-addressing slot table. Slots live in a dense vector; indexes stay valid as it grows.
class SlotStore {
public:
    static uint64_t hash(const u256& k) noexcept {
        uint64_t h = k.w[0] * 0x9E3779B97F4A7C15ULL;
        h ^= (k.w[1] + 0x7F4A7C159E3779B9ULL) * 0xC2B2AE3D27D4EB4FULL;
        h ^= (k.w[2] + 0x165667B19E3779F9ULL) * 0xD6E8FEB86659FD93ULL;
        h ^= (k.w[3] + 0x27D4EB2F165667C5ULL) * 0xFF51AFD7ED558CCDULL;
        return h ^ (h >> 29);
    }

    // Index of the slot for `key`, or -1.
    [[gnu::always_inline]] int64_t find(const u256& key) const noexcept {
        if (slots_.empty()) return -1;
        const uint64_t mask = index_.size() - 1;
        for (uint64_t i = hash(key) & mask;; i = (i + 1) & mask) {
            const uint32_t e = index_[i];
            if (e == 0) return -1;
            if (slots_[e - 1].key == key) return e - 1;
        }
    }

    // Index of the slot for `key`, inserting a zero slot when absent.
    [[gnu::always_inline]] uint32_t get(const u256& key) {
        if (!index_.empty()) [[likely]] {
            const uint64_t mask = index_.size() - 1;
            for (uint64_t i = hash(key) & mask;; i = (i + 1) & mask) {
                const uint32_t e = index_[i];
                if (e == 0) break;
                if (slots_[e - 1].key == key) return e - 1;
            }
        }
        return insert(key);
    }

    Slot& at(uint32_t i) noexcept { return slots_[i]; }
    const std::vector<Slot>& slots() const noexcept { return slots_; }
    bool has_nonzero() const noexcept {
        for (const auto& s : slots_)
            if (!s.value.is_zero()) return true;
        return false;
    }
    void clear() noexcept {
        slots_.clear();
        index_.clear();
    }
    void swap(SlotStore& o) noexcept {
        slots_.swap(o.slots_);
        index_.swap(o.index_);
    }

private:
    [[gnu::noinline]] uint32_t insert(const u256& key) {
        if ((slots_.size() + 1) * 2 > index_.size()) grow();
        slots_.push_back(Slot{key, {}, {}, 0, 0});
        const uint32_t id = static_cast<uint32_t>(slots_.size());
        place(key, id);
        return id - 1;
    }
    void place(const u256& key, uint32_t id) noexcept {
        const uint64_t mask = index_.size() - 1;
        uint64_t i = hash(key) & mask;
        while (index_[i] != 0) i = (i + 1) & mask;
        index_[i] = id;
    }
    void grow() {
        const size_t n = index_.empty() ? 16 : index_.size() * 2;
        index_.assign(n, 0);
        for (uint32_t i = 0; i < slots_.size(); ++i) place(slots_[i].key, i + 1);
    }

    std::vector<Slot> slots_;
    std::vector<uint32_t> index_;
};

struct Account {
    Address addr;
    bool exists = false; // present in the state trie
    uint64_t nonce = 0;
    u256 balance;
    CodeRef code; // null when the account has no code
    uint32_t warm_epoch = 0;
    uint32_t created_epoch = 0;    // created by CREATE/CREATE2/creation tx in this transaction
    uint32_t destructed_epoch = 0; // scheduled for destruction in this transaction
    uint32_t touched_epoch = 0;    // EIP-161 touched in this transaction
    SlotStore storage;
    SlotStore transient; // EIP-1153; a slot is live when its orig_epoch == epoch

    bool has_code() const noexcept { return code.size() != 0; }
    // EIP-161 emptiness.
    bool is_empty() const noexcept { return nonce == 0 && balance.is_zero() && !has_code(); }
    Hash256 code_hash() const noexcept { return has_code() ? code->hash() : empty_code_hash(); }
};

struct LogEntry {
    Address address;
    uint8_t topic_count;
    Hash256 topics[4];
    uint32_t data_offset; // into State::log_data
    uint32_t data_size;
};

struct Checkpoint {
    uint32_t journal_size;
    uint32_t log_count;
    uint32_t log_data_size;
    int64_t refund;
};

class State {
public:
    State() { table_.assign(64, nullptr); }
    State(const State&) = delete;
    State& operator=(const State&) = delete;

    Fork fork = Fork::Osaka;
    uint32_t epoch = 1;
    int64_t refund = 0;
    std::vector<LogEntry> logs;
    Bytes log_data;
    // Records of the precompile addresses active at `fork`, warmed at the start of every
    // transaction (EIP-2929). Filled once by the first Evm bound to this state.
    std::vector<Account*> precompile_accounts;
    bool precompile_accounts_ready = false;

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
        ++epoch;
        refund = 0;
        logs.clear();
        log_data.clear();
        touched_.clear();
        destructed_.clear();
    }

    // Drops undo information: the changes so far become permanent.
    void commit_all() noexcept {
        journal_.clear();
        graveyard_.clear();
        code_keepalive_.clear();
    }

    Checkpoint checkpoint() const noexcept {
        return {static_cast<uint32_t>(journal_.size()), static_cast<uint32_t>(logs.size()),
                static_cast<uint32_t>(log_data.size()), refund};
    }

    void revert(const Checkpoint& cp) noexcept;

    // ------------------------------------------------------------ EIP-2929 access tracking

    [[gnu::always_inline]] bool is_warm(const Account& a) const noexcept { return a.warm_epoch == epoch; }

    // Marks the account accessed. Returns true when it was cold.
    [[gnu::always_inline]] bool warm_account(Account& a) {
        if (a.warm_epoch == epoch) [[likely]] return false;
        a.warm_epoch = epoch;
        journal_.push_back({Kind::WarmAccount, 0, &a, {}});
        return true;
    }

    // Marks the slot accessed. Returns true when it was cold.
    [[gnu::always_inline]] bool warm_slot(Account& a, uint32_t idx) {
        Slot& s = a.storage.at(idx);
        if (s.warm_epoch == epoch) [[likely]] return false;
        s.warm_epoch = epoch;
        journal_.push_back({Kind::WarmSlot, idx, &a, {}});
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
        journal_.push_back({Kind::Storage, idx, &a, s.value});
        s.value = value;
    }

    u256 get_storage(const Address& addr, const u256& key) const noexcept {
        const Account* a = find(addr);
        if (a == nullptr) return {};
        const int64_t i = a->storage.find(key);
        return i < 0 ? u256{} : a->storage.slots()[static_cast<size_t>(i)].value;
    }

    [[gnu::always_inline]] u256 tload(Account& a, const u256& key) const noexcept {
        const int64_t i = a.transient.find(key);
        if (i < 0) return {};
        const Slot& s = a.transient.slots()[static_cast<size_t>(i)];
        return s.orig_epoch == epoch ? s.value : u256{};
    }

    [[gnu::always_inline]] void tstore(Account& a, const u256& key, const u256& value) {
        const uint32_t idx = a.transient.get(key);
        Slot& s = a.transient.at(idx);
        const u256 prev = s.orig_epoch == epoch ? s.value : u256{};
        journal_.push_back({Kind::Transient, idx, &a, prev});
        s.value = value;
        s.orig_epoch = epoch;
    }

    // ------------------------------------------------------------ account mutation

    // EIP-161 touch: brings the account into existence and marks it for empty-account cleanup.
    void touch(Account& a) {
        if (!a.exists) {
            journal_.push_back({Kind::Exists, 0, &a, {}});
            a.exists = true;
        }
        if (a.touched_epoch != epoch) {
            journal_.push_back({Kind::Touched, 0, &a, {}});
            a.touched_epoch = epoch;
            touched_.push_back(&a);
        }
    }

    void set_balance(Account& a, const u256& v) {
        journal_.push_back({Kind::Balance, 0, &a, a.balance});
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
        journal_.push_back({Kind::Nonce, 0, &a, u256{a.nonce}});
        a.nonce = n;
    }
    void set_code(Account& a, CodeRef code) {
        code_keepalive_.push_back(a.code);
        journal_.push_back({Kind::Code, static_cast<uint32_t>(code_keepalive_.size() - 1), &a, {}});
        a.code = std::move(code);
    }
    void mark_created(Account& a) {
        journal_.push_back({Kind::Created, a.created_epoch, &a, {}});
        a.created_epoch = epoch;
    }
    bool created_in_tx(const Account& a) const noexcept { return a.created_epoch == epoch; }

    // Schedules the account for destruction at the end of the transaction.
    // Returns true the first time in this transaction.
    bool mark_destructed(Account& a) {
        if (a.destructed_epoch == epoch) return false;
        journal_.push_back({Kind::Destructed, 0, &a, {}});
        a.destructed_epoch = epoch;
        destructed_.push_back(&a);
        return true;
    }

    // Removes the account from the state (undoable).
    void destroy(Account& a);

    // End-of-transaction cleanup: destroys self-destructed accounts and, from Spurious
    // Dragon, touched empty accounts.
    void finalize_transaction();

    // ------------------------------------------------------------ logs

    void add_log(const Address& addr, const u256* topics, unsigned topic_count, const uint8_t* data, size_t size) {
        LogEntry e;
        e.address = addr;
        e.topic_count = static_cast<uint8_t>(topic_count);
        for (unsigned i = 0; i < topic_count; ++i) topics[i].to_be(e.topics[i].b);
        e.data_offset = static_cast<uint32_t>(log_data.size());
        e.data_size = static_cast<uint32_t>(size);
        if (size != 0) log_data.insert(log_data.end(), data, data + size);
        logs.push_back(e);
    }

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

    std::vector<Account*> table_;
    std::deque<Account> pool_;
    std::vector<JournalEntry> journal_;
    std::vector<Grave> graveyard_;
    std::vector<CodeRef> code_keepalive_;
    std::vector<Account*> touched_;
    std::vector<Account*> destructed_;
};

} // namespace guillotine
