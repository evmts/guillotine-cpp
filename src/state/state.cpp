#include "state/state.hpp"

#include <stdexcept>

#include "trie/rlp.hpp"

namespace guillotine {

Account& State::insert(const Address& a) {
    if ((pool_.size() + 1) * 2 > table_.size()) {
        std::vector<Account*> bigger(table_.size() * 2, nullptr);
        const uint64_t mask = bigger.size() - 1;
        for (Account* p : table_) {
            if (p == nullptr) continue;
            uint64_t i = p->addr.hash() & mask;
            while (bigger[i] != nullptr) i = (i + 1) & mask;
            bigger[i] = p;
        }
        table_.swap(bigger);
    }
    pool_.emplace_back();
    Account& acct = pool_.back();
    acct.addr = a;
    const uint64_t mask = table_.size() - 1;
    uint64_t i = a.hash() & mask;
    while (table_[i] != nullptr) i = (i + 1) & mask;
    table_[i] = &acct;
    return acct;
}

void State::reset_epochs() noexcept {
    for (auto& a : pool_) {
        a.warm_epoch = a.created_epoch = a.touched_epoch = a.destructed_epoch = 0;
        a.storage.reset_epochs();
    }
    for (auto& g : graveyard_) g.storage.reset_epochs();
    epoch = 1;
}

void State::commit_all() noexcept {
    journal_.clear();
    graveyard_.clear();
    code_keepalive_.clear();
    touched_.clear();
    destructed_.clear();
    log_payload_.erase(0, log_start_);
    log_start_ = 0;
    for (auto& a : pool_) a.storage.compact();
    if (!std::erase_if(pool_, [](const Account& a) { return !a.exists; })) return;
    std::fill(table_.begin(), table_.end(), nullptr);
    const size_t mask = table_.size() - 1;
    for (auto& a : pool_) {
        size_t i = a.addr.hash() & mask;
        while (table_[i]) i = (i + 1) & mask;
        table_[i] = &a;
    }
}

void State::revert(const Checkpoint& cp) noexcept {
    // RIPEMD-160 precompile address: a touch of it survives a revert (the consensus quirk
    // inherited from the Spurious Dragon mainnet incident).
    static const Address ripemd = [] {
        Address a;
        a.b[19] = 3;
        return a;
    }();

    while (journal_.size() > cp.journal_size) {
        JournalEntry& e = journal_.back();
        Account& a = *e.acct;
        switch (e.kind) {
        case Kind::Storage: a.storage.at(e.idx).value = e.prev; break;
        case Kind::Transient: a.storage.at(e.idx).transient = e.prev; break;
        case Kind::WarmSlot: a.storage.at(e.idx).warm_epoch = 0; break;
        case Kind::WarmAccount: a.warm_epoch = 0; break;
        case Kind::Balance: a.balance = e.prev; break;
        case Kind::Nonce: a.nonce = e.prev.w[0]; break;
        case Kind::Code: a.code = code_keepalive_[e.idx]; break;
        case Kind::Exists: a.exists = false; break;
        case Kind::Touched:
            if (!(a.addr == ripemd)) a.touched_epoch = 0;
            break;
        case Kind::Created: a.created_epoch = 0; break;
        case Kind::Destructed: a.destructed_epoch = 0; break;
        case Kind::Destroyed: {
            Grave& g = graveyard_[e.idx];
            a.exists = true;
            a.nonce = g.nonce;
            a.balance = g.balance;
            a.code = std::move(g.code);
            a.storage.swap(g.storage);
            break;
        }
        }
        journal_.pop_back();
    }
    if (journal_.empty()) {
        graveyard_.clear();
        code_keepalive_.clear();
    }
    log_count = cp.log_count;
    log_start_ = cp.log_start;
    log_payload_.resize(cp.log_payload_size);
    refund = cp.refund;
}

void State::add_log(const Address& addr, std::span<const u256> stack_topics, const uint8_t* data, size_t size) {
    const size_t topics_size = 33 * stack_topics.size();
    const size_t data_prefix = size == 1 && data[0] < 0x80 ? 0 : rlp::prefix_size(size);
    const size_t body_prefix = 21 + rlp::prefix_size(topics_size) + topics_size + data_prefix;
    const size_t old_size = log_payload_.size();
    if (size > log_payload_.max_size() - body_prefix) throw std::length_error("log too large");
    const size_t body_size = body_prefix + size;
    const size_t entry_size = rlp::prefix_size(body_size) + body_size;
    if (entry_size > log_payload_.max_size() - old_size) throw std::length_error("log buffer too large");
    const size_t new_size = old_size + entry_size;
    log_payload_.resize_and_overwrite(new_size, [&](char* buffer, size_t) noexcept {
        auto* out = reinterpret_cast<uint8_t*>(buffer) + old_size;
        out = rlp::write_length(out, body_size, 0xc0);
        *out++ = 0x94;
        std::memcpy(out, addr.b, sizeof(addr.b));
        out = rlp::write_length(out + sizeof(addr.b), topics_size, 0xc0);
        for (auto topic = stack_topics.rbegin(); topic != stack_topics.rend(); ++topic) {
            *out++ = 0xa0;
            topic->to_be(out);
            out += 32;
        }
        if (data_prefix) out = rlp::write_length(out, size, 0x80);
        if (size) std::memcpy(out, data, size);
        return new_size;
    });
    ++log_count;
}

void State::destroy(Account& a) {
    graveyard_.emplace_back();
    journal_.push({Kind::Destroyed, static_cast<uint32_t>(graveyard_.size() - 1), &a, {}});
    Grave& g = graveyard_.back();
    g.nonce = a.nonce;
    g.balance = a.balance;
    g.code = std::move(a.code);
    g.storage.swap(a.storage);
    a.exists = false;
    a.nonce = 0;
    a.balance = {};
    a.code = CodeRef{};
}

void State::finalize_transaction(Fork fork) {
    for (Account* a : destructed_) {
        if (a->destructed_epoch == epoch && a->exists) destroy(*a);
    }
    if (fork >= Fork::SpuriousDragon) {
        for (Account* a : touched_) {
            if (a->touched_epoch == epoch && a->exists && a->is_empty()) destroy(*a);
        }
    }
}

} // namespace guillotine
