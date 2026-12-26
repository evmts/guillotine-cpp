// Workload decoding and the transaction boundary shared by the timed and traced engines.
#pragma once
#include <yyjson.h>
#include "evm/evm.hpp"
#include "tools/bench_trace.hpp"
#include "tools/input.hpp"

namespace guillotine::bench {

using input::address;
using input::array;
using input::bytes;
using input::invalid;
using input::number;
using input::str;
using input::word;

inline bool parse_fork(std::string_view s, Fork& out) {
    static const struct {
        const char* name;
        Fork fork;
    } names[] = {
        {"FRONTIER", Fork::Frontier},   {"HOMESTEAD", Fork::Homestead}, {"TANGERINE", Fork::TangerineWhistle},
        {"SPURIOUS_DRAGON", Fork::SpuriousDragon}, {"BYZANTIUM", Fork::Byzantium},
        {"CONSTANTINOPLE", Fork::Constantinople},  {"PETERSBURG", Fork::Petersburg}, {"ISTANBUL", Fork::Istanbul},
        {"BERLIN", Fork::Berlin},       {"LONDON", Fork::London},       {"MERGE", Fork::Paris},
        {"PARIS", Fork::Paris},         {"SHANGHAI", Fork::Shanghai},   {"CANCUN", Fork::Cancun},
        {"PRAGUE", Fork::Prague},       {"OSAKA", Fork::Osaka},
    };
    for (const auto& n : names) {
        if (s == n.name) {
            out = n.fork;
            return true;
        }
    }
    return false;
}

struct Workload {
    State st;
    BlockContext block;
    Transaction tx;

    const bool fusion;
    const bool tier1;

    Workload(yyjson_val* root, const std::string& engine)
        : fusion(engine != "guillotine-cpp-nofusion"), tier1(engine != "guillotine-cpp-tier0") {
        // ---- state
        yyjson_val* accounts = array(yyjson_obj_get(root, "accounts"), "accounts");
        for (size_t i = 0, n = yyjson_arr_size(accounts); i < n; ++i) {
            yyjson_val* acc = yyjson_arr_get(accounts, i);
            Bytes code;
            if (auto* v = yyjson_obj_get(acc, "code")) code = bytes(v, "account.code");
            uint64_t nonce = 0;
            u256 balance;
            if (auto* v = yyjson_obj_get(acc, "nonce")) nonce = number(v, "account.nonce");
            if (auto* v = yyjson_obj_get(acc, "balance")) balance = word(v, "account.balance");
            Account& a = st.create_genesis_account(address(yyjson_obj_get(acc, "address"), "account.address"),
                                                   nonce, balance, code);
            yyjson_val* storage = yyjson_obj_get(acc, "storage");
            if (storage) array(storage, "account.storage");
            for (size_t k = 0, kn = yyjson_arr_size(storage); k < kn; ++k) {
                yyjson_val* kv = yyjson_arr_get(storage, k);
                if (yyjson_arr_size(kv) != 2) invalid("storage", "expected key and value");
                st.set_genesis_storage(a, word(yyjson_arr_get(kv, 0), "storage key"),
                                       word(yyjson_arr_get(kv, 1), "storage value"));
            }
        }

        // ---- block and transaction
        yyjson_val* blk = yyjson_obj_get(root, "block");
        if (auto* v = yyjson_obj_get(blk, "number")) block.number = number(v, "block.number");
        if (auto* v = yyjson_obj_get(blk, "timestamp")) block.timestamp = number(v, "block.timestamp");
        if (auto* v = yyjson_obj_get(blk, "coinbase")) block.coinbase = address(v, "block.coinbase");
        if (auto* v = yyjson_obj_get(blk, "basefee")) block.base_fee = word(v, "block.basefee");
        if (auto* v = yyjson_obj_get(blk, "prevrandao")) block.prevrandao = word(v, "block.prevrandao");
        block.gas_limit = number(yyjson_obj_get(blk, "gas_limit"), "block.gas_limit");
        const auto chain = yyjson_obj_get(blk, "chain_id");
        block.chain_id = chain ? word(chain, "block.chain_id") : u256{};
        block.blob_base_fee = u256{1};

        yyjson_val* txj = yyjson_obj_get(root, "tx");
        tx.sender = address(yyjson_obj_get(txj, "caller"), "tx.caller");
        auto* destination = yyjson_obj_get(txj, "to");
        if (!yyjson_is_null(destination) && !strip_0x(str(destination, "tx.to")).empty())
            tx.to = address(destination, "tx.to");
        if (auto* v = yyjson_obj_get(txj, "value")) tx.value = word(v, "tx.value");
        if (auto* v = yyjson_obj_get(txj, "input")) tx.data = bytes(v, "tx.input");
        tx.gas_limit = number(yyjson_obj_get(txj, "gas_limit"), "tx.gas_limit");
        if (auto* v = yyjson_obj_get(txj, "gas_price")) tx.gas_price = word(v, "tx.gas_price");
        tx.nonce = st.get(tx.sender).nonce;
        yyjson_val* access = yyjson_obj_get(txj, "access_list");
        if (access) array(access, "access_list");
        for (size_t i = 0, n = yyjson_arr_size(access); i < n; ++i) {
            yyjson_val* e = yyjson_arr_get(access, i);
            AccessListEntry entry;
            entry.address = address(yyjson_obj_get(e, "address"), "access_list.address");
            yyjson_val* keys = array(yyjson_obj_get(e, "storage_keys"), "storage_keys");
            for (size_t k = 0, kn = yyjson_arr_size(keys); k < kn; ++k) entry.keys.push_back(word(yyjson_arr_get(keys, k), "storage key"));
            tx.access_list.push_back(std::move(entry));
        }
        if (!tx.access_list.empty()) tx.type = TxType::AccessList;
    }

    void configure(Evm& evm) const {
        evm.block = block;
        evm.enable_fusion = fusion;
        evm.enable_tier1 = tier1;
    }

    bench_cli::Outcome execute(Evm& evm) const {
        const Checkpoint cp = evm.state.checkpoint();
        const TxResult r = evm.transact(tx);
        bench_cli::Outcome o{r.error == TxError::None && r.status == Status::Success, r.gas_used, {}, {}};
        if (r.error != TxError::None) o.reason = std::string("invalid transaction: ") + tx_error_name(r.error);
        else if (r.status != Status::Success) o.reason = std::string("execution failed: ") + status_name(r.status);
        if (r.output_size != 0) o.output.assign(r.output, r.output + r.output_size);
        evm.state.revert(cp);
        return o;
    }

    // Preserve decoded genesis independently of any mutations made by preflight.
    void seed(State& dst) const {
        for (const Account& a : st.accounts()) {
            if (!a.exists) continue;
            const Code* code = a.code.get();
            const ByteView bytes = code ? ByteView(code->bytes, code->size) : ByteView{};
            Account& copy = dst.create_genesis_account(a.addr, a.nonce, a.balance, bytes);
            copy.storage = a.storage;
        }
    }
};

} // namespace guillotine::bench
