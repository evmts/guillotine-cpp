// Workload decoding and the transaction boundary shared by the timed and traced engines.
#pragma once
#include <yyjson.h>
#include "evm/evm.hpp"
#include "tools/bench_trace.hpp"

namespace guillotine::bench {

inline std::string_view str(yyjson_val* v) {
    if (v == nullptr || !yyjson_is_str(v)) return {};
    return {yyjson_get_str(v), yyjson_get_len(v)};
}

inline u256 word(yyjson_val* v) {
    u256 out;
    if (v == nullptr) return out;
    if (yyjson_is_str(v)) {
        parse_hex_u256(str(v), out);
        return out;
    }
    return u256{yyjson_get_uint(v)};
}

inline Address address(yyjson_val* v) {
    Address a;
    parse_hex_address(str(v), a);
    return a;
}

inline Bytes bytes(yyjson_val* v) {
    Bytes b;
    parse_hex(str(v), b);
    return b;
}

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
        yyjson_val* accounts = yyjson_obj_get(root, "accounts");
        for (size_t i = 0, n = yyjson_arr_size(accounts); i < n; ++i) {
            yyjson_val* acc = yyjson_arr_get(accounts, i);
            const Bytes code = bytes(yyjson_obj_get(acc, "code"));
            Account& a = st.create_genesis_account(address(yyjson_obj_get(acc, "address")),
                                                   word(yyjson_obj_get(acc, "nonce")).w[0],
                                                   word(yyjson_obj_get(acc, "balance")), code);
            yyjson_val* storage = yyjson_obj_get(acc, "storage");
            for (size_t k = 0, kn = yyjson_arr_size(storage); k < kn; ++k) {
                yyjson_val* kv = yyjson_arr_get(storage, k);
                st.set_genesis_storage(a, word(yyjson_arr_get(kv, 0)), word(yyjson_arr_get(kv, 1)));
            }
        }

        // ---- block and transaction
        yyjson_val* blk = yyjson_obj_get(root, "block");
        block.number = word(yyjson_obj_get(blk, "number")).w[0];
        block.timestamp = word(yyjson_obj_get(blk, "timestamp")).w[0];
        block.coinbase = address(yyjson_obj_get(blk, "coinbase"));
        block.base_fee = word(yyjson_obj_get(blk, "basefee"));
        block.prevrandao = word(yyjson_obj_get(blk, "prevrandao"));
        block.gas_limit = word(yyjson_obj_get(blk, "gas_limit")).w[0];
        block.chain_id = word(yyjson_obj_get(blk, "chain_id"));
        block.blob_base_fee = u256{1};

        yyjson_val* txj = yyjson_obj_get(root, "tx");
        tx.sender = address(yyjson_obj_get(txj, "caller"));
        const std::string_view to = str(yyjson_obj_get(txj, "to"));
        if (!to.empty() && to != "0x") tx.to = address(yyjson_obj_get(txj, "to"));
        tx.value = word(yyjson_obj_get(txj, "value"));
        tx.data = bytes(yyjson_obj_get(txj, "input"));
        tx.gas_limit = word(yyjson_obj_get(txj, "gas_limit")).w[0];
        tx.gas_price = word(yyjson_obj_get(txj, "gas_price"));
        tx.nonce = st.get(tx.sender).nonce;
        yyjson_val* access = yyjson_obj_get(txj, "access_list");
        for (size_t i = 0, n = yyjson_arr_size(access); i < n; ++i) {
            yyjson_val* e = yyjson_arr_get(access, i);
            AccessListEntry entry;
            entry.address = address(yyjson_obj_get(e, "address"));
            yyjson_val* keys = yyjson_obj_get(e, "storage_keys");
            for (size_t k = 0, kn = yyjson_arr_size(keys); k < kn; ++k) entry.keys.push_back(word(yyjson_arr_get(keys, k)));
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
