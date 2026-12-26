// guillotine-cpp-eest: parallel runner for Ethereum Execution Spec Tests state-test fixtures.
//
// For every (test, fork, post-case) it builds the pre-state, executes the transaction, and
// checks the post-state Merkle-Patricia root, the logs hash, and whether the transaction
// was rejected with an exception allowed by the fixture.
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <pthread.h>
#include <yyjson.h>

#include "base/fork.hpp"
#include "base/types.hpp"
#include "evm/evm.hpp"
#include "precompiles/precompiles.hpp"
#include "state/state.hpp"
#include "trie/mpt.hpp"
#include "trie/rlp.hpp"
#include "tools/blob_fee.hpp"
#include "tools/input.hpp"

using namespace guillotine;

namespace {

struct Options {
    std::string dir;
    std::string filter;
    std::string fork_filter;
    int threads = 4;
    int max_failures = 40;
    bool dump = false;
    bool tier0_only = false;
    bool tier1_eager = false;
    bool no_fusion = false;
};

Options g_opts;
std::atomic<uint64_t> g_passed{0}, g_failed{0};
std::atomic<int> g_printed{0};
std::mutex g_print_mutex;

std::optional<Fork> parse_fork(std::string_view s) {
    if (s == "Frontier") return Fork::Frontier;
    if (s == "Homestead") return Fork::Homestead;
    if (s == "TangerineWhistle" || s == "EIP150") return Fork::TangerineWhistle;
    if (s == "SpuriousDragon" || s == "EIP158") return Fork::SpuriousDragon;
    if (s == "Byzantium") return Fork::Byzantium;
    if (s == "Constantinople") return Fork::Constantinople;
    if (s == "ConstantinopleFix" || s == "Petersburg") return Fork::Petersburg;
    if (s == "Istanbul") return Fork::Istanbul;
    if (s == "Berlin") return Fork::Berlin;
    if (s == "London") return Fork::London;
    if (s == "Paris" || s == "Merge") return Fork::Paris;
    if (s == "Shanghai") return Fork::Shanghai;
    if (s == "Cancun") return Fork::Cancun;
    if (s == "Prague") return Fork::Prague;
    if (s == "Osaka") return Fork::Osaka;
    return std::nullopt;
}

using namespace guillotine::input;

// ------------------------------------------------------------------ txbytes signature checks

struct RlpItem {
    bool is_list = false;
    const uint8_t* data = nullptr; // payload
    size_t len = 0;
    const uint8_t* raw = nullptr; // full encoding, header included
    size_t raw_len = 0;
};

bool rlp_next(const uint8_t*& p, const uint8_t* end, RlpItem& out) {
    if (p >= end) return false;
    const uint8_t b = *p;
    size_t header = 1, len = 0;
    if (b < 0x80) {
        out = {false, p, 1, p, 1};
        ++p;
        return true;
    }
    const bool is_list = b >= 0xc0;
    const uint8_t base = is_list ? 0xc0 : 0x80;
    if (b - base < 56) {
        len = b - base;
    } else {
        const size_t n = b - base - 55;
        if (n > sizeof(size_t) || static_cast<size_t>(end - p) < 1 + n || p[1] == 0) return false;
        for (size_t i = 0; i < n; ++i) len = (len << 8) | p[1 + i];
        if (len < 56) return false;
        header = 1 + n;
    }
    if (len > static_cast<size_t>(end - p) - header) return false;
    if (!is_list && len == 1 && p[header] < 0x80) return false;
    out = {is_list, p + header, len, p, header + len};
    p += header + len;
    return true;
}

bool rlp_uint(const RlpItem& it, u256& out) {
    if (it.is_list || it.len > 32 || (it.len && it.data[0] == 0)) return false;
    out = u256::from_be_partial(it.data, it.len);
    return true;
}

const u256 kSecpN{0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL};
const u256 kSecpHalfN{0xDFE92F46681B20A0ULL, 0x5D576E7357A4501DULL, 0xFFFFFFFFFFFFFFFFULL, 0x7FFFFFFFFFFFFFFFULL};

// Re-encode all selected fields, including nested lists. Byte equality checks
// both the values and canonical RLP, without maintaining a second tx decoder.
Bytes unsigned_fields(const Transaction& tx, const u256& chain_id) {
    Bytes out;
    if (tx.type != TxType::Legacy) rlp::encode_uint(out, chain_id);
    rlp::encode_uint(out, tx.nonce);
    if (tx.type >= TxType::DynamicFee) {
        rlp::encode_uint(out, tx.max_priority_fee);
        rlp::encode_uint(out, tx.max_fee);
    } else rlp::encode_uint(out, tx.gas_price);
    rlp::encode_uint(out, tx.gas_limit);
    if (tx.to) rlp::encode_bytes(out, tx.to->b, 20);
    else rlp::encode_bytes(out, ByteView{});
    rlp::encode_uint(out, tx.value);
    rlp::encode_bytes(out, tx.data);
    if (tx.type != TxType::Legacy) {
        Bytes entries;
        for (const auto& entry : tx.access_list) {
            Bytes fields, keys;
            rlp::encode_bytes(fields, entry.address.b, 20);
            for (const auto& key : entry.keys) rlp::encode_bytes(keys, Hash256::from_word(key).b, 32);
            rlp::encode_list(fields, keys);
            rlp::encode_list(entries, fields);
        }
        rlp::encode_list(out, entries);
    }
    if (tx.type == TxType::Blob) {
        rlp::encode_uint(out, tx.max_fee_per_blob_gas);
        Bytes hashes;
        for (const auto& h : tx.blob_hashes) rlp::encode_bytes(hashes, h.b, 32);
        rlp::encode_list(out, hashes);
    }
    if (tx.type == TxType::SetCode) {
        Bytes list;
        for (const auto& auth : tx.authorizations) {
            Bytes fields;
            rlp::encode_uint(fields, auth.chain_id);
            rlp::encode_bytes(fields, auth.address.b, 20);
            rlp::encode_uint(fields, auth.nonce);
            rlp::encode_uint(fields, auth.y_parity);
            rlp::encode_uint(fields, auth.r);
            rlp::encode_uint(fields, auth.s);
            rlp::encode_list(list, fields);
        }
        rlp::encode_list(out, list);
    }
    return out;
}

TxError validate_txbytes(const Bytes& raw, Fork fork, const u256& chain_id, Transaction& tx, bool has_sender) {
    int type = 0;
    if (raw.empty()) invalid("txbytes", "empty envelope");
    const uint8_t* p = raw.data();
    const uint8_t* end = p + raw.size();
    if (*p < 0x80) {
        if (*p == 0 || *p > 4) invalid("txbytes", "unsupported type prefix");
        type = *p;
        ++p;
    }
    if (type != static_cast<int>(tx.type)) invalid("txbytes", "type differs from transaction");
    RlpItem list;
    if (!rlp_next(p, end, list) || !list.is_list || p != end) invalid("txbytes", "invalid RLP envelope");
    std::vector<RlpItem> items;
    const uint8_t* q = list.data;
    const uint8_t* qend = list.data + list.len;
    while (q < qend) {
        RlpItem it;
        if (!rlp_next(q, qend, it)) invalid("txbytes", "noncanonical RLP field");
        items.push_back(it);
    }
    size_t sig = 0;
    switch (type) {
    case 0: sig = 6; break;
    case 1: sig = 8; break;
    case 2: sig = 9; break;
    case 3: sig = 11; break;
    case 4: sig = 10; break;
    default: return TxError::TypeNotSupported;
    }
    if (items.size() != sig + 3) invalid("txbytes", "wrong field count");
    u256 cid;
    if (type && !rlp_uint(items[0], cid)) invalid("txbytes", "invalid chain id");
    Bytes payload = unsigned_fields(tx, cid);
    if (!std::equal(payload.begin(), payload.end(), list.data, items[sig].raw))
        invalid("txbytes", "signed fields differ from transaction or are noncanonical");
    u256 v, r, s;
    for (size_t i = sig; i < items.size(); ++i)
        if (items[i].is_list || (items[i].len && !items[i].data[0]))
            invalid("txbytes", "noncanonical signature integer");
    if (!rlp_uint(items[sig], v) || !rlp_uint(items[sig + 1], r) || !rlp_uint(items[sig + 2], s)) return TxError::InvalidSignature;
    if (r.is_zero() || s.is_zero() || !lt(r, kSecpN)) return TxError::InvalidSignature;
    if (fork >= Fork::Homestead ? gt(s, kSecpHalfN) : !lt(s, kSecpN)) return TxError::InvalidSignature;

    // The signed payload: the fields before the signature, plus (chain_id, 0, 0) under EIP-155.
    uint64_t parity;
    if (type == 0) {
        if (v == u256{27} || v == u256{28}) {
            parity = v.w[0] - 27;
        } else {
            if (fork < Fork::SpuriousDragon) return TxError::InvalidSignature;
            // EIP-155: v = 35 + 2 * chain_id + parity
            if (lt(v, u256{35})) return TxError::InvalidSignature;
            const u256 rest = sub(v, u256{35});
            const auto signed_id = shr_small(rest, 1);
            // Legacy transactions encode the signing chain only in v. The JSON
            // chainId can name the block chain even when v signs for another.
            if (tx.chain_id && *tx.chain_id != signed_id && *tx.chain_id != chain_id)
                invalid("txbytes", "chain id differs from transaction");
            if (signed_id != chain_id) return TxError::ChainIdMismatch;
            parity = rest.w[0] & 1;
            rlp::encode_uint(payload, chain_id);
            payload.push_back(0x80);
            payload.push_back(0x80);
        }
    } else {
        if (!v.fits_u64() || v.w[0] > 1) return TxError::InvalidSignature;
        if (tx.chain_id && *tx.chain_id != cid) invalid("txbytes", "chain id differs from transaction");
        if (cid != chain_id) return TxError::ChainIdMismatch;
        parity = v.w[0];
    }
    Bytes signing;
    if (type != 0) signing.push_back(static_cast<uint8_t>(type));
    rlp::encode_list(signing, payload);

    // The signature must recover to a public key.
    uint8_t input[128] = {};
    keccak256(signing.data(), signing.size(), input);
    input[63] = static_cast<uint8_t>(27 + parity);
    r.to_be(input + 64);
    s.to_be(input + 96);
    Address ecrecover;
    ecrecover.b[19] = 1;
    Bytes recovered;
    const auto pr = precompiles::execute(Fork::Frontier, ecrecover.b, ByteView(input, 128), 3000, recovered);
    if (!pr.ok || recovered.size() != 32) return TxError::InvalidSignature;
    Address sender;
    std::memcpy(sender.b, recovered.data() + 12, sizeof sender.b);
    if (has_sender && sender != tx.sender) invalid("txbytes", "recovered sender differs from transaction");
    tx.sender = sender;
    return TxError::None;
}

// ------------------------------------------------------------------ one fixture file

void report_failure(const std::string& text) {
    if (g_printed.fetch_add(1) >= g_opts.max_failures) return;
    std::lock_guard<std::mutex> lock(g_print_mutex);
    std::fputs(text.c_str(), stdout);
    std::fflush(stdout);
}

std::string dump_diff(const State& st, yyjson_val* expected) {
    std::string out;
    if (expected == nullptr || !yyjson_is_obj(expected)) return out;
    yyjson_obj_iter it;
    yyjson_obj_iter_init(expected, &it);
    yyjson_val* key;
    std::vector<Address> seen;
    char line[512];
    while ((key = yyjson_obj_iter_next(&it)) != nullptr) {
        yyjson_val* acc = yyjson_obj_iter_get_val(key);
        const Address a = address(key, "state account");
        seen.push_back(a);
        const Account* mine = st.find(a);
        const std::string name = to_hex(a.b, 20);
        if (mine == nullptr || !mine->exists) {
            out += "    missing account " + name + "\n";
            continue;
        }
        const u256 bal = word(yyjson_obj_get(acc, "balance"), "balance");
        if (!(bal == mine->balance)) {
            uint8_t e[32], g[32];
            bal.to_be(e);
            mine->balance.to_be(g);
            out += "    " + name + " balance expected=" + to_hex(e, 32) + " got=" + to_hex(g, 32) + "\n";
        }
        const u256 nonce = word(yyjson_obj_get(acc, "nonce"), "nonce");
        if (!(nonce == u256{mine->nonce})) {
            std::snprintf(line, sizeof line, "    %s nonce expected=%llu got=%llu\n", name.c_str(),
                          static_cast<unsigned long long>(nonce.w[0]), static_cast<unsigned long long>(mine->nonce));
            out += line;
        }
        const Bytes code = bytes(yyjson_obj_get(acc, "code"), "code");
        const bool same_code = code.size() == mine->code.size() &&
                               (code.empty() || std::memcmp(code.data(), mine->code->bytes, code.size()) == 0);
        if (!same_code) {
            std::snprintf(line, sizeof line, "    %s code differs (expected %zu bytes, got %u)\n", name.c_str(),
                          code.size(), mine->code.size());
            out += line;
        }
        yyjson_val* storage = yyjson_obj_get(acc, "storage");
        std::vector<u256> keys;
        if (storage != nullptr && yyjson_is_obj(storage)) {
            yyjson_obj_iter sit;
            yyjson_obj_iter_init(storage, &sit);
            yyjson_val* sk;
            while ((sk = yyjson_obj_iter_next(&sit)) != nullptr) {
                const u256 k = word(sk, "storage key");
                const u256 v = word(yyjson_obj_iter_get_val(sk), "storage value");
                keys.push_back(k);
                const u256 got = st.get_storage(a, k);
                if (!(got == v)) {
                    uint8_t kb[32], e[32], g[32];
                    k.to_be(kb);
                    v.to_be(e);
                    got.to_be(g);
                    out += "    " + name + " slot " + to_hex(kb, 32) + " expected=" + to_hex(e, 32) +
                           " got=" + to_hex(g, 32) + "\n";
                }
            }
        }
        for (const Slot& s : mine->storage.slots()) {
            if (s.value.is_zero()) continue;
            if (std::find(keys.begin(), keys.end(), s.key) != keys.end()) continue;
            uint8_t kb[32], g[32];
            s.key.to_be(kb);
            s.value.to_be(g);
            out += "    " + name + " unexpected slot " + to_hex(kb, 32) + " = " + to_hex(g, 32) + "\n";
        }
    }
    for (const Account& a : st.accounts()) {
        if (!a.exists) continue;
        if (std::find(seen.begin(), seen.end(), a.addr) != seen.end()) continue;
        out += "    unexpected account " + to_hex(a.addr.b, 20) + "\n";
    }
    return out;
}

// EEST can list several admissible errors separated by '|'.
bool exception_matches(std::string_view expected, TxError error, const Transaction& tx, const State& st, uint32_t blob_limit) {
    if (error == TxError::None) return expected.empty();
    std::string_view code;
    switch (error) {
    case TxError::None: return false;
    case TxError::InvalidSignature: code = "INVALID_SIGNATURE_VRS"; break;
    case TxError::ChainIdMismatch: code = "INVALID_CHAINID"; break;
    case TxError::IntrinsicGasTooLow: code = "INTRINSIC_GAS_TOO_LOW"; break;
    case TxError::FloorGasTooLow: code = "INTRINSIC_GAS_BELOW_FLOOR_GAS_COST"; break;
    case TxError::GasLimitExceedsCap: code = "GAS_LIMIT_EXCEEDS_MAXIMUM"; break;
    case TxError::GasLimitExceedsBlock: code = "GAS_ALLOWANCE_EXCEEDED"; break;
    case TxError::GasPriceOverflow: code = "GASLIMIT_PRICE_PRODUCT_OVERFLOW"; break;
    case TxError::InsufficientFunds: code = "INSUFFICIENT_ACCOUNT_FUNDS"; break;
    case TxError::FeeCapBelowBaseFee: code = "INSUFFICIENT_MAX_FEE_PER_GAS"; break;
    case TxError::TipAboveFeeCap: code = "PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS"; break;
    case TxError::SenderNotEoa: code = "SENDER_NOT_EOA"; break;
    case TxError::NonceMax: code = "NONCE_IS_MAX"; break;
    case TxError::NonceMismatch: {
        const Account* sender = st.find(tx.sender);
        code = tx.nonce < (sender ? sender->nonce : 0) ? "NONCE_MISMATCH_TOO_LOW" : "NONCE_MISMATCH_TOO_HIGH";
        break;
    }
    case TxError::InitcodeTooLarge: code = "INITCODE_SIZE_EXCEEDED"; break;
    case TxError::BlobCreate: code = "TYPE_3_TX_CONTRACT_CREATION"; break;
    case TxError::BlobEmpty: code = "TYPE_3_TX_ZERO_BLOBS"; break;
    case TxError::BlobTooMany: code = tx.blob_hashes.size() > blob_limit
        ? "TYPE_3_TX_MAX_BLOB_GAS_ALLOWANCE_EXCEEDED" : "TYPE_3_TX_BLOB_COUNT_EXCEEDED"; break;
    case TxError::BlobBadVersion: code = "TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH"; break;
    case TxError::BlobFeeCapTooLow: code = "INSUFFICIENT_MAX_FEE_PER_BLOB_GAS"; break;
    case TxError::SetCodeCreate: code = "TYPE_4_TX_CONTRACT_CREATION"; break;
    case TxError::SetCodeEmpty: code = "TYPE_4_EMPTY_AUTHORIZATION_LIST"; break;
    case TxError::InvalidFields:
    case TxError::AuthorizationOverflow: return false;
    case TxError::TypeNotSupported: {
        if (tx.type > TxType::SetCode) return false;
        constexpr std::string_view types[] = {"", "TYPE_1_TX_PRE_FORK", "TYPE_2_TX_PRE_FORK",
                                              "TYPE_3_TX_PRE_FORK", "TYPE_4_TX_PRE_FORK"};
        code = types[static_cast<unsigned>(tx.type)];
        break;
    }
    }
    while (!expected.empty()) {
        const size_t sep = expected.find('|');
        auto token = expected.substr(0, sep);
        constexpr std::string_view prefix = "TransactionException.";
        if (token.starts_with(prefix) && token.substr(prefix.size()) == code) return true;
        if (sep == std::string_view::npos) break;
        expected.remove_prefix(sep + 1);
    }
    return false;
}

void run_test(const std::string& path, std::string_view name, yyjson_val* test) {
    yyjson_val* env = yyjson_obj_get(test, "env");
    yyjson_val* pre = yyjson_obj_get(test, "pre");
    yyjson_val* txj = yyjson_obj_get(test, "transaction");
    yyjson_val* post = yyjson_obj_get(test, "post");
    yyjson_val* config = yyjson_obj_get(test, "config");
    if (!yyjson_is_obj(env) || !yyjson_is_obj(pre) || !yyjson_is_obj(txj) || !yyjson_obj_size(post)) {
        ++g_failed;
        report_failure("FAIL " + path + ": missing state-test sections\n");
        return;
    }

    yyjson_obj_iter fork_it;
    yyjson_obj_iter_init(post, &fork_it);
    yyjson_val* fork_key;
    while ((fork_key = yyjson_obj_iter_next(&fork_it)) != nullptr) {
        const std::string_view fork_str = str(fork_key, "post fork");
        const auto fork_opt = parse_fork(fork_str);
        if (fork_str == "Amsterdam") continue; // v21.0.3 also includes post-Osaka vectors.
        if (!fork_opt) {
            ++g_failed;
            report_failure("FAIL " + path + ": unknown fork " + std::string(fork_str) + "\n");
            continue;
        }
        if (!g_opts.fork_filter.empty() && fork_str != g_opts.fork_filter) continue;
        const Fork fork = *fork_opt;
        yyjson_val* cases = yyjson_obj_iter_get_val(fork_key);

        const size_t case_count = yyjson_arr_size(cases);
        if (case_count == 0) {
            ++g_failed;
            report_failure("FAIL " + path + ": empty post cases\n");
        }
        const auto run_case = [&](size_t ci) {
            yyjson_val* c = yyjson_arr_get(cases, ci);
            yyjson_val* indexes = yyjson_obj_get(c, "indexes");
            const size_t di = index_of(indexes, "data");
            const size_t gi = index_of(indexes, "gas");
            const size_t vi = index_of(indexes, "value");

            // ---- pre-state
            State st;
            {
                yyjson_obj_iter it;
                yyjson_obj_iter_init(pre, &it);
                yyjson_val* key;
                while ((key = yyjson_obj_iter_next(&it)) != nullptr) {
                    yyjson_val* acc = yyjson_obj_iter_get_val(key);
                    const Bytes code = bytes(yyjson_obj_get(acc, "code"), "code");
                    Account& a = st.create_genesis_account(address(key, "pre account"), number(yyjson_obj_get(acc, "nonce"), "nonce"),
                                                           word(yyjson_obj_get(acc, "balance"), "balance"), code);
                    yyjson_val* storage = yyjson_obj_get(acc, "storage");
                    if (storage && !yyjson_is_obj(storage)) invalid("storage", "expected object");
                    if (storage) {
                        yyjson_obj_iter sit;
                        yyjson_obj_iter_init(storage, &sit);
                        yyjson_val* sk;
                        while ((sk = yyjson_obj_iter_next(&sit)) != nullptr)
                            st.set_genesis_storage(a, word(sk, "storage key"), word(yyjson_obj_iter_get_val(sk), "storage value"));
                    }
                }
            }

            // ---- block environment
            Evm evm(st, fork);
            evm.enable_tier1 = !g_opts.tier0_only;
            evm.eager_tier1 = g_opts.tier1_eager;
            evm.enable_fusion = !g_opts.no_fusion;
            evm.block.coinbase = address(yyjson_obj_get(env, "currentCoinbase"), "currentCoinbase");
            evm.block.number = number(yyjson_obj_get(env, "currentNumber"), "currentNumber");
            evm.block.timestamp = number(yyjson_obj_get(env, "currentTimestamp"), "currentTimestamp");
            evm.block.gas_limit = number(yyjson_obj_get(env, "currentGasLimit"), "currentGasLimit");
            if (fork >= Fork::Paris) evm.block.prevrandao = word(yyjson_obj_get(env, "currentRandom"), "currentRandom");
            else evm.block.prevrandao = word(yyjson_obj_get(env, "currentDifficulty"), "currentDifficulty");
            if (fork >= Fork::London) evm.block.base_fee = word(yyjson_obj_get(env, "currentBaseFee"), "currentBaseFee");
            if (config && !yyjson_is_obj(config)) invalid("config", "expected object");
            if (auto* id = yyjson_obj_get(config, "chainid")) evm.block.chain_id = word(id, "chainid");
            if (fork >= Fork::Cancun) {
                u256 fraction{fork >= Fork::Prague ? 5007716ULL : 3338477ULL};
                if (config != nullptr) {
                    yyjson_val* sched = yyjson_obj_get(config, "blobSchedule");
                    if (sched && !yyjson_is_obj(sched)) invalid("blobSchedule", "expected object");
                    yyjson_val* entry = sched ? yyjson_obj_getn(sched, fork_str.data(), fork_str.size()) : nullptr;
                    if (entry != nullptr) {
                        if (!yyjson_is_obj(entry)) invalid("blobSchedule entry", "expected object");
                        if (yyjson_val* f = yyjson_obj_get(entry, "baseFeeUpdateFraction")) fraction = word(f, "baseFeeUpdateFraction");
                        if (yyjson_val* m = yyjson_obj_get(entry, "max")) {
                            const auto limit = number(m, "blobSchedule.max");
                            if (limit > UINT32_MAX) invalid("blobSchedule.max", "expected uint32");
                            evm.block.max_blobs_per_block = static_cast<uint32_t>(limit);
                        }
                    }
                }
                evm.block.blob_base_fee = blob_base_fee(word(yyjson_obj_get(env, "currentExcessBlobGas"), "currentExcessBlobGas"), fraction);
            }

            // ---- transaction
            Transaction tx;
            auto* sender = yyjson_obj_get(txj, "sender");
            if (sender) tx.sender = address(sender, "sender");
            auto* destination = yyjson_obj_get(txj, "to");
            if (!yyjson_is_null(destination) && !strip_0x(str(destination, "to")).empty())
                tx.to = address(destination, "to");
            tx.data = bytes(element(yyjson_obj_get(txj, "data"), di, "data"), "data");
            tx.gas_limit = number(element(yyjson_obj_get(txj, "gasLimit"), gi, "gasLimit"), "gasLimit");
            tx.value = word(element(yyjson_obj_get(txj, "value"), vi, "value"), "value");
            tx.nonce = number(yyjson_obj_get(txj, "nonce"), "nonce");
            if (auto* v = yyjson_obj_get(txj, "chainId")) tx.chain_id = word(v, "chainId");
            if (auto* v = yyjson_obj_get(txj, "maxFeePerGas")) {
                if (yyjson_obj_get(txj, "gasPrice")) invalid("gasPrice", "conflicting fee fields");
                tx.type = TxType::DynamicFee;
                tx.max_fee = word(v, "maxFeePerGas");
                tx.max_priority_fee = word(yyjson_obj_get(txj, "maxPriorityFeePerGas"), "maxPriorityFeePerGas");
            } else {
                if (yyjson_obj_get(txj, "maxPriorityFeePerGas")) invalid("maxFeePerGas", "missing fee cap");
                tx.gas_price = word(yyjson_obj_get(txj, "gasPrice"), "gasPrice");
            }
            if (yyjson_val* lists = yyjson_obj_get(txj, "accessLists")) {
                yyjson_val* list = element(lists, di, "accessLists");
                if (!yyjson_is_null(list)) {
                    array(list, "accessLists entry");
                    if (tx.type == TxType::Legacy) tx.type = TxType::AccessList;
                    const size_t n = yyjson_arr_size(list);
                    for (size_t i = 0; i < n; ++i) {
                        yyjson_val* e = yyjson_arr_get(list, i);
                        AccessListEntry entry;
                        entry.address = address(yyjson_obj_get(e, "address"), "address");
                        yyjson_val* keys = array(yyjson_obj_get(e, "storageKeys"), "storageKeys");
                        const size_t kn = yyjson_arr_size(keys);
                        for (size_t k = 0; k < kn; ++k) entry.keys.push_back(word(yyjson_arr_get(keys, k), "storageKeys"));
                        tx.access_list.push_back(std::move(entry));
                    }
                }
            }
            if (yyjson_val* hashes = yyjson_obj_get(txj, "blobVersionedHashes")) {
                if (tx.type != TxType::DynamicFee) invalid("blobVersionedHashes", "missing dynamic fees");
                array(hashes, "blobVersionedHashes");
                tx.type = TxType::Blob;
                const size_t n = yyjson_arr_size(hashes);
                for (size_t i = 0; i < n; ++i) tx.blob_hashes.push_back(hash(yyjson_arr_get(hashes, i), "blobVersionedHashes"));
                tx.max_fee_per_blob_gas = word(yyjson_obj_get(txj, "maxFeePerBlobGas"), "maxFeePerBlobGas");
            }
            if (tx.type != TxType::Blob && yyjson_obj_get(txj, "maxFeePerBlobGas"))
                invalid("maxFeePerBlobGas", "missing blobVersionedHashes");
            if (yyjson_val* auths = yyjson_obj_get(txj, "authorizationList")) {
                if (tx.type != TxType::DynamicFee) invalid("authorizationList", "incompatible fields");
                array(auths, "authorizationList");
                tx.type = TxType::SetCode;
                const size_t n = yyjson_arr_size(auths);
                for (size_t i = 0; i < n; ++i) {
                    yyjson_val* a = yyjson_arr_get(auths, i);
                    Authorization auth;
                    auth.chain_id = word(yyjson_obj_get(a, "chainId"), "authorization.chainId");
                    auth.address = address(yyjson_obj_get(a, "address"), "authorization.address");
                    auth.nonce = word(yyjson_obj_get(a, "nonce"), "authorization.nonce");
                    auto* yp = yyjson_obj_get(a, "yParity");
                    if (!yp) yp = yyjson_obj_get(a, "v");
                    auth.y_parity = word(yp, "authorization.yParity");
                    auth.r = word(yyjson_obj_get(a, "r"), "authorization.r");
                    auth.s = word(yyjson_obj_get(a, "s"), "authorization.s");
                    tx.authorizations.push_back(auth);
                }
            }

            if (auto* type = yyjson_obj_get(txj, "type")) {
                if (number(type, "type") != static_cast<uint8_t>(tx.type))
                    invalid("type", "incompatible transaction fields");
            }
            TxError decoding = TxError::None;
            if (auto* raw = yyjson_obj_get(c, "txbytes"))
                decoding = validate_txbytes(bytes(raw, "txbytes"), fork, evm.block.chain_id, tx, sender != nullptr);
            else if (!sender) invalid("sender", "required without txbytes");
            const Hash256 want_root = hash(yyjson_obj_get(c, "hash"), "hash");
            const Hash256 want_logs = hash(yyjson_obj_get(c, "logs"), "logs");
            auto* exception = yyjson_obj_get(c, "expectException");
            const auto expected = exception ? str(exception, "expectException") : std::string_view{};

            // ---- execute and compare
            TxResult r;
            if (decoding == TxError::None) r = evm.transact(tx);
            else r.error = decoding;

            const Hash256 root = state_root(st);
            const Hash256 lhash = logs_hash(st);
            const bool ok = root == want_root && lhash == want_logs &&
                            exception_matches(expected, r.error, tx, st, evm.block.blob_limit(fork));
            if (ok) {
                g_passed.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            std::string text;
            char line[1024];
            std::snprintf(line, sizeof line,
                          "FAIL %s\n  test=%.*s fork=%.*s d=%zu g=%zu v=%zu\n  root expected=%s got=%s\n  logs %s; "
                          "tx error=%s (expected exception: %.*s) status=%s gas_used=%llu\n",
                          path.c_str(), static_cast<int>(name.size()), name.data(), static_cast<int>(fork_str.size()),
                          fork_str.data(), di, gi, vi, to_hex(want_root.b, 32).c_str(), to_hex(root.b, 32).c_str(),
                          lhash == want_logs ? "match" : "MISMATCH", tx_error_name(r.error),
                          static_cast<int>(expected.size()), expected.empty() ? "" : expected.data(),
                          status_name(r.status), static_cast<unsigned long long>(r.gas_used));
            text += line;
            if (g_opts.dump) text += dump_diff(st, yyjson_obj_get(c, "state"));
            ++g_failed;
            report_failure(text);
        };
        for (size_t ci = 0; ci < case_count; ++ci) {
            try {
                run_case(ci);
            } catch (const std::exception& e) {
                ++g_failed;
                report_failure("FAIL " + path + " " + std::string(name) + " " + std::string(fork_str) +
                               " case " + std::to_string(ci) + ": " + e.what() + "\n");
            }
        }
    }
}

void run_file(const std::string& path) {
    yyjson_read_err err;
    yyjson_doc* doc = yyjson_read_file(path.c_str(), 0, nullptr, &err);
    if (doc == nullptr) {
        g_failed.fetch_add(1);
        report_failure("FAIL " + path + ": JSON parse error: " + err.msg + "\n");
        return;
    }
    yyjson_val* root = yyjson_doc_get_root(doc);
    if (yyjson_obj_size(root) == 0) {
        ++g_failed;
        report_failure("FAIL " + path + ": empty or invalid fixture root\n");
    }
    yyjson_obj_iter it;
    yyjson_obj_iter_init(root, &it);
    yyjson_val* key;
    while ((key = yyjson_obj_iter_next(&it)) != nullptr) {
        const std::string_view name = str(key, "test name");
        if (!g_opts.filter.empty() && path.find(g_opts.filter) == std::string::npos &&
            name.find(g_opts.filter) == std::string_view::npos)
            continue;
        run_test(path, name, yyjson_obj_iter_get_val(key));
    }
    yyjson_doc_free(doc);
}

std::vector<std::string> g_files;
std::atomic<size_t> g_next{0};

void* worker(void*) {
    for (;;) {
        const size_t i = g_next.fetch_add(1);
        if (i >= g_files.size()) break;
        run_file(g_files[i]);
    }
    return nullptr;
}

} // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        const auto next = [&]() -> const char* { return i + 1 < argc ? argv[++i] : ""; };
        if (a == "--dir") g_opts.dir = next();
        else if (a == "--filter") g_opts.filter = next();
        else if (a == "--fork") g_opts.fork_filter = next();
        else if (a == "--threads") g_opts.threads = std::max(1, std::atoi(next()));
        else if (a == "--max-failures") g_opts.max_failures = std::atoi(next());
        else if (a == "--dump") g_opts.dump = true;
        else if (a == "--tier0") g_opts.tier0_only = true;
        else if (a == "--tier1") g_opts.tier1_eager = true;
        else if (a == "--no-fusion") g_opts.no_fusion = true;
        else {
            std::fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }
    if (g_opts.dir.empty()) {
        std::fprintf(stderr,
                     "usage: guillotine-cpp-eest --dir <fixtures> [--filter <substr>] [--fork <name>] [--threads N]\n"
                     "       [--max-failures N] [--dump] [--tier0 | --tier1] [--no-fusion]\n");
        return 2;
    }

    std::error_code ec;
    if (std::filesystem::is_regular_file(g_opts.dir, ec)) {
        g_files.push_back(g_opts.dir);
    } else {
        for (auto it = std::filesystem::recursive_directory_iterator(g_opts.dir, ec);
             !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
            if (it->is_regular_file() && it->path().extension() == ".json") g_files.push_back(it->path().string());
        }
    }
    if (ec) {
        std::fprintf(stderr, "cannot enumerate fixtures: %s\n", ec.message().c_str());
        return 1;
    }
    std::sort(g_files.begin(), g_files.end());

    // Deep call chains recurse natively: give the workers large stacks.
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0 || pthread_attr_setstacksize(&attr, 512ULL << 20) != 0) return 1;
    std::vector<pthread_t> threads(static_cast<size_t>(g_opts.threads));
    size_t started = 0;
    for (auto& t : threads) {
        if (pthread_create(&t, &attr, worker, nullptr) != 0) break;
        ++started;
    }
    for (size_t i = 0; i < started; ++i)
        if (pthread_join(threads[i], nullptr) != 0) std::abort();
    if (started != threads.size()) {
        std::fprintf(stderr, "could only start %zu of %zu EEST workers\n", started, threads.size());
        return 1;
    }
    pthread_attr_destroy(&attr);

    const uint64_t passed = g_passed.load(), failed = g_failed.load();
    std::printf("EEST SUMMARY: passed=%llu failed=%llu total=%llu\n", static_cast<unsigned long long>(passed),
                static_cast<unsigned long long>(failed), static_cast<unsigned long long>(passed + failed));
    return failed == 0 && passed != 0 ? 0 : 1;
}
