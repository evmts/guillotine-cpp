// guillotine-cpp-bench: in-process benchmark runner speaking the cross-EVM comparison
// contract (the same workload JSON and result line as `guillotine-compare`).
//
//   guillotine-cpp-bench --workload <path.json> --engine guillotine-cpp --mode cold|warm
//                        [--warmup N] [--min-samples N] [--max-samples N] [--target-ms N]
//
// Prints one JSON line. Every sample is checked for success, exact gas, and exact output
// against the first run.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <pthread.h>
#include <yyjson.h>

#include "base/fork.hpp"
#include "base/types.hpp"
#include "evm/evm.hpp"
#include "state/state.hpp"
#include "trie/mpt.hpp"

using namespace guillotine;

namespace {

struct Options {
    std::string workload;
    std::string engine = "guillotine-cpp";
    std::string mode = "warm";
    size_t warmup = 20;
    size_t min_samples = 15;
    size_t max_samples = 200;
    uint64_t target_ms = 1500;
};

Options g_opts;
int g_exit = 0;

std::string_view str(yyjson_val* v) {
    if (v == nullptr || !yyjson_is_str(v)) return {};
    return {yyjson_get_str(v), yyjson_get_len(v)};
}

u256 word(yyjson_val* v) {
    u256 out;
    if (v == nullptr) return out;
    if (yyjson_is_str(v)) {
        parse_hex_u256(str(v), out);
        return out;
    }
    return u256{yyjson_get_uint(v)};
}

Address address(yyjson_val* v) {
    Address a;
    parse_hex_address(str(v), a);
    return a;
}

Bytes bytes(yyjson_val* v) {
    Bytes b;
    parse_hex(str(v), b);
    return b;
}

bool parse_fork(std::string_view s, Fork& out) {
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

uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

void emit_failure(std::string_view workload, std::string_view hardfork, uint64_t gas_used, size_t output_bytes,
                  const std::string& reason) {
    std::printf("{\"status\":\"failed\",\"engine\":\"%s\",\"mode\":\"%s\",\"workload\":\"%.*s\",\"hardfork\":\"%.*s\","
                "\"success\":false,\"gas_used\":%llu,\"output_bytes\":%zu,\"reason\":\"%s\"}\n",
                g_opts.engine.c_str(), g_opts.mode.c_str(), static_cast<int>(workload.size()), workload.data(),
                static_cast<int>(hardfork.size()), hardfork.data(), static_cast<unsigned long long>(gas_used),
                output_bytes, reason.c_str());
    g_exit = 1;
}

void run() {
    yyjson_read_err err;
    std::unique_ptr<yyjson_doc, decltype(&yyjson_doc_free)> doc(
        yyjson_read_file(g_opts.workload.c_str(), 0, nullptr, &err), yyjson_doc_free);
    if (doc == nullptr) {
        std::fprintf(stderr, "guillotine-cpp-bench: cannot read %s: %s\n", g_opts.workload.c_str(), err.msg);
        g_exit = 1;
        return;
    }
    yyjson_val* root = yyjson_doc_get_root(doc.get());
    const std::string_view name = str(yyjson_obj_get(root, "name"));
    const std::string_view hardfork = str(yyjson_obj_get(root, "hardfork"));
    Fork fork;
    if (!parse_fork(hardfork, fork)) {
        emit_failure(name, hardfork, 0, 0, "unsupported hardfork");
        return;
    }

    const bool nofusion = g_opts.engine == "guillotine-cpp-nofusion";
    const bool tier0 = g_opts.engine == "guillotine-cpp-tier0";
    if (g_opts.engine != "guillotine-cpp" && !nofusion && !tier0) {
        std::fprintf(stderr, "guillotine-cpp-bench: unknown engine %s\n", g_opts.engine.c_str());
        g_exit = 1;
        return;
    }
    const bool cold = g_opts.mode == "cold";
    if (!cold && g_opts.mode != "warm") {
        std::fprintf(stderr, "guillotine-cpp-bench: unknown mode %s\n", g_opts.mode.c_str());
        g_exit = 1;
        return;
    }

    // ---- state
    State st;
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
    BlockContext block;
    block.number = word(yyjson_obj_get(blk, "number")).w[0];
    block.timestamp = word(yyjson_obj_get(blk, "timestamp")).w[0];
    block.coinbase = address(yyjson_obj_get(blk, "coinbase"));
    block.base_fee = word(yyjson_obj_get(blk, "basefee"));
    block.prevrandao = word(yyjson_obj_get(blk, "prevrandao"));
    block.gas_limit = word(yyjson_obj_get(blk, "gas_limit")).w[0];
    block.chain_id = word(yyjson_obj_get(blk, "chain_id"));
    block.blob_base_fee = u256{1};

    yyjson_val* txj = yyjson_obj_get(root, "tx");
    Transaction tx;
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

    const auto configure = [&](Evm& evm) {
        evm.block = block;
        evm.enable_fusion = !nofusion;
        evm.enable_tier1 = !tier0;
    };

    struct Outcome {
        bool ok;
        uint64_t gas_used;
        Bytes output;
        std::string reason;
    };
    // Executes the transaction once and rolls the state back to the pre-state snapshot.
    const auto execute = [&](Evm& evm) -> Outcome {
        const Checkpoint cp = evm.state.checkpoint();
        const TxResult r = evm.transact(tx);
        Outcome o{r.error == TxError::None && r.status == Status::Success, r.gas_used, {}, {}};
        if (r.error != TxError::None) o.reason = std::string("invalid transaction: ") + tx_error_name(r.error);
        else if (r.status != Status::Success) o.reason = std::string("execution failed: ") + status_name(r.status);
        if (r.output_size != 0) o.output.assign(r.output, r.output + r.output_size);
        evm.state.revert(cp);
        return o;
    };

    // Preserve decoded genesis independently of any mutations made by preflight.
    const auto seed = [&](State& dst) {
        for (const Account& a : st.accounts()) {
            if (!a.exists) continue;
            const Code* code = a.code.get();
            const ByteView bytes = code ? ByteView(code->bytes, code->size) : ByteView{};
            Account& copy = dst.create_genesis_account(a.addr, a.nonce, a.balance, bytes);
            copy.storage = a.storage;
        }
    };
    State warm_state;
    seed(warm_state);
    auto warm_evm = std::make_unique<Evm>(warm_state, fork);
    configure(*warm_evm);

    // ---- preflight
    const uint64_t preflight_start = now_ns();
    const Outcome pre = execute(*warm_evm);
    const uint64_t preflight_ns = now_ns() - preflight_start;
    if (!pre.ok) {
        emit_failure(name, hardfork, pre.gas_used, pre.output.size(), "preflight " + pre.reason);
        return;
    }
    const Hash256 genesis_root = state_root(st);
    if (state_root(warm_state) != genesis_root) {
        emit_failure(name, hardfork, pre.gas_used, pre.output.size(), "preflight rollback changed state root");
        return;
    }
    const Bytes& ref_output = pre.output;
    const uint64_t ref_gas = pre.gas_used;

    if (const char* stats = std::getenv("GUILLOTINE_OPSTATS_OUT")) {
        if (std::FILE* out = std::fopen(stats, "w")) {
            opstats_dump(out);
            std::fclose(out);
        }
    }

    const auto matches = [&](const Outcome& o) {
        return o.ok && o.gas_used == ref_gas && o.output == ref_output;
    };

    // One sample: returns elapsed nanoseconds, or UINT64_MAX on a divergent result.
    const auto sample = [&]() -> uint64_t {
        if (cold) {
            State cold_state;
            seed(cold_state);
            const uint64_t t0 = now_ns();
            Evm evm(cold_state, fork);
            configure(evm);
            const Outcome o = execute(evm);
            const uint64_t dt = now_ns() - t0;
            return matches(o) ? dt : UINT64_MAX;
        }
        const uint64_t t0 = now_ns();
        const Outcome o = execute(*warm_evm);
        const uint64_t dt = now_ns() - t0;
        return matches(o) ? dt : UINT64_MAX;
    };

    // ---- warmup, capped so slow workloads do not hang
    size_t warmup = g_opts.warmup;
    if (preflight_ns > 0) warmup = std::max<size_t>(2, std::min<size_t>(g_opts.warmup, 500000000ULL / preflight_ns));
    for (size_t i = 0; i < warmup; ++i) {
        if (sample() == UINT64_MAX) {
            emit_failure(name, hardfork, ref_gas, ref_output.size(), "warmup non-determinism");
            return;
        }
    }

    // ---- timed samples
    std::vector<uint64_t> samples;
    samples.reserve(g_opts.max_samples);
    const uint64_t target_ns = g_opts.target_ms * 1000000ULL;
    uint64_t elapsed = 0;
    while (samples.size() < g_opts.max_samples) {
        if (samples.size() >= g_opts.min_samples && elapsed >= target_ns) break;
        const uint64_t dt = sample();
        if (dt == UINT64_MAX) {
            emit_failure(name, hardfork, ref_gas, ref_output.size(), "measurement non-determinism");
            return;
        }
        samples.push_back(dt);
        elapsed += dt;
    }

    if (!cold && state_root(warm_state) != genesis_root) {
        emit_failure(name, hardfork, ref_gas, ref_output.size(), "measurement rollback changed state root");
        return;
    }
    std::vector<uint64_t> sorted = samples;
    std::sort(sorted.begin(), sorted.end());
    const size_t n = sorted.size();
    const double median = n % 2 == 1 ? static_cast<double>(sorted[n / 2])
                                     : (static_cast<double>(sorted[n / 2 - 1]) + static_cast<double>(sorted[n / 2])) / 2.0;
    double sum = 0;
    for (uint64_t s : sorted) sum += static_cast<double>(s);
    const double mean = sum / static_cast<double>(n);
    const size_t p95_idx = std::min(n - 1, (n * 95 + 99) / 100 - 1);
    const double mgas = median > 0 ? static_cast<double>(ref_gas) * 1000.0 / median : 0.0;

    std::string line;
    line.reserve(512 + ref_output.size() * 2 + n * 12);
    char buf[512];
    std::snprintf(buf, sizeof buf,
                  "{\"status\":\"ok\",\"engine\":\"%s\",\"mode\":\"%s\",\"workload\":\"%.*s\",\"hardfork\":\"%.*s\","
                  "\"success\":true,\"gas_used\":%llu,\"output_hex\":\"0x",
                  g_opts.engine.c_str(), g_opts.mode.c_str(), static_cast<int>(name.size()), name.data(),
                  static_cast<int>(hardfork.size()), hardfork.data(), static_cast<unsigned long long>(ref_gas));
    line += buf;
    line += to_hex(ref_output.data(), ref_output.size());
    std::snprintf(buf, sizeof buf,
                  "\",\"median_ns\":%.2f,\"mean_ns\":%.2f,\"p95_ns\":%.2f,\"samples\":%zu,\"min_ns\":%.2f,"
                  "\"max_ns\":%.2f,\"p25_ns\":%.2f,\"p75_ns\":%.2f,\"warmup_runs\":%zu,\"sample_count\":%zu,"
                  "\"mgas_per_sec\":%.2f,\"samples_ns\":[",
                  median, mean, static_cast<double>(sorted[p95_idx]), n, static_cast<double>(sorted[0]),
                  static_cast<double>(sorted[n - 1]), static_cast<double>(sorted[n / 4]),
                  static_cast<double>(sorted[(n * 3) / 4]), warmup, n, mgas);
    line += buf;
    for (size_t i = 0; i < n; ++i) {
        std::snprintf(buf, sizeof buf, i == 0 ? "%llu" : ",%llu", static_cast<unsigned long long>(samples[i]));
        line += buf;
    }
    line += "]}\n";
    std::fputs(line.c_str(), stdout);
}

void* run_thread(void*) {
    run();
    return nullptr;
}

} // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        const auto next = [&]() -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "guillotine-cpp-bench: missing value for %s\n", argv[i]);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--workload") g_opts.workload = next();
        else if (a == "--engine") g_opts.engine = next();
        else if (a == "--mode") g_opts.mode = next();
        else if (a == "--warmup") g_opts.warmup = std::strtoull(next(), nullptr, 10);
        else if (a == "--min-samples") g_opts.min_samples = std::strtoull(next(), nullptr, 10);
        else if (a == "--max-samples") g_opts.max_samples = std::strtoull(next(), nullptr, 10);
        else if (a == "--iterations") g_opts.min_samples = g_opts.max_samples = std::strtoull(next(), nullptr, 10);
        else if (a == "--target-ms") g_opts.target_ms = std::strtoull(next(), nullptr, 10);
        else {
            std::fprintf(stderr, "guillotine-cpp-bench: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (g_opts.workload.empty() || g_opts.max_samples == 0 || g_opts.min_samples == 0 || g_opts.min_samples > g_opts.max_samples) {
        std::fprintf(stderr, "usage: guillotine-cpp-bench --workload <path.json> --engine guillotine-cpp "
                             "--mode cold|warm [--warmup N] [--min-samples N] [--max-samples N] [--target-ms N]\n");
        return 2;
    }

    // Deep call chains recurse natively: run on a large stack.
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0 || pthread_attr_setstacksize(&attr, 512ULL << 20) != 0) return 1;
    pthread_t t;
    if (pthread_create(&t, &attr, run_thread, nullptr) != 0) return 1;
    if (pthread_join(t, nullptr) != 0) return 1;
    pthread_attr_destroy(&attr);
    return g_exit;
}
