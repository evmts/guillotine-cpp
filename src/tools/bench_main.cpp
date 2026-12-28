// guillotine-cpp-bench: in-process benchmark runner speaking the cross-EVM comparison
// contract (the same workload JSON and result line as `guillotine-compare`).
//
//   guillotine-cpp-bench --workload <path.json> --engine guillotine-cpp --mode cold|warm
//                        [--warmup N] [--min-samples N] [--max-samples N] [--target-ms N]
//
// Prints one JSON line. Every sample is checked for success, exact gas, and exact output
// against the first run.
#include <algorithm>
#include <charconv>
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
#include "tools/bench_case.hpp"

using namespace guillotine;

namespace {

using namespace guillotine::bench;
using bench_cli::Options;
using bench_cli::quote;
using bench_cli::Outcome;

Options g_opts;
int g_exit = 0;

uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

std::string result_prefix(std::string_view workload, std::string_view hardfork, bool ok) {
    return std::string("{\"status\":") + quote(ok ? "ok" : "failed") +
           ",\"engine\":" + quote(g_opts.engine) + ",\"mode\":" + quote(g_opts.mode) +
           ",\"workload\":" + quote(workload) + ",\"hardfork\":" + quote(hardfork);
}

void emit_failure(std::string_view workload, std::string_view hardfork, uint64_t gas_used, size_t output_bytes,
                  const std::string& reason) {
    const auto prefix = result_prefix(workload, hardfork, false);
    std::printf("%s,\"success\":false,\"gas_used\":%llu,\"output_bytes\":%zu,\"reason\":%s}\n",
                prefix.c_str(), static_cast<unsigned long long>(gas_used), output_bytes, quote(reason).c_str());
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
    const std::string_view name = str(yyjson_obj_get(root, "name"), "name");
    const std::string_view hardfork = str(yyjson_obj_get(root, "hardfork"), "hardfork");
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

    const char* stats = std::getenv("GUILLOTINE_OPSTATS_OUT");
    if (stats) {
#ifndef GUILLOTINE_OPSTATS
        emit_failure(name, hardfork, 0, 0, "opcode statistics require a GUILLOTINE_OPSTATS build");
        return;
#else
        if (!g_opts.trace.empty() || !g_opts.profile.empty() || !tier0) {
            emit_failure(name, hardfork, 0, 0, "opcode statistics require a sampled Tier 0 run");
            return;
        }
#endif
    }
    if (!g_opts.trace.empty()) {
        g_exit = bench_cli::write_trace(root, g_opts, 0, 0, nullptr);
        return;
    }
    Workload work(root, g_opts.engine);
    State warm_state;
    work.seed(warm_state);
    auto warm_evm = std::make_unique<Evm>(warm_state, fork);
    work.configure(*warm_evm);

    // ---- preflight
    const uint64_t preflight_start = now_ns();
    const Outcome pre = work.execute(*warm_evm);
    const uint64_t preflight_ns = now_ns() - preflight_start;
    const size_t warmup = preflight_ns ? std::min<size_t>(
        g_opts.warmup, std::max<size_t>(2, 500000000ULL / preflight_ns)) : g_opts.warmup;
    if (!g_opts.profile.empty()) {
        // Match the ordinary sample lifecycle. In warm mode replay exactly the same
        // number of preparatory transactions on the separate observed machine.
        size_t warm_runs = 0;
        if (!cold) {
            for (size_t i = 0; i < warmup; ++i) work.execute(*warm_evm);
            warm_runs = 1 + warmup;
        }
        State state;
        if (cold) work.seed(state);
        Outcome timed;
        uint64_t elapsed;
        if (cold) {
            const uint64_t start = now_ns();
            Evm evm(state, fork);
            work.configure(evm);
            timed = work.execute(evm);
            elapsed = now_ns() - start;
        } else {
            const uint64_t start = now_ns();
            timed = work.execute(*warm_evm);
            elapsed = now_ns() - start;
        }
        g_exit = bench_cli::write_trace(root, g_opts, elapsed, warm_runs, &timed);
        return;
    }
    if (!pre.ok) {
        emit_failure(name, hardfork, pre.gas_used, pre.output.size(), "preflight " + pre.reason);
        return;
    }
    const Hash256 genesis_root = state_root(work.st);
    if (state_root(warm_state) != genesis_root) {
        emit_failure(name, hardfork, pre.gas_used, pre.output.size(), "preflight rollback changed state root");
        return;
    }
    const Bytes& ref_output = pre.output;
    const uint64_t ref_gas = pre.gas_used;

    if (stats) {
        std::FILE* out = std::fopen(stats, "w");
        bool ok = out && opstats_dump(out) && !std::ferror(out);
        if (out && std::fclose(out)) ok = false;
        if (!ok) {
            emit_failure(name, hardfork, ref_gas, ref_output.size(), "failed to write opcode statistics");
            return;
        }
    }

    const auto matches = [&](const Outcome& o) {
        return o.ok && o.gas_used == ref_gas && o.output == ref_output;
    };

    // One sample: returns elapsed nanoseconds, or UINT64_MAX on a divergent result.
    const auto sample = [&]() -> uint64_t {
        if (cold) {
            State cold_state;
            work.seed(cold_state);
            const uint64_t t0 = now_ns();
            Evm evm(cold_state, fork);
            work.configure(evm);
            const Outcome o = work.execute(evm);
            const uint64_t dt = now_ns() - t0;
            return matches(o) ? dt : UINT64_MAX;
        }
        const uint64_t t0 = now_ns();
        const Outcome o = work.execute(*warm_evm);
        const uint64_t dt = now_ns() - t0;
        return matches(o) ? dt : UINT64_MAX;
    };

    // ---- warmup, capped so slow workloads do not hang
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

    std::string line = result_prefix(name, hardfork, true);
    line.reserve(line.size() + 512 + ref_output.size() * 2 + n * 12);
    char buf[512];
    line += ",\"success\":true,\"gas_used\":" + std::to_string(ref_gas) + ",\"output_hex\":\"0x";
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
    try {
        run();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "guillotine-cpp-bench: %s: %s\n", g_opts.workload.c_str(), e.what());
        g_exit = 1;
    }
    return nullptr;
}

} // namespace

int main(int argc, char** argv) {
    // Bound the up-front sample allocation as in the C and Wasm runners.
    constexpr size_t max_count = 10'000'000;
    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        const auto next = [&]() -> const char* {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "guillotine-cpp-bench: missing value for %s\n", argv[i]);
                std::exit(2);
            }
            return argv[++i];
        };
        const auto count = [&](uint64_t minimum, uint64_t maximum) {
            const char* token = next();
            const char* end = token + std::strlen(token);
            uint64_t value;
            const auto [ptr, error] = std::from_chars(token, end, value, 10);
            if (error != std::errc{} || ptr != end || value < minimum || value > maximum) {
                std::fprintf(stderr, "guillotine-cpp-bench: invalid %s '%s', expected a decimal integer from %llu to %llu\n",
                             a.data(), token, static_cast<unsigned long long>(minimum),
                             static_cast<unsigned long long>(maximum));
                std::exit(2);
            }
            return value;
        };
        if (a == "--workload") g_opts.workload = next();
        else if (a == "--trace") g_opts.trace = next();
        else if (a == "--trace-profile") g_opts.profile = next();
        else if (a == "--engine") g_opts.engine = next();
        else if (a == "--mode") g_opts.mode = next();
        else if (a == "--warmup") g_opts.warmup = count(0, max_count);
        else if (a == "--min-samples") g_opts.min_samples = count(1, max_count);
        else if (a == "--max-samples") g_opts.max_samples = count(1, max_count);
        else if (a == "--iterations") g_opts.min_samples = g_opts.max_samples = count(1, max_count);
        else if (a == "--target-ms") g_opts.target_ms = count(0, UINT64_MAX / 1'000'000);
        else {
            std::fprintf(stderr, "guillotine-cpp-bench: unknown argument %s\n", argv[i]);
            return 2;
        }
    }
    if (g_opts.min_samples > g_opts.max_samples) {
        std::fprintf(stderr, "guillotine-cpp-bench: --min-samples %zu exceeds --max-samples %zu\n",
                     g_opts.min_samples, g_opts.max_samples);
        return 2;
    }
    if ((!g_opts.trace.empty() && !g_opts.profile.empty()) || g_opts.workload.empty()) {
        std::fprintf(stderr, "usage: guillotine-cpp-bench --workload <path.json> --engine guillotine-cpp "
                             "--mode cold|warm [--warmup N] [--min-samples N] [--max-samples N] [--target-ms N] [--trace path|- | --trace-profile path|-]\n");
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
