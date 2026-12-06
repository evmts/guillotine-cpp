#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <yyjson.h>

namespace bench_cli {

struct Options {
    std::string workload;
    std::string engine = "guillotine-cpp";
    std::string mode = "warm";
    std::string trace;
    std::string profile;
    size_t warmup = 20;
    size_t min_samples = 15;
    size_t max_samples = 200;
    uint64_t target_ms = 1500;
};

struct Outcome {
    bool ok;
    uint64_t gas_used;
    std::vector<uint8_t> output;
    std::string reason;
};
// The observed interpreter has its own namespace and code caches. Only plain CLI data
// and the independently timed result cross this boundary.
int write_trace(yyjson_val* root, const Options& options, uint64_t wall_ns, size_t warm_runs, const Outcome* timed);

} // namespace bench_cli
