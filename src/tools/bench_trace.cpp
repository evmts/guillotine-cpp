// Compiled only into the observed engine. Dispatch counts come from adaptive
// execution. A defused replay supplies the logical opcode stream even if an
// eager block guard halts before the faulting opcode's handler would run.
#include <algorithm>
#include <cinttypes>
#include <limits>
#include <memory>
#include <sstream>
#include <string_view>

#include "evm/analysis.hpp"
#include "evm/optable.hpp"
#include "evm/trace.hpp"
#include "tools/bench_case.hpp"

namespace guillotine::trace {
thread_local Counts* active = nullptr;

namespace {
const std::array<std::string, 256>& opcode_names() {
    static const auto names = [] {
        std::array<std::string, 256> t;
        t.fill("INVALID");
        auto set = [&](unsigned op, std::initializer_list<const char*> block) {
            for (const char* name : block) t[op++] = name;
        };
        set(op::STOP, {"STOP", "ADD", "MUL", "SUB", "DIV", "SDIV", "MOD", "SMOD", "ADDMOD", "MULMOD", "EXP",
            "SIGNEXTEND"});
        set(op::LT, {"LT", "GT", "SLT", "SGT", "EQ", "ISZERO", "AND", "OR", "XOR", "NOT", "BYTE", "SHL", "SHR",
            "SAR", "CLZ"});
        set(op::KECCAK256, {"KECCAK256"});
        set(op::ADDRESS, {"ADDRESS", "BALANCE", "ORIGIN", "CALLER", "CALLVALUE", "CALLDATALOAD", "CALLDATASIZE",
            "CALLDATACOPY", "CODESIZE", "CODECOPY", "GASPRICE", "EXTCODESIZE", "EXTCODECOPY", "RETURNDATASIZE",
            "RETURNDATACOPY", "EXTCODEHASH", "BLOCKHASH", "COINBASE", "TIMESTAMP", "NUMBER", "PREVRANDAO", "GASLIMIT",
            "CHAINID", "SELFBALANCE", "BASEFEE", "BLOBHASH", "BLOBBASEFEE"});
        set(op::POP, {"POP", "MLOAD", "MSTORE", "MSTORE8", "SLOAD", "SSTORE", "JUMP", "JUMPI", "PC", "MSIZE",
            "GAS", "JUMPDEST", "TLOAD", "TSTORE", "MCOPY", "PUSH0"});
        set(op::CREATE, {"CREATE", "CALL", "CALLCODE", "RETURN", "DELEGATECALL", "CREATE2"});
        set(op::STATICCALL, {"STATICCALL"});
        set(op::REVERT, {"REVERT", "INVALID", "SELFDESTRUCT"});
        for (int i = 0; i < 32; ++i) t[op::PUSH1 + i] = "PUSH" + std::to_string(1 + i);
        for (int i = 0; i < 16; ++i) {
            t[op::DUP1 + i] = "DUP" + std::to_string(1 + i);
            t[op::SWAP1 + i] = "SWAP" + std::to_string(1 + i);
        }
        for (int i = 0; i <= 4; ++i) t[op::LOG0 + i] = "LOG" + std::to_string(i);
        return t;
    }();
    return names;
}

std::string_view op_name(uint8_t o, Fork fork) {
    if (o == op::PREVRANDAO && fork < Fork::Paris) return "DIFFICULTY";
    return opcode_names()[o];
}

std::string quote(std::string_view text) {
    constexpr char digits[] = "0123456789abcdef";
    std::string escaped = "\"";
    for (unsigned char c : text) {
        if (c == '"' || c == '\\') escaped += '\\';
        if (c < 32) {
            escaped += "\\u00";
            escaped += digits[c >> 4];
            escaped += digits[c & 15];
        } else {
            escaped += static_cast<char>(c);
        }
    }
    escaped += '"';
    return escaped;
}

void write_word(std::FILE* out, const u256& value) {
    uint8_t bytes[32];
    value.to_be(bytes);
    const std::string hex = to_hex(bytes, 32);
    const size_t first = hex.find_first_not_of('0');
    std::fprintf(out, "\"0x%s\"", first == std::string::npos ? "0" : hex.c_str() + first);
}
} // namespace

uint64_t fusion_key(const uint8_t* code, uint32_t begin, uint32_t end) {
    // All current superinstructions have at most five constituent opcodes.
    uint64_t key = 1;
    while (begin < end) {
        uint8_t o = code[begin++];
        if (o >= op::PUSH0 && o <= op::PUSH32) {
            begin += o - op::PUSH0;
            o = op::PUSH0;
        }
        key = (key << 8) | o;
    }
    return key;
}

void raw(Frame& f, const uint8_t* ip, const u256* sp, int64_t gas, const u256& top) {
    if (!active) return;
    Counts& c = *active;
    const uint32_t pc = static_cast<uint32_t>(ip - f.code);
    if (c.pass == Pass::Dispatches) {
        ++c.dispatches;
        if (pc < f.code_size) ++c.tier0_ops;
        return;
    }
    // Padded STOP is an implementation detail of the bytecode reader.
    if (pc >= f.code_size) return;
    const uint8_t o = *ip;
    if (c.pass == Pass::Opcodes) {
        ++c.opcodes[o];
        f.trace_recent = ((f.trace_recent << 8) | o) & 0xffffff;
        if (f.trace_recent_length == 2) ++c.trigrams[f.trace_recent];
        else ++f.trace_recent_length;
    } else {
        std::fprintf(c.out, "{\"step\":%" PRIu64 ",\"pc\":%u,\"op\":%u,\"opName\":\"%s\","
                     "\"gas\":%" PRId64 ",\"gasCost\":%u,\"depth\":%u,\"stack\":[",
                     c.steps, pc, unsigned(o), op_name(o, f.fork).data(), gas, unsigned(f.gas_tbl[o]), f.depth + 1);
        for (const u256* slot = f.stack; slot <= sp; ++slot) {
            if (slot != f.stack) std::fputc(',', c.out);
            write_word(c.out, slot == sp ? top : *slot);
        }
        std::fprintf(c.out, "],\"memSize\":%" PRIu64 ",\"refund\":%" PRIu64 ",\"tier\":0}\n",
                     f.mem_size, static_cast<uint64_t>(std::max<int64_t>(0, f.state->refund)));
    }
    ++c.steps;
}

void scheduled(const Frame& f, const Item* ip) {
    if (!active || active->pass != Pass::Dispatches) return;
    ++active->dispatches;
    const auto& fusions = f.prog->trace_fusions;
    const auto fusion = fusions.find(ip);
    if (fusion != fusions.end()) ++active->fusions[fusion->second];
}

namespace {
using Ranking = std::map<std::string, uint64_t>;

void write_ranking(std::ostream& out, const Ranking& counts) {
    std::vector<std::pair<std::string, uint64_t>> sorted(counts.begin(), counts.end());
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
        return a.second == b.second ? a.first < b.first : a.second > b.second;
    });
    out << '[';
    for (size_t i = 0; i < sorted.size(); ++i) {
        if (i) out << ',';
        out << '[' << quote(sorted[i].first) << ',' << sorted[i].second << ']';
    }
    out << ']';
}

std::string fusion_name(uint64_t key, Fork fork) {
    if (key == kMask160Fusion) return "AND_MASK160";
    std::vector<uint8_t> ops;
    while (key > 1) {
        ops.push_back(key & 255);
        key >>= 8;
    }
    std::reverse(ops.begin(), ops.end());
    if (ops.front() == op::POP) return "POP_RUN";
    const bool indexed_load = ops.size() == 3 && ops[1] == op::ADD && ops[2] == op::MLOAD;
    const bool dup_pair = ops.size() == 5 && ops[0] >= op::DUP2 && ops[0] <= op::DUP16 &&
                          ops[1] >= op::DUP3 && ops[1] <= op::DUP16;
    std::string name;
    for (uint8_t o : ops) {
        if (!name.empty()) name += '_';
        if (o == op::PUSH0) name += "PUSH";
        else if ((indexed_load || dup_pair) && o >= op::DUP1 && o <= op::DUP16)
            name += "DUP";
        else name += op_name(o, fork);
    }
    return name;
}

void profile_fields(std::ostream& out, const Counts& c, Fork fork, uint64_t wall_ns) {
    const auto& counts = c.opcodes;
    out << ",\"wall_ns\":" << wall_ns << ",\"total_evm_ops\":" << c.steps << ",\"total_dispatches\":" << c.dispatches
        << ",\"tier0_ops\":" << c.tier0_ops << ",\"tier1_ops\":" << c.steps - c.tier0_ops
        << ",\"tier_promotions\":" << c.promotions << ",\"blocks_compiled\":" << c.blocks << ",\"compile_ns\":" << c.compile_ns
        << ",\"jumpdest_proofs\":" << c.proofs << ",\"sload_count\":" << counts[op::SLOAD] << ",\"sstore_count\":" << counts[op::SSTORE]
        << ",\"tload_count\":" << counts[op::TLOAD] << ",\"tstore_count\":" << counts[op::TSTORE] << ",\"keccak_count\":" << counts[op::KECCAK256]
        << ",\"call_count\":" << counts[op::CALL] + counts[op::CALLCODE] + counts[op::DELEGATECALL] + counts[op::STATICCALL]
        << ",\"create_count\":" << counts[op::CREATE] + counts[op::CREATE2]
        << ",\"log_count\":" << counts[op::LOG0] + counts[op::LOG0 + 1] + counts[op::LOG0 + 2] + counts[op::LOG0 + 3] + counts[op::LOG4]
        << ",\"precompile_calls\":{";
    bool comma = false;
    for (const auto& [address, count] : c.precompiles) {
        if (comma) out << ',';
        char hex[20];
        std::snprintf(hex, sizeof hex, "\"0x%02x\"", address);
        out << hex << ':' << count;
        comma = true;
    }
    Ranking names, fusions, trigrams;
    for (unsigned i = 0; i < 256; ++i)
        if (counts[i]) names[std::string(op_name(i, fork))] += counts[i];
    for (const auto& [key, count] : c.fusions) fusions[fusion_name(key, fork)] += count;
    for (const auto& [key, count] : c.trigrams) {
        std::string name(op_name(key >> 16, fork));
        name += ',';
        name += op_name((key >> 8) & 255, fork);
        name += ',';
        name += op_name(key & 255, fork);
        trigrams[name] += count;
    }
    out << "},\"top_opcodes\":";
    write_ranking(out, names);
    out << ",\"top_fusions\":";
    write_ranking(out, fusions);
    out << ",\"top_trigrams\":";
    write_ranking(out, trigrams);
}
} // namespace
} // namespace guillotine::trace

namespace bench_cli {
int write_trace(yyjson_val* root, const Options& options, uint64_t wall_ns, size_t warm_runs, const Outcome* timed) {
    using namespace guillotine;
    using namespace guillotine::trace;
    using namespace guillotine::bench;
    const bool steps = !options.trace.empty();
    const std::string& path = steps ? options.trace : options.profile;
    Fork fork;
    if (!parse_fork(str(yyjson_obj_get(root, "hardfork")), fork)) return 1;
    std::unique_ptr<std::FILE, decltype(&std::fclose)> file(
        path == "-" ? nullptr : std::fopen(path.c_str(), "w"), std::fclose);
    std::FILE* out = path == "-" ? stdout : file.get();
    if (!out) {
        std::perror(path.c_str());
        return 1;
    }

    Workload work(root, options.engine);
    Counts counters{};
    counters.out = out;
    const auto replay = [&](Pass pass, size_t warmups) {
        State state;
        work.seed(state);
        Evm evm(state, fork);
        work.configure(evm);
        if (pass != Pass::Dispatches) evm.enable_tier1 = false;
        for (size_t i = 0; i < warmups; ++i) work.execute(evm);
        counters.pass = pass;
        active = &counters;
        auto result = work.execute(evm);
        active = nullptr;
        return result;
    };
    const Outcome result = replay(steps ? Pass::Steps : Pass::Dispatches, warm_runs);
    if (!steps) {
        const Outcome raw = replay(Pass::Opcodes, 0);
        const auto agrees = [&](const Outcome& o) {
            return o.ok == result.ok && o.gas_used == result.gas_used && o.output == result.output;
        };
        if (!timed || !agrees(*timed) || !agrees(raw) || counters.steps < counters.tier0_ops) {
            std::fprintf(stderr, "trace-profile replay diverged from measured execution\n");
            return 1;
        }
    }
    std::ostringstream line;
    line << (steps ? "{\"summary\":true" : "{\"schema_version\":1")
         << ",\"engine\":" << quote(options.engine) << ",\"workload\":" << quote(str(yyjson_obj_get(root, "name")));
    if (!steps) line << ",\"mode\":" << quote(options.mode);
    line << ",\"success\":" << (result.ok ? "true" : "false") << ",\"gas_used\":" << result.gas_used
         << ",\"output_hex\":\"0x" << to_hex(result.output) << '"';
    if (steps) line << ",\"steps\":" << counters.steps;
    else profile_fields(line, counters, fork, wall_ns);
    line << "}\n";
    const std::string json = line.str();
    if (std::fwrite(json.data(), 1, json.size(), out) != json.size() || std::fflush(out) || std::ferror(out)) {
        std::fprintf(stderr, "failed writing %s\n", path.c_str());
        return 1;
    }
    if (file && std::fclose(file.release())) {
        std::perror(path.c_str());
        return 1;
    }
    return 0;
}
} // namespace bench_cli
