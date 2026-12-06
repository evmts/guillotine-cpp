// Runs guillotine-cpp-bench and the Zig guillotine-compare reference over every workload
// and mode, then checks 0-tolerance parity: success, exact gas_used, byte-identical output.
//
//   node scripts/parity.mjs <workloads dir> <guillotine-cpp-bench> <guillotine-compare> [--out results.json]
//                           [--modes warm,cold] [--quick] [--filter substr]
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);
const [dir, cppBin, zigBin] = args;
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : fallback;
};
const quick = args.includes('--quick');
const modes = opt('--modes', 'warm,cold').split(',');
const filter = opt('--filter', '');
const outPath = opt('--out', '');
const zigEngine = opt('--zig-engine', 'guillotine');
const cppEngine = opt('--cpp-engine', 'guillotine-cpp');
const rounds = Number(opt('--rounds', '1'));

const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
const sampling = quick
  ? ['--warmup', '2', '--min-samples', '3', '--max-samples', '5', '--target-ms', '50']
  : ['--warmup', '20', '--min-samples', '15', '--max-samples', '200', '--target-ms', '1500'];

function run(bin, engine, file, mode) {
  try {
    const out = execFileSync(bin, ['--workload', file, '--engine', engine, '--mode', mode, ...sampling], {
      encoding: 'utf8',
      maxBuffer: 1 << 28,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const line = out.trim().split('\n').pop();
    return JSON.parse(line);
  } catch (e) {
    const out = (e.stdout || '').trim().split('\n').pop();
    try {
      return JSON.parse(out);
    } catch {
      return { status: 'crashed', reason: String(e.message).slice(0, 300) };
    }
  }
}

const best = (a, b) => (!a || (b.status === 'ok' && b.median_ns < a.median_ns) ? b : a);
const rows = [];
let mismatches = 0;
for (const w of manifest.workloads) {
  if (filter && !w.name.includes(filter)) continue;
  const file = path.join(dir, w.file);
  for (const mode of modes) {
    let cpp, zig;
    // Interleave the engines round by round so machine noise hits both alike.
    for (let r = 0; r < rounds; r++) {
      cpp = best(cpp, run(cppBin, cppEngine, file, mode));
      zig = best(zig, run(zigBin, zigEngine, file, mode));
    }
    const ok =
      cpp.status === 'ok' && zig.status === 'ok' && cpp.success === true && zig.success === true &&
      cpp.gas_used === zig.gas_used && cpp.output_hex === zig.output_hex;
    if (!ok) mismatches++;
    rows.push({
      workload: w.name, category: w.category, hardfork: w.hardfork, mode, parity: ok,
      gas_used: zig.gas_used ?? null, cpp_gas_used: cpp.gas_used ?? null,
      cpp_status: cpp.status, zig_status: zig.status, cpp_reason: cpp.reason, zig_reason: zig.reason,
      output_bytes: zig.output_hex ? (zig.output_hex.length - 2) / 2 : null,
      cpp_median_ns: cpp.median_ns ?? null, zig_median_ns: zig.median_ns ?? null,
      cpp_min_ns: cpp.min_ns ?? null, zig_min_ns: zig.min_ns ?? null,
      cpp_samples: cpp.samples ?? null, zig_samples: zig.sample_count ?? null,
    });
    const ratio = cpp.median_ns && zig.median_ns ? (zig.median_ns / cpp.median_ns).toFixed(2) : '-';
    console.log(
      `${ok ? 'OK  ' : 'DIFF'} ${mode.padEnd(4)} ${w.name.padEnd(26)} gas zig=${zig.gas_used ?? '-'} cpp=${cpp.gas_used ?? '-'}` +
        ` median zig=${zig.median_ns ?? '-'}ns cpp=${cpp.median_ns ?? '-'}ns speedup=${ratio}x` +
        (ok ? '' : ` cpp=${cpp.status}:${cpp.reason ?? ''} zig=${zig.status}:${zig.reason ?? ''}` +
          (cpp.output_hex !== zig.output_hex ? ' OUTPUT-DIFFERS' : '')),
    );
  }
}

const geomean = (xs) => (xs.length ? Math.exp(xs.reduce((a, x) => a + Math.log(x), 0) / xs.length) : NaN);
for (const mode of modes) {
  const rs = rows.filter((r) => r.mode === mode && r.parity && r.cpp_median_ns > 0 && r.zig_median_ns > 0);
  const g = geomean(rs.map((r) => r.zig_median_ns / r.cpp_median_ns));
  const wins = rs.filter((r) => r.cpp_median_ns < r.zig_median_ns).length;
  console.log(`GEOMEAN ${mode}: guillotine-cpp is ${g.toFixed(3)}x the speed of Zig guillotine over ${rs.length} workloads (faster on ${wins})`);
}
console.log(`PARITY SUMMARY: checked=${rows.length} mismatches=${mismatches}`);
if (outPath) fs.writeFileSync(outPath, JSON.stringify({ rows }, null, 1));
process.exit(mismatches === 0 ? 0 : 1);
