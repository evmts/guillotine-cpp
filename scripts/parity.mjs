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

if (!Number.isSafeInteger(rounds) || rounds < 1) throw new Error('rounds must be a positive integer');
const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
const sampling = quick
  ? ['--warmup', '2', '--min-samples', '3', '--max-samples', '5', '--target-ms', '50']
  : ['--warmup', '20', '--min-samples', '15', '--max-samples', '200', '--target-ms', '1500'];
const minSamples = Number(sampling[sampling.indexOf('--min-samples') + 1]);
const maxSamples = Number(sampling[sampling.indexOf('--max-samples') + 1]);

function run(bin, engine, file, mode) {
  try {
    const out = execFileSync(bin, ['--workload', file, '--engine', engine, '--mode', mode, ...sampling], {
      encoding: 'utf8',
      maxBuffer: 1 << 28,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const line = out.trim().split('\n').pop();
    const row = JSON.parse(line);
    if (!row || typeof row !== 'object' || Array.isArray(row)) throw new Error('expected one measurement object');
    const count = row.sample_count ?? row.samples;
    if (!Number.isSafeInteger(count) || count < minSamples || count > maxSamples ||
        ('samples' in row && row.samples !== count) || ('sample_count' in row && row.sample_count !== count)) {
      return { ...row, status: 'invalid', reason: 'sample count outside requested bounds or inconsistent' };
    }
    return row;
  } catch (e) {
    return { status: 'crashed', reason: String(e.stderr || e.stdout || e.message).trim().slice(-300) };
  }
}

const medianRun = (runs) => [...runs].sort((a, b) => a.median_ns - b.median_ns)[Math.floor((runs.length - 1) / 2)];
const valid = (r, workload, mode, engine) => r.workload === workload.name && r.hardfork === workload.hardfork &&
  r.mode === mode && r.engine === engine && r.status === 'ok' && r.success === true && Number.isSafeInteger(r.gas_used) &&
  r.gas_used >= 0 && /^0x(?:[a-f0-9]{2})*$/.test(r.output_hex) && Number.isFinite(r.median_ns) && r.median_ns > 0;
const agrees = (a, b) => a.gas_used === b.gas_used && a.output_hex === b.output_hex;
if (new Set(manifest.workloads.map(w => w.name)).size !== manifest.workloads.length ||
    new Set(manifest.workloads.map(w => w.file)).size !== manifest.workloads.length)
  throw new Error('duplicate workload in manifest');
const rows = [];
let mismatches = 0;
let failedRounds = 0;
for (const w of manifest.workloads) {
  if (filter && !w.name.includes(filter)) continue;
  const file = path.join(dir, w.file);
  for (const mode of modes) {
    const cppRuns = [], zigRuns = [];
    let ok = true;
    for (let r = 0; r < rounds; r++) {
      if (r % 2 === 0) {
        cppRuns.push(run(cppBin, cppEngine, file, mode));
        zigRuns.push(run(zigBin, zigEngine, file, mode));
      } else {
        zigRuns.push(run(zigBin, zigEngine, file, mode));
        cppRuns.push(run(cppBin, cppEngine, file, mode));
      }
      const cpp = cppRuns[r], zig = zigRuns[r];
      if (!valid(cpp, w, mode, cppEngine) || !valid(zig, w, mode, zigEngine) || !agrees(cpp, zig) || !agrees(cpp, cppRuns[0])) {
        ++failedRounds;
        ok = false;
        console.error(`DIFF ${w.name} ${mode} round ${r + 1}: C++ ${cpp.reason ?? cpp.gas_used}, Zig ${zig.reason ?? zig.gas_used}`);
      }
    }
    const cpp = medianRun(cppRuns), zig = medianRun(zigRuns);
    if (!ok) mismatches++;
    rows.push({
      cpp_round_ns: cppRuns.map(r => r.median_ns), zig_round_ns: zigRuns.map(r => r.median_ns),
      workload: w.name, category: w.category, hardfork: w.hardfork, mode, parity: ok,
      gas_used: zig.gas_used ?? null, cpp_gas_used: cpp.gas_used ?? null,
      cpp_status: cpp.status, zig_status: zig.status, cpp_reason: cpp.reason, zig_reason: zig.reason,
      output_bytes: zig.output_hex ? (zig.output_hex.length - 2) / 2 : null,
      cpp_median_ns: cpp.median_ns ?? null, zig_median_ns: zig.median_ns ?? null,
      cpp_min_ns: cpp.min_ns ?? null, zig_min_ns: zig.min_ns ?? null,
      cpp_samples: cpp.samples ?? null, zig_samples: zig.sample_count ?? null,
    });
    const ratio = ok && cpp.median_ns && zig.median_ns ? (zig.median_ns / cpp.median_ns).toFixed(2) : '-';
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
  if (!rs.length || rs.length !== rows.filter(r => r.mode === mode).length) continue;
  const g = geomean(rs.map((r) => r.zig_median_ns / r.cpp_median_ns));
  const wins = rs.filter((r) => r.cpp_median_ns < r.zig_median_ns).length;
  console.log(`GEOMEAN ${mode}: guillotine-cpp is ${g.toFixed(3)}x the speed of Zig guillotine over ${rs.length} workloads (faster on ${wins})`);
}
const totalRounds = rows.length * rounds;
console.log(`PAIRED ROUNDS: passed=${totalRounds - failedRounds} failed=${failedRounds} total=${totalRounds}`);
console.log(`PARITY SUMMARY: checked=${rows.length} mismatches=${mismatches}`);
if (outPath) fs.writeFileSync(outPath, JSON.stringify({ rows }, null, 1));

// Optional Markdown report: per-mode tables, per-category and overall geometric means.
const mdPath = opt('--md', '');
if (mdPath) {
  const fmt = (ns) => {
    if (ns == null) return '-';
    if (ns >= 1e6) return (ns / 1e6).toFixed(2) + ' ms';
    if (ns >= 1e3) return (ns / 1e3).toFixed(2) + ' us';
    return ns.toFixed(0) + ' ns';
  };
  const lines = [];
  for (const mode of modes) {
    const rs = rows.filter((r) => r.mode === mode);
    const good = rs.filter((r) => r.parity && r.cpp_median_ns > 0 && r.zig_median_ns > 0);
    lines.push(`### ${mode} mode`, '');
    lines.push('| Category | Workloads | guillotine-cpp faster on | Geomean speed vs Zig Guillotine |', '| --- | ---: | ---: | ---: |');
    const cats = [...new Set(rs.map((r) => r.category))];
    const categories = good.length && good.length === rs.length ? [...cats, null] : [];
    if (!categories.length) lines.push('| **incomplete parity** | - | - | - |');
    for (const c of categories) {
      const sel = good.filter((r) => c === null || r.category === c);
      const g = geomean(sel.map((r) => r.zig_median_ns / r.cpp_median_ns));
      lines.push(`| ${c ?? '**all**'} | ${sel.length} | ${sel.filter((r) => r.cpp_median_ns < r.zig_median_ns).length} | ${c === null ? '**' : ''}${g.toFixed(2)}x${c === null ? '**' : ''} |`);
    }
    lines.push('', '| Workload | Category | Fork | Gas used | Parity | Zig Guillotine | guillotine-cpp | Speed vs Zig |', '| --- | --- | --- | ---: | :---: | ---: | ---: | ---: |');
    for (const r of rs) {
      const ratio = r.parity && r.cpp_median_ns && r.zig_median_ns ? (r.zig_median_ns / r.cpp_median_ns).toFixed(2) + 'x' : '-';
      lines.push(`| ${r.workload} | ${r.category} | ${r.hardfork} | ${r.gas_used ?? '-'} | ${r.parity ? 'exact' : 'MISMATCH'} | ${fmt(r.zig_median_ns)} | ${fmt(r.cpp_median_ns)} | ${ratio} |`);
    }
    lines.push('');
  }
  lines.push(`Parity: ${rows.length - mismatches} of ${rows.length} workload/mode pairs match on success, gas used, and output bytes.`);
  fs.writeFileSync(mdPath, lines.join('\n') + '\n');
}
const expected = Number(opt('--expect-pairs', rows.length));
process.exit(rows.length > 0 && rows.length === expected && mismatches === 0 ? 0 : 1);
