// Offline contract test for the paired C++ and Zig report, including the Markdown output.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

function compare(t, change) {
  const dir = mkdtempSync(join(tmpdir(), 'cpp-parity-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const runner = join(dir, 'runner');
  const markdown = join(dir, 'results.md');
  const workload = { name: 'counter', file: 'counter.json', hardfork: 'OSAKA', category: 'control' };
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify({ workloads: [workload] }));
  writeFileSync(runner, `#!/usr/bin/env node
const engine = process.argv[process.argv.indexOf('--engine') + 1];
const row = { engine, workload: 'counter', hardfork: 'OSAKA', mode: 'warm', status: 'ok',
  success: true, gas_used: 21000, output_hex: '0x', median_ns: 120, sample_count: 3 };
if (engine === 'guillotine-cpp') Object.assign(row, { samples: 3 }, ${JSON.stringify(change)});
console.log(JSON.stringify(row));
`, { mode: 0o755 });
  const result = spawnSync(process.execPath, [join(import.meta.dirname, 'parity.mjs'), dir,
    runner, runner, '--modes', 'warm', '--quick', '--md', markdown], { encoding: 'utf8' });
  assert.ifError(result.error);
  return { ...result, markdown: readFileSync(markdown, 'utf8') };
}

test('paired quick run reports speed only on complete evidence', t => {
  const result = compare(t, {});
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /GEOMEAN warm/);
  assert.match(result.markdown, /1\.00x/);
});

for (const change of [{ samples: 2, sample_count: 2 }, { samples: 4 }, { gas_used: 21001 }]) {
  test('withhold invalid comparison ' + JSON.stringify(change), t => {
    const result = compare(t, change);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stdout, /mismatches=1/);
    assert.doesNotMatch(result.stdout, /GEOMEAN|speedup=1\.00x/);
    assert.match(result.markdown, /MISMATCH/);
    assert.doesNotMatch(result.markdown, /1\.00x|NaNx/);
  });
}
