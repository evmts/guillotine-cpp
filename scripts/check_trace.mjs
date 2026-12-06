// Run inside Cloudflare after building the benchmark CLI.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'guillotine-trace-'));
const bin = './build/guillotine-cpp-bench';
const addr = n => '0x' + n.padStart(40, '0');
const uint = n => Number.isSafeInteger(n) && n >= 0;
const word = /^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/;
const name = 'canonical "trace"';
function workload(code, child = '00', hardfork = 'OSAKA', gas = 500000) {
  const file = join(dir, 'workload.json');
  writeFileSync(file, JSON.stringify({
    name, hardfork,
    block: { gas_limit: 1000000, chain_id: 1 },
    accounts: [
      { address: addr('aa'), balance: '0x100000000', nonce: 0 },
      { address: addr('cc'), code: '0x' + code, storage: [['0x0', '0x1']] },
      { address: addr('dd'), code: '0x' + child },
    ],
    tx: { caller: addr('aa'), to: addr('cc'), gas_limit: gas, gas_price: 0 },
  }));
  return file;
}
function observe(file, flag, mode, stdout) {
  const dest = stdout ? '-' : join(dir, 'observations');
  const out = execFileSync(bin, ['--workload', file, flag, dest, '--mode', mode], { encoding: 'utf8' });
  return stdout ? out : readFileSync(dest, 'utf8');
}
function steps(file, stdout = true) {
  const lines = observe(file, '--trace', 'cold', stdout).trimEnd().split('\n').map(s => JSON.parse(s));
  const summary = lines.pop();
  assert.equal(summary.summary, true);
  assert.equal(summary.engine, 'guillotine-cpp');
  assert.equal(summary.workload, name);
  assert.equal(summary.steps, lines.length);
  assert(uint(summary.gas_used));
  for (const [i, s] of lines.entries()) {
    assert.equal(s.step, i);
    assert(uint(s.pc) && uint(s.op) && s.op <= 255 && /^[A-Z][A-Z0-9]*$/.test(s.opName));
    assert(uint(s.gas) && uint(s.gasCost) && uint(s.depth) && s.depth > 0);
    assert(uint(s.memSize) && s.memSize % 32 === 0 && uint(s.refund));
    assert([0, 1].includes(s.tier) && Array.isArray(s.stack) && s.stack.every(w => word.test(w)));
  }
  return { summary, lines };
}
function profile(file, mode, trace, stdout = true) {
  const p = JSON.parse(observe(file, '--trace-profile', mode, stdout));
  assert.equal(p.schema_version, 1);
  assert.equal(p.mode, mode);
  for (const k of ['engine', 'workload', 'output_hex', 'gas_used', 'success'])
    assert.equal(p[k], trace.summary[k], k);
  for (const k of ['total_evm_ops', 'total_dispatches', 'tier0_ops', 'tier1_ops', 'tier_promotions',
    'blocks_compiled', 'compile_ns', 'jumpdest_proofs', 'sload_count', 'sstore_count', 'tload_count',
    'tstore_count', 'keccak_count', 'call_count', 'create_count', 'log_count'])
    assert(uint(p[k]), k);
  assert(uint(p.wall_ns) && p.wall_ns > 0);
  assert.equal(p.total_evm_ops, trace.lines.length);
  assert.equal(p.tier0_ops + p.tier1_ops, p.total_evm_ops);
  for (const k of ['top_opcodes', 'top_fusions', 'top_trigrams']) {
    assert(Array.isArray(p[k]), k);
    for (const [label, count] of p[k]) assert(typeof label === 'string' && uint(count) && count > 0);
  }
  return p;
}

try {
  const file = workload('6101235f525f54505f5f5560025f5d5f5c505f5f20505f5fa0' +
    '5f5f5f5f60dd61fffffa505f5f5f5f600461fffffa5060205ff3', '600f60f0015f5260205ff3');
  const t = steps(file);
  assert.deepEqual(t.lines.slice(0, 4).map(s => [s.pc, s.opName, s.stack, s.memSize]), [
    [0, 'PUSH2', [], 0], [3, 'PUSH0', ['0x123'], 0], [4, 'MSTORE', ['0x123', '0x0'], 0],
    [5, 'PUSH0', [], 32],
  ]);
  assert.equal(t.lines[0].gas, 479000);
  assert.equal(t.lines[0].gasCost, 3);
  assert.equal(t.lines[1].gas, 478997);
  assert.equal(t.lines.find(s => s.pc === 11 && s.depth === 1).refund, 4800);
  assert.deepEqual(t.lines.filter(s => s.depth === 2 && s.opName === 'ADD').map(s => s.stack),
    [['0xf', '0xf0']]);
  assert.equal(t.summary.success, true);
  assert.equal(t.summary.output_hex, '0x' + '123'.padStart(64, '0'));
  for (const mode of ['warm', 'cold']) {
    const p = profile(file, mode, t, mode === 'cold');
    for (const k of ['sload', 'sstore', 'tload', 'tstore', 'keccak', 'log'])
      assert.equal(p[k + '_count'], 1, k);
    assert.equal(p.call_count, 2);
    assert.equal(p.create_count, 0);
    assert.equal(p.precompile_calls['0x04'], 1);
    const trigrams = new Map(p.top_trigrams);
    assert.equal(trigrams.get('PUSH1,PUSH1,ADD'), 1); // child frame
    assert.equal(trigrams.get('PUSH2,STATICCALL,POP'), 2); // caller resumes
    assert(!trigrams.has('STATICCALL,PUSH1,PUSH1')); // no cross-frame triples
  }

  const loop = workload('5f60645b801560145780910190600190036003565b505f5260205ff3');
  const loopTrace = steps(loop, false);
  for (const mode of ['cold', 'warm']) {
    const p = profile(loop, mode, loopTrace);
    assert(p.tier1_ops > 0 && p.top_fusions.length > 0 && p.total_dispatches < p.total_evm_ops);
    if (mode === 'cold') assert(p.blocks_compiled > 0 && p.compile_ns > 0 && p.tier_promotions > 0);
    const expected = Object.create(null);
    const names = loopTrace.lines.map(s => s.opName);
    for (let i = 2; i < names.length; i++) {
      const key = names.slice(i - 2, i + 1).join(',');
      expected[key] = (expected[key] || 0) + 1;
    }
    assert(p.top_trigrams.length > 0);
    for (const [key, count] of p.top_trigrams) assert.equal(count, expected[key], key);
  }

  const revert = workload('60ab5f5360015ffd');
  const rejected = steps(revert);
  assert.equal(rejected.summary.success, false);
  assert.equal(rejected.summary.output_hex, '0xab');
  profile(revert, 'warm', rejected);
  // With two gas, raw POP underflows immediately. The scheduled block's five-gas
  // precharge runs out first. Both exceptional halts consume all transaction gas.
  const failedBlock = workload('500100', '00', 'OSAKA', 21002);
  const failed = steps(failedBlock);
  assert.deepEqual(failed.lines.map(s => s.opName), ['POP']);
  assert.equal(failed.summary.success, false);
  assert.equal(failed.summary.gas_used, 21002);
  profile(failedBlock, 'warm', failed);

  const disabled = workload('1e', '00', 'CANCUN');
  const invalidFork = steps(disabled);
  assert.deepEqual(invalidFork.lines.map(s => [s.op, s.opName, s.gasCost]), [[0x1e, 'CLZ', 0]]);
  assert.equal(invalidFork.summary.success, false);
  profile(disabled, 'warm', invalidFork);

  console.log('Canonical trace and profile checks passed');
} finally {
  rmSync(dir, { recursive: true, force: true });
}
