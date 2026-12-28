// Cloudflare regression checks for the CLI boundaries and mocked R2 transport.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, openSync, closeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readChunk, upload } from './r2_put.mjs';

const dir = mkdtempSync(join(tmpdir(), 'guillotine-tools-'));
const file = join(dir, 'case.json');
const bench = './build/guillotine-cpp-bench';
const statsBin = process.argv[2] ?? './build-stats/guillotine-cpp-bench';
const addr = n => '0x' + n.padStart(40, '0');
const name = 'test "quoted" \\ \n\r\t\0' + 'z'.repeat(1024);
const workload = (code = '00') => ({
  name, hardfork: 'OSAKA', block: { gas_limit: 500000 },
  accounts: [{ address: addr('cc'), code: '0x' + code }, {address: addr('dd'), code: '0x60015000'}],
  tx: { caller: addr('aa'), to: addr('cc'), gas_limit: 100000, gas_price: 0 },
});
const write = data => writeFileSync(file, JSON.stringify(data));
function invoke(bin, args, ok = true, env = {}) {
  const r = spawnSync(bin, args, { encoding: 'utf8', env: { ...process.env, ...env } });
  assert.ifError(r.error);
  assert.equal(r.signal, null, r.stderr);
  if (ok) assert.equal(r.status, 0, r.stdout + r.stderr);
  else assert.notEqual(r.status, 0, r.stdout + r.stderr);
  return r;
}
const args = ['--workload', file, '--iterations', '1', '--mode', 'warm'];
function benchmarkChecks() {
  const empty = invoke('./build/guillotine_cpp_tests', ['no_such_case_219697'], false);
  assert.match(empty.stderr, /No tests matched/);
  write(workload());
  const sampling = ['--workload', file, '--target-ms', '0'];
  for (const [flag, value] of [
    ['--min-samples', '2O'], ['--max-samples', '10000001'], ['--iterations', '0'],
    ['--warmup', '-1'], ['--target-ms', '18446744073710'], ['--iterations', '18446744073709551616'],
    ['--max-samples', ' 20'], ['--target-ms', ''], ['--warmup', '+1'],
  ]) {
    const r = invoke(bench, [...sampling, flag, value], false);
    assert.equal(r.status, 2);
    assert.equal(r.stdout, '');
    assert.ok(r.stderr.includes(flag) && r.stderr.includes("'" + value + "'"), r.stderr);
  }
  const reversed = invoke(bench, [...sampling, '--min-samples', '21', '--max-samples', '20'], false);
  assert.equal(reversed.status, 2);
  assert.match(reversed.stderr, /--min-samples 21.*--max-samples 20/);
  const twenty = JSON.parse(invoke(bench, [...sampling, '--min-samples', '20']).stdout);
  assert.equal(twenty.samples, 20);
  assert.equal(twenty.samples_ns.length, 20);
  for (const n of [0, 1, 2, 20]) {
    const flags = [...args, '--warmup', String(n)];
    const sampled = JSON.parse(invoke(bench, flags).stdout);
    assert.equal(sampled.workload, name);
    assert.equal(sampled.warmup_runs, n);
    const profile = JSON.parse(invoke(bench, [...flags, '--trace-profile', '-']).stdout);
    assert.equal(profile.workload, name);
    assert.equal(profile.warmup_runs, n);
    // Preflight is visit one. The measured call promotes only on visit three.
    assert.equal(profile.tier_promotions, n === 1 ? 1 : 0);
    assert.equal(profile.tier1_ops, n === 0 ? 0 : 1);
  }
  const trace = invoke(bench, [...args, '--trace', '-']).stdout.trim().split('\n').map(s => JSON.parse(s));
  assert.equal(trace.at(-1).workload, name);
  write(workload('fe'));
  assert.equal(JSON.parse(invoke(bench, args, false).stdout).workload, name);
  for (const [change, field] of [
    [w => w.accounts[0].code = '0x00gg', /account.code/],
    [w => w.accounts[0].code = '0xabc', /account.code/],
    [w => w.accounts[0].address = '0xz', /account.address/],
    [w => w.tx.value = -1, /tx.value/],
    [w => delete w.tx.caller, /tx.caller/],
    [w => w.tx.gas_limit = '0x10000000000000000', /gas_limit/],
    [w => w.accounts[0].storage = [[1]], /storage/],
  ]) {
    const w = workload();
    change(w);
    write(w);
    assert.match(invoke(bench, args, false).stderr, field);
  }
}

function fixtureChecks() {
  const to = addr('cc');
  // Canonical legacy RLP with r=s=0. A named signature exception must still
  // match, but a field mismatch must fail before the signature is evaluated.
  const raw = 'df808082520894' + to.slice(2) + '80801b8080';
  function fixture() {
    return {
      env: {currentCoinbase: addr('ee'), currentNumber: 1, currentGasLimit: 100000, currentTimestamp: 1,
            currentDifficulty: 1, currentRandom: 0, currentBaseFee: 0, currentExcessBlobGas: 0},
      pre: {}, transaction: {to, sender: addr('aa'), nonce: 0, gasPrice: 0, data: ['0x'], gasLimit: [21000], value: [0]},
      post: {Prague: [{indexes: {data: 0, gas: 0, value: 0}, txbytes: '0x' + raw,
        hash: '0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421',
        logs: '0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347',
        expectException: 'TransactionException.INVALID_SIGNATURE_VRS'}]},
    };
  }
  const run = (data, ok) => {
    write({case: data});
    return invoke('./build/guillotine-cpp-eest', ['--dir', file, '--threads', '1'], ok).stdout;
  };
  assert.match(run(fixture(), true), /passed=1 failed=0 total=1/);
  for (const [change, field] of [
    [(t, c) => c.indexes.data = 1, /data: index out of range/],
    [(t, c) => delete c.indexes.value, /value: expected unsigned case index/],
    [(t, c) => c.indexes.gas = '0', /gas: expected unsigned case index/],
    [(t, c) => c.txbytes = '0x00' + raw, /unsupported type prefix/],
    [(t, c) => c.txbytes = '0xf81f' + raw.slice(2), /invalid RLP/],
    [(t, c) => c.txbytes = '0xe0' + raw.slice(2, -6) + '811b8080', /noncanonical RLP/],
    [t => t.transaction.value[0] = 1, /signed fields differ/],
    [t => t.transaction.data[0] = '0x00ffz0', /data: expected whole hex bytes/],
    [t => delete t.transaction.nonce, /nonce:/],
    [t => t.pre['0xgg'] = {code: '0x', balance: 0, nonce: 0}, /pre account/],
    [t => t.env.currentTimestamp = '0x10000000000000000', /currentTimestamp/],
  ]) {
    const t = fixture();
    change(t, t.post.Prague[0]);
    assert.match(run(t, false), field);
  }
  // A recoverable signature using the r from precompile_ecrecover. The
  // recovered sender is absent, so nonce one must fail validation.
  const signed = fixture();
  delete signed.transaction.sender;
  signed.transaction.nonce = 1;
  const post = signed.post.Prague[0];
  const fields = '018082520894' + to.slice(2) + '8080';
  const rs = 'a073b1693892219d736caba55bdb67216e485557ea6b6af75f37096c9aa6a5a75f01';
  post.txbytes = '0xf83f' + fields + '1b' + rs;
  post.expectException = 'TransactionException.NONCE_MISMATCH_TOO_HIGH';
  assert.match(run(signed, true), /passed=1 failed=0 total=1/);

  // EIP-155 v = 35 + 2 * (2^64 + 1) + parity. The signing chain and
  // chain 1 share their low 64 bits. Only the full ID reaches the nonce check.
  const wideId = '0x10000000000000001';
  for (const v of ['89020000000000000025', '89020000000000000026']) {
    const t = structuredClone(signed);
    const c = t.post.Prague[0];
    c.txbytes = '0xf848' + fields + v + rs;
    t.transaction.chainId = 1;
    c.expectException = 'TransactionException.INVALID_CHAINID';
    assert.match(run(t, true), /passed=1 failed=0 total=1/);

    // An unrelated JSON chainId is still a fixture error.
    t.transaction.chainId = 2;
    assert.match(run(t, false), /txbytes: chain id differs from transaction/);

    t.config = {chainid: wideId};
    t.transaction.chainId = wideId;
    c.expectException = post.expectException;
    assert.match(run(t, true), /passed=1 failed=0 total=1/);
  }

  // A typed transaction has an explicit chain field, which must match the JSON.
  const typed = structuredClone(signed);
  Object.assign(typed.transaction, {chainId: 1, accessLists: [[]]});
  typed.post.Prague[0].txbytes = '0x01f84102' + fields + 'c080' + rs;
  typed.post.Prague[0].expectException = 'TransactionException.INVALID_CHAINID';
  assert.match(run(typed, false), /txbytes: chain id differs from transaction/);

  signed.transaction.value[0] = 1;
  assert.match(run(signed, false), /signed fields differ/);

  const mixed = fixture();
  const valid = mixed.post.Prague[0];
  mixed.post.Prague.unshift({...valid, indexes: {...valid.indexes, data: 1}});
  assert.match(run(mixed, false), /passed=1 failed=1 total=2/);
  for (const field of ['chainId', 'r', 's']) {
    const t = fixture();
    delete t.transaction.gasPrice;
    Object.assign(t.transaction, {maxFeePerGas: 0, maxPriorityFeePerGas: 0,
      authorizationList: [{chainId: 1, address: to, nonce: 0, yParity: 0, r: 1, s: 1,
        [field]: '0x1' + '0'.repeat(64)}]});
    assert(run(t, false).includes('authorization.' + field + ': expected uint256'));
  }
}

function profileChecks() {
  write(workload());
  const out = join(dir, 'counts');
  const stats = {GUILLOTINE_OPSTATS_OUT: out};
  const flags = [...args, '--warmup', '0', '--engine', 'guillotine-cpp-tier0'];
  invoke(bench, flags, false, stats); // ordinary build
  invoke('/bin/bash', ['scripts/perf.sh', 'cold', 'missing'], false, {PATH: dir});
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify({workloads: [{file: 'case.json', name}]}));
  const aggregate = bin => ['scripts/opstats.mjs', dir, bin];
  invoke(process.execPath, aggregate(bench), false);
  invoke(process.execPath, aggregate('/bin/true'), false); // no artifact
  invoke(statsBin, flags, false, {GUILLOTINE_OPSTATS_OUT: dir});
  invoke(process.execPath, aggregate(statsBin));
  for (const code of ['00', '6001', '5f5f5f5f60dd5afa5000']) {
    write(workload(code));
    invoke(statsBin, flags, true, stats);
    const counts = JSON.parse(readFileSync(out, 'utf8'));
    const rows = invoke(bench, [...args, '--trace', '-']).stdout.trim().split('\n').map(s => JSON.parse(s));
    rows.pop();
    assert.equal(counts.total, rows.length);
    for (const [i, key] of ['unigrams', 'bigrams', 'trigrams'].entries()) {
      const expected = new Map(), history = [];
      for (const row of rows) {
        history.length = row.depth + 1;
        const ops = history[row.depth] ??= [];
        ops.push(row.op);
        if (ops.length <= i) continue;
        const id = ops.slice(-i - 1).reduce((x, op) => (x << 8) | op, 0);
        expected.set(id, (expected.get(id) || 0) + 1);
      }
      assert.deepEqual(new Map(counts[key]), expected);
    }
  }
  write(workload('fe'));
  invoke(process.execPath, aggregate(statsBin), false);
}

async function uploadChecks() {
  writeFileSync(file, 'abcdefghij');
  const fd = openSync(file, 'r');
  try { assert.throws(() => readChunk(fd, 8, 3), /EOF/); }
  finally { closeSync(fd); }
  let release, started = 0, settled = false;
  const delayed = new Promise(resolve => { release = resolve; });
  const mock = async (method, url) => {
    if (url.endsWith('create')) return {json: () => ({uploadId: 'mock'})};
    assert.equal(method, 'PUT');
    const partNumber = ++started;
    if (partNumber === 1) throw new Error('part failed');
    await delayed;
    return {json: () => ({partNumber, etag: 'ok'})};
  };
  const pending = assert.rejects(upload(file, 'mock:', mock, 1), /part failed/).then(() => { settled = true; });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(settled, false);
  release();
  await pending;
  assert.equal(started, 4);

  const success = async (method, url, body) => {
    if (url.endsWith('create')) return {json: () => ({uploadId: 'mock'})};
    if (method === 'PUT') {
      const partNumber = Number(url.split('&part=')[1]);
      if (partNumber === 1) await new Promise(resolve => setImmediate(resolve));
      return {json: () => ({partNumber, etag: body.toString()})};
    }
    assert(url.endsWith('&complete'));
    assert.equal(JSON.parse(body).map(p => p.etag).join(''), 'abcdefghij');
    return {text: () => 'complete'};
  };
  assert.equal(await upload(file, 'mock:', success, 3), 'complete');
}

try {
  benchmarkChecks();
  fixtureChecks();
  profileChecks();
  await uploadChecks();
  console.log('Tool checks passed');
} finally {
  rmSync(dir, {recursive: true, force: true});
}
