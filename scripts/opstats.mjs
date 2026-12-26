// Aggregates executed-opcode n-gram statistics over the benchmark workloads to rank
// superinstruction candidates. Needs a bench binary built with -DGUILLOTINE_OPSTATS=ON.
//
//   node scripts/opstats.mjs <workloads dir> <stats bench binary> [top N]
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const [dir, bin, topArg] = process.argv.slice(2);
const top = Number(topArg || 60);
const names = {};
const base = {
  0x00: 'STOP', 0x01: 'ADD', 0x02: 'MUL', 0x03: 'SUB', 0x04: 'DIV', 0x05: 'SDIV', 0x06: 'MOD', 0x07: 'SMOD',
  0x08: 'ADDMOD', 0x09: 'MULMOD', 0x0a: 'EXP', 0x0b: 'SIGNEXTEND', 0x10: 'LT', 0x11: 'GT', 0x12: 'SLT', 0x13: 'SGT',
  0x14: 'EQ', 0x15: 'ISZERO', 0x16: 'AND', 0x17: 'OR', 0x18: 'XOR', 0x19: 'NOT', 0x1a: 'BYTE', 0x1b: 'SHL',
  0x1c: 'SHR', 0x1d: 'SAR', 0x1e: 'CLZ', 0x20: 'KECCAK256', 0x30: 'ADDRESS', 0x31: 'BALANCE', 0x32: 'ORIGIN',
  0x33: 'CALLER', 0x34: 'CALLVALUE', 0x35: 'CALLDATALOAD', 0x36: 'CALLDATASIZE', 0x37: 'CALLDATACOPY',
  0x38: 'CODESIZE', 0x39: 'CODECOPY', 0x3a: 'GASPRICE', 0x3b: 'EXTCODESIZE', 0x3c: 'EXTCODECOPY',
  0x3d: 'RETURNDATASIZE', 0x3e: 'RETURNDATACOPY', 0x3f: 'EXTCODEHASH', 0x40: 'BLOCKHASH', 0x41: 'COINBASE',
  0x42: 'TIMESTAMP', 0x43: 'NUMBER', 0x44: 'PREVRANDAO', 0x45: 'GASLIMIT', 0x46: 'CHAINID', 0x47: 'SELFBALANCE',
  0x48: 'BASEFEE', 0x49: 'BLOBHASH', 0x4a: 'BLOBBASEFEE', 0x50: 'POP', 0x51: 'MLOAD', 0x52: 'MSTORE',
  0x53: 'MSTORE8', 0x54: 'SLOAD', 0x55: 'SSTORE', 0x56: 'JUMP', 0x57: 'JUMPI', 0x58: 'PC', 0x59: 'MSIZE',
  0x5a: 'GAS', 0x5b: 'JUMPDEST', 0x5c: 'TLOAD', 0x5d: 'TSTORE', 0x5e: 'MCOPY', 0x5f: 'PUSH0', 0xf0: 'CREATE',
  0xf1: 'CALL', 0xf2: 'CALLCODE', 0xf3: 'RETURN', 0xf4: 'DELEGATECALL', 0xf5: 'CREATE2', 0xfa: 'STATICCALL',
  0xfd: 'REVERT', 0xfe: 'INVALID', 0xff: 'SELFDESTRUCT',
};
for (let i = 0; i < 256; i++) {
  if (base[i]) names[i] = base[i];
  else if (i >= 0x60 && i <= 0x7f) names[i] = 'PUSH' + (i - 0x5f);
  else if (i >= 0x80 && i <= 0x8f) names[i] = 'DUP' + (i - 0x7f);
  else if (i >= 0x90 && i <= 0x9f) names[i] = 'SWAP' + (i - 0x8f);
  else if (i >= 0xa0 && i <= 0xa4) names[i] = 'LOG' + (i - 0xa0);
  else names[i] = '0x' + i.toString(16);
}
// Collapse PUSH1..PUSH8 into PUSHs (fits 64 bits) and PUSH9..32 into PUSHw for ranking.
const cls = (o) => (o >= 0x60 && o <= 0x67 ? 'PUSHs' : o >= 0x68 && o <= 0x7f ? 'PUSHw' : names[o]);

const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
const uni = new Map(), bi = new Map(), tri = new Map();
const add = (m, k, v) => m.set(k, (m.get(k) || 0) + v);
let used = 0;
const failed = [];
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'guillotine-stats-'));
function checkCounts(entries, maxKey) {
  if (!Array.isArray(entries)) throw new Error('missing counts');
  let sum = 0;
  const keys = new Set();
  for (const [key, count] of entries) {
    if (!Number.isSafeInteger(key) || key < 0 || key > maxKey || keys.has(key) ||
        !Number.isSafeInteger(count) || count < 1) throw new Error('invalid counts');
    keys.add(key);
    sum += count;
  }
  return sum;
}
function collect(w, out) {
  const result = JSON.parse(execFileSync(bin, ['--workload', path.join(dir, w.file), '--engine', 'guillotine-cpp-tier0',
    '--mode', 'warm', '--warmup', '0', '--iterations', '1', '--target-ms', '1'],
    { env: { ...process.env, GUILLOTINE_OPSTATS_OUT: out }, encoding: 'utf8' }));
  if (!result.success || result.status !== 'ok') throw new Error('benchmark failed');
  const j = JSON.parse(fs.readFileSync(out, 'utf8'));
  const ops = checkCounts(j.unigrams, 255);
  const pairs = checkCounts(j.bigrams, 65535);
  const triples = checkCounts(j.trigrams, 16777215);
  if (ops !== j.total || pairs > ops || triples > pairs ||
      (ops && pairs === ops) || (pairs && triples === pairs) || pairs - triples > ops - pairs)
    throw new Error('inconsistent totals');
  // Empty accounts and precompiles can legitimately execute no opcodes.
  if (!ops) {
    console.log(w.name + ': 0 opcodes');
    return;
  }
  used++;
  if ((process.env.PER_WORKLOAD || '').split(',').includes(w.name)) {
    const u = new Map(), t = new Map();
    for (const [op, count] of j.unigrams) add(u, names[op], count / ops);
    for (const [key, count] of j.trigrams) {
      const a = (key >> 16) & 255, b = (key >> 8) & 255, c = key & 255;
      add(t, `${cls(a)} ${cls(b)} ${cls(c)}`, count / j.total);
    }
    const line = (m, n) => [...m.entries()].sort((x, y) => y[1] - x[1]).slice(0, n)
      .map(([k, v]) => `${k}=${(100 * v).toFixed(1)}%`).join('  ');
    console.log(`\n## ${w.name}: ${j.total} opcodes\n  ops: ${line(u, 28)}\n  tri: ${line(t, 18)}`);
  }
  for (const [op, count] of j.unigrams) add(uni, cls(op), count / ops);
  for (const [key, count] of j.bigrams)
    add(bi, [key >> 8, key & 255].map(cls).join(' '), count / ops);
  for (const [key, count] of j.trigrams) {
    const a = (key >> 16) & 255, b = (key >> 8) & 255, c = key & 255;
    const share = count / j.total;
    add(tri, `${cls(a)} ${cls(b)} ${cls(c)}`, share);
  }
}
try {
  for (const [i, w] of manifest.workloads.entries()) {
    try {
      collect(w, path.join(scratch, i + '.json'));
    } catch (e) {
      failed.push(w.name);
      console.error(w.name + ': ' + e.message);
    }
  }
} finally {
  fs.rmSync(scratch, { recursive: true, force: true });
}
if (failed.length || !used) {
  console.error('Incomplete opcode census. Failed workloads: ' + failed.join(', ') + '. Counted: ' + used);
  process.exit(1);
}
const show = (title, m) => {
  console.log(`\n== ${title} (mean share of executed opcodes over ${used} workloads)`);
  [...m.entries()].sort((x, y) => y[1] - x[1]).slice(0, top)
    .forEach(([k, v]) => console.log(`${(100 * v / used).toFixed(2).padStart(6)}%  ${k}`));
};
show('opcodes', uni);
show('bigrams', bi);
show('trigrams', tri);
