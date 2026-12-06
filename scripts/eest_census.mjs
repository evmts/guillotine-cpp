// Census of EEST state-test fixtures: post-fork histogram, exception strings, key sets.
import fs from 'node:fs';
import path from 'node:path';
const root = process.argv[2];
const forks = {}, exc = {}, envKeys = {}, txKeys = {}, topKeys = {}, postKeys = {}, cfgKeys = {};
let files = 0, tests = 0;
const bump = (o, k) => { o[k] = (o[k] || 0) + 1; };
function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p);
    else if (e.name.endsWith('.json')) {
      files++;
      const j = JSON.parse(fs.readFileSync(p, 'utf8'));
      for (const [, t] of Object.entries(j)) {
        tests++;
        for (const k of Object.keys(t)) bump(topKeys, k);
        for (const k of Object.keys(t.env || {})) bump(envKeys, k);
        for (const k of Object.keys(t.transaction || {})) bump(txKeys, k);
        for (const k of Object.keys(t.config || {})) bump(cfgKeys, k);
        for (const [f, arr] of Object.entries(t.post || {})) {
          forks[f] = (forks[f] || 0) + arr.length;
          for (const c of arr) {
            for (const k of Object.keys(c)) bump(postKeys, k);
            if (c.expectException) bump(exc, f + ' :: ' + c.expectException);
          }
        }
      }
    }
  }
}
walk(root);
console.log(JSON.stringify({ files, tests, forks, topKeys, envKeys, txKeys, cfgKeys, postKeys }, null, 1));
const byExc = {};
for (const [k, v] of Object.entries(exc)) { const e = k.split(' :: ')[1]; byExc[e] = (byExc[e] || 0) + v; }
console.log(JSON.stringify(byExc, null, 1));
