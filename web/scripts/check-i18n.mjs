import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const i18nDir = path.resolve(import.meta.dirname, '../src/i18n');
const files = fs
  .readdirSync(i18nDir)
  .filter((f) => f.endsWith('.js') && f !== 'index.js')
  .sort();

function flattenKeys(obj, prefix = '') {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    const full = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      Object.assign(out, flattenKeys(v, full));
    } else {
      out[full] = String(v ?? '');
    }
  }
  return out;
}

function placeholders(str) {
  return [...str.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]).sort().join(',');
}

const loaded = {};
for (const f of files) {
  const mod = await import(pathToFileURL(path.join(i18nDir, f)).href);
  loaded[f] = flattenKeys(mod.default);
}

const baseFile = 'en.js';
const baseMap = loaded[baseFile];
const baseKeys = Object.keys(baseMap).sort();
let failures = 0;

for (const f of files) {
  const cur = loaded[f];
  const curKeys = Object.keys(cur).sort();
  const missing = baseKeys.filter((k) => !(k in cur));
  const extra = curKeys.filter((k) => !(k in baseMap));
  const empty = curKeys.filter((k) => !cur[k].trim());
  const badPh = baseKeys.filter(
    (k) => k in cur && placeholders(baseMap[k]) !== placeholders(cur[k])
  );
  if (missing.length || extra.length || empty.length || badPh.length) {
    failures += 1;
    console.error(`[i18n] ${f}:`);
    if (missing.length) console.error('  missing:', missing.join(', '));
    if (extra.length) console.error('  extra:', extra.join(', '));
    if (empty.length) console.error('  empty:', empty.join(', '));
    if (badPh.length) console.error('  placeholder mismatch:', badPh.join(', '));
  }
}

if (failures > 0) {
  process.exit(1);
}
console.log(`i18n parity OK: ${files.length} locales x ${baseKeys.length} keys`);
