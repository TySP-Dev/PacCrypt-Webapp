// Guards for web/dist (PLAN §10). Exits non-zero on any violation.
import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { join, relative, extname } from 'node:path';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { validateManifest } from './manifest.mjs';

const dist = fileURLToPath(new URL('../dist', import.meta.url));
const BUDGET_GZIP = Number(process.env.BUNDLE_BUDGET_BYTES ?? 3 * 1024 * 1024);
// The one outside address the app may name. It is only loaded for people who chose Patchwork.
const SDK_URL = 'https://patchworklabs.app/sdk/v1/patchwork.js';
// Strings that look like URLs but never cause a request: XML namespaces and React's error-decoder link.
const URL_ALLOW = [
  /^https?:\/\/www\.w3\.org\//,
  /^https:\/\/react\.dev\/errors\//,
  /^https:\/\/reactjs\.org\/docs\/error-decoder/,
];

const failures = [];
const warnings = [];
const fail = (m) => failures.push(m);

if (!existsSync(join(dist, 'index.html'))) fail('dist/index.html is missing');

const files = [];
(function walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else files.push(p);
  }
})(dist);

if (existsSync(join(dist, '__pw'))) fail('dist/__pw/ exists: the Patchwork SDK must never be bundled');
const ALLOWED_EXT = new Set([
  '.html',
  '.js',
  '.mjs',
  '.css',
  '.json',
  '.wasm',
  '.txt',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.avif',
  '.ico',
  '.svg',
  '.mp3',
  '.ogg',
  '.wav',
  '.woff',
  '.woff2',
]);
let gzTotal = 0;
for (const f of files) {
  const rel = relative(dist, f);
  const ext = extname(f).toLowerCase();
  if (ext === '.map') fail(`source map shipped: ${rel}`);
  if (['.ts', '.tsx', '.jsx'].includes(ext)) fail(`source file shipped: ${rel}`);
  if (/reverse-ui/i.test(rel)) fail(`reverse-ui path in build: ${rel}`);
  if (!ALLOWED_EXT.has(ext)) fail(`file type not allowed by Patchwork: ${rel}`);
  const buf = readFileSync(f);
  gzTotal += gzipSync(buf).length;
  if (['.html', '.js', '.mjs', '.css'].includes(ext)) {
    const text = buf.toString('utf8');
    if (/sourceMappingURL=/.test(text)) fail(`sourceMappingURL comment in ${rel}`);
    if (/@reverse-ui\/|packages\/react\/src\/components/.test(text)) fail(`Reverse UI source path in ${rel}`);
    for (const m of text.matchAll(/https?:\/\/[^\s"'`)<>\\]+/g)) {
      if (m[0] === SDK_URL && ext === '.js') continue;
      if (URL_ALLOW.some((r) => r.test(m[0]))) continue;
      fail(`external URL in ${rel}: ${m[0]}`);
    }
    if (ext === '.html') {
      for (const m of text.matchAll(/\b(?:src|href)\s*=\s*["']([^"']+)["']/g)) {
        const u = m[1];
        if (u.startsWith('/') || /^[a-z]+:/i.test(u)) fail(`absolute or external reference in ${rel}: ${u}`);
      }
      // Loading it for everyone would run Patchwork's code beside vaults that never use Patchwork.
      if (text.includes('patchwork.js')) fail(`${rel} loads the Patchwork SDK up front`);
      if (/<form[\s>]/i.test(text)) fail(`<form> in ${rel}`);
    }
    if (ext === '.css')
      for (const m of text.matchAll(/url\(\s*["']?\//g)) fail(`absolute url() in ${rel}: ${m[0]}`);
    if (ext === '.js') {
      if (/["'`]\/assets\//.test(text)) fail(`absolute /assets/ path in ${rel}`);
      // Things the Patchwork frame blocks or the scanner flags (REVIEWER-NOTES.md promises none ship).
      const banned = text.match(
        /\b(?:window\.)?(?:alert|confirm|prompt)\s*\(|\bwindow\.open\s*\(|\btop\.location\b|\bdocument\.cookie\b|serviceWorker\.register|\beval\s*\(|\bnew Function\s*\(/,
      );
      if (banned) fail(`blocked or scanner-flagged API in ${rel}: ${banned[0]}`);
    }
  }
}

const mf = join(dist, 'patchwork.json');
if (!existsSync(mf)) fail('dist/patchwork.json is missing');
else {
  try {
    const raw = readFileSync(mf, 'utf8');
    if (raw.length > 64 * 1024) fail('patchwork.json over 64 KB');
    const manifest = JSON.parse(raw);
    for (const e of validateManifest(manifest)) fail(`patchwork.json: ${e}`);
    for (const a of manifest.achievements ?? [])
      if (a.icon && !existsSync(join(dist, a.icon))) fail(`achievement ${a.id}: ${a.icon} is missing`);
  } catch (e) {
    fail(`patchwork.json is not valid JSON: ${e.message}`);
  }
}

if (files.length > 5000) fail(`too many files: ${files.length}`);
console.log(
  `dist: ${files.length} files, ${(gzTotal / 1024).toFixed(1)} KiB gzipped (budget ${(BUDGET_GZIP / 1024).toFixed(0)} KiB)`,
);
if (gzTotal > BUDGET_GZIP) fail('bundle over budget');
for (const w of warnings) console.warn(`WARN ${w}`);
if (failures.length) {
  for (const f of failures) console.error(`FAIL ${f}`);
  process.exit(1);
}
console.log('dist guards passed');
