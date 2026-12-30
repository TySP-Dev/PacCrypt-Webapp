// Packs what Patchwork needs to know about PacCrypt (settings, boards, stats, achievements and
// their icons) into ../sdk-bundle.zip, for Dev Login. No code goes in (PatchworkDOCS/api/external.md).
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateManifest } from './manifest.mjs';

const web = fileURLToPath(new URL('..', import.meta.url));
const out = join(web, '..', 'sdk-bundle.zip');
const manifest = readFileSync(join(web, 'patchwork.json'), 'utf8');
const problems = validateManifest(JSON.parse(manifest));
if (problems.length) {
  for (const p of problems) console.error(`FAIL patchwork.json: ${p}`);
  process.exit(1);
}
const dir = mkdtempSync(join(tmpdir(), 'paccrypt-sdk-'));
writeFileSync(join(dir, 'patchwork.json'), manifest);
cpSync(join(web, 'public', 'icons'), join(dir, 'icons'), { recursive: true });
rmSync(out, { force: true });
execFileSync('zip', ['-r', '-X', '-q', out, '.', '-x', '.*'], { cwd: dir, stdio: 'inherit' });
rmSync(dir, { recursive: true });
console.log(`wrote ${out}`);
