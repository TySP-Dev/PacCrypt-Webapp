// Zips web/dist into ../web.zip with index.html at the zip root (Patchwork build layout).
import { execFileSync } from 'node:child_process';
import { rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
const dist = fileURLToPath(new URL('../dist', import.meta.url));
const out = fileURLToPath(new URL('../../web.zip', import.meta.url));
rmSync(out, { force: true });
execFileSync('zip', ['-r', '-X', '-q', out, '.', '-x', '.*', '-x', '__MACOSX/*'], {
  cwd: dist,
  stdio: 'inherit',
});
console.log(`wrote ${out}`);
