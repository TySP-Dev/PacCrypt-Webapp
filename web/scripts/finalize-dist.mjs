// Runs after `vite build`: copies patchwork.json next to index.html in dist/.
import { copyFileSync } from 'node:fs';
copyFileSync(
  new URL('../patchwork.json', import.meta.url),
  new URL('../dist/patchwork.json', import.meta.url),
);
console.log('dist/patchwork.json written');
