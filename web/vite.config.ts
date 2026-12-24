import { defineConfig } from 'vitest/config';
import type { Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const devDir = fileURLToPath(new URL('./dev', import.meta.url));

/**
 * Serves web/dev/__pw/** during `vite dev` only, so the local mock SDK is reachable at
 * /__pw/sdk/v1/patchwork.js exactly like on a Patchwork game address. It is never copied
 * into dist/ (CI fails the build if it is).
 */
function devPatchworkSdk(): Plugin {
  return {
    name: 'paccrypt-dev-pw-sdk',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const url = (req.url ?? '').split('?')[0] ?? '';
        if (!url.startsWith('/__pw/')) return next();
        const file = join(devDir, url);
        if (!file.startsWith(devDir) || !existsSync(file)) {
          res.statusCode = 404;
          return res.end();
        }
        res.setHeader('Content-Type', 'text/javascript');
        res.end(readFileSync(file));
      });
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [react(), devPatchworkSdk()],
  build: {
    sourcemap: false,
    target: 'es2022',
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 900,
  },
  worker: { format: 'es' },
  server: { port: 5173, strictPort: false },
  test: {
    environment: 'jsdom',
    globals: true,
    include: ['src/**/*.test.{ts,tsx}', 'scripts/**/*.test.ts'],
    exclude: ['e2e/**', 'node_modules/**'],
  },
});
