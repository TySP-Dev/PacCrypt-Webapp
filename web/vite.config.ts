import { defineConfig } from 'vitest/config';
import type { Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const devDir = fileURLToPath(new URL('./dev', import.meta.url));

/**
 * Serves web/dev/__pw/** during `vite dev` only, so the local mock SDK is reachable at
 * /__pw/sdk/v1/patchwork.js (boot.ts loads the real one from Patchwork in a build). It is never copied
 * into dist/ (`pnpm guard` fails the build if it is).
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
    // The admin and approval pages are separate, so their code isn't in the app and the other way round.
    rollupOptions: { input: ['index.html', 'admin.html', 'authorize.html', 'accessibility.html'] },
  },
  worker: { format: 'es' },
  server: {
    port: 5173,
    strictPort: false,
    // `cargo run -p paccrypt-server` with PACCRYPT_ORIGIN=http://localhost:5173 (CLAUDE.md).
    proxy: { '/api': { target: 'http://127.0.0.1:8080', ws: true } },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    include: ['src/**/*.test.{ts,tsx}', 'scripts/**/*.test.ts'],
    exclude: ['e2e/**', 'node_modules/**'],
  },
});
