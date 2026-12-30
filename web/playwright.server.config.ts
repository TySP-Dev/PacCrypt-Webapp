import { defineConfig, devices } from '@playwright/test';

// Tests against the real server and a real Postgres (see e2e-server/start.mjs).
export default defineConfig({
  testDir: 'e2e-server',
  timeout: 60_000,
  fullyParallel: true,
  workers: 4,
  reporter: [['list']],
  use: { baseURL: 'http://127.0.0.1:4300/', trace: 'off', actionTimeout: 10_000 },
  webServer: {
    command: 'node e2e-server/start.mjs',
    url: 'http://127.0.0.1:4300/api/v1/health',
    gracefulShutdown: { signal: 'SIGTERM', timeout: 3000 },
  },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 } } },
    { name: 'phone', use: { ...devices['Pixel 7'] } },
  ],
});
