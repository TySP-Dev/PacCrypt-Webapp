import { defineConfig, devices } from '@playwright/test';

// End-to-end tests run against the production build (`pnpm build`) served by `vite preview`.
// The mock SDK is injected per test with page.route (see e2e/fixtures.ts), never from dist/.
export default defineConfig({
  testDir: 'e2e',
  timeout: 60_000,
  fullyParallel: true,
  reporter: [['list']],
  use: { baseURL: 'http://localhost:4199/', trace: 'off' },
  webServer: {
    command: 'pnpm exec vite preview --port 4199 --strictPort',
    port: 4199,
    reuseExistingServer: true,
  },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'], viewport: { width: 1440, height: 900 } } },
    { name: 'phone', use: { ...devices['Pixel 7'] } },
  ],
});
