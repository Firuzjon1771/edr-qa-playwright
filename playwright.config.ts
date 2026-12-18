import { defineConfig, devices } from '@playwright/test';

const PORT = 4010;
const isCI = Boolean(process.env.CI);

export default defineConfig({
  testDir: './tests',
  fullyParallel: true,
  forbidOnly: isCI,
  // One retry in CI, and the HTML report marks a test that needed it as flaky: a retry
  // never hides a flake. The release gate runs with --retries=0.
  retries: isCI ? 1 : 0,
  workers: isCI ? 2 : undefined,
  reporter: isCI
    ? [['github'], ['html', { open: 'never' }], ['junit', { outputFile: 'results/junit.xml' }]]
    : [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
  },
  projects: [
    {
      // Agent and console APIs, detections and the spike test: no browser needed.
      name: 'api',
      testMatch: /tests\/(api|detections|perf)\/.*\.spec\.ts$/,
    },
    {
      name: 'console',
      testMatch: /tests\/e2e\/.*\.spec\.ts$/,
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: {
    command: 'npx tsx mock-edr/server.ts',
    url: `http://127.0.0.1:${PORT}/health`,
    reuseExistingServer: !isCI,
    env: { EDR_PORT: String(PORT), EDR_TEST_MODE: '1' },
  },
});
