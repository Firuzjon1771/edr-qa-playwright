import { EdrApi, event } from '../../src/edr-api.ts';
import { ATTACKS } from '../data/mitre-scenarios.ts';
import { expect, test } from '../fixtures.ts';
import { ConsolePage, LoginPage } from './pages/console.page.ts';

const scenario = (ruleId: string) => ATTACKS.find((attack) => attack.ruleId === ruleId)!;

test.describe('admin console', () => {
  test('an analyst signs in and lands in their own tenant', async ({ page, tenant }) => {
    const login = new LoginPage(page);
    await login.open();
    await login.signIn(tenant.admin);
    await expect(new ConsolePage(page).tenantName()).toHaveText(tenant.name);
  });

  test('a wrong password shows an error and no console', async ({ page, tenant }) => {
    const login = new LoginPage(page);
    await login.open();
    await login.signIn({ email: tenant.admin.email, password: 'wrong' });
    await expect(login.error()).toHaveText('invalid email or password');
    await expect(new ConsolePage(page).tenantName()).toHaveCount(0);
  });

  test('a detection raised by an agent shows up with its MITRE technique and severity', async ({ page, edr, tenant }) => {
    const agent = await edr.registerAgent();
    await edr.sendEvents(agent, scenario('R-1002').events);

    const login = new LoginPage(page);
    await login.open();
    await login.signIn(tenant.admin);

    const row = new ConsolePage(page).detectionOn(agent.hostname);
    await expect(row).toHaveCount(1);
    await expect(row).toContainText('LSASS memory read');
    await expect(row.getByRole('link', { name: 'T1003.001' })).toHaveAttribute(
      'href',
      'https://attack.mitre.org/techniques/T1003/001/',
    );
    await expect(row).toContainText('critical');
  });

  test('the severity filter shows only that severity', async ({ page, edr, tenant }) => {
    const agent = await edr.registerAgent();
    for (const ruleId of ['R-1001', 'R-1002', 'R-1003']) await edr.sendEvents(agent, scenario(ruleId).events);

    const login = new LoginPage(page);
    await login.open();
    await login.signIn(tenant.admin);
    const view = new ConsolePage(page);
    await expect(view.detectionRows()).toHaveCount(3);

    await view.severityFilter().selectOption('critical');
    await expect(view.detectionRows()).toHaveCount(1);
    await expect(view.detectionRows()).toContainText('T1003.001');
  });

  test("another tenant's analyst does not see this tenant's detections", async ({ page, request, edr }) => {
    const agent = await edr.registerAgent();
    await edr.sendEvents(agent, scenario('R-1005').events);
    const other = await EdrApi.createTenant(request, 'QA tenant B');

    const login = new LoginPage(page);
    await login.open();
    await login.signIn(other.admin);
    const view = new ConsolePage(page);
    await expect(view.tenantName()).toHaveText(other.name);
    await expect(view.noDetections()).toBeVisible();
    await expect(page.getByText(agent.hostname)).toHaveCount(0);
  });

  test('a command line written by the attacker is shown as text, never run (no stored XSS)', async ({
    page,
    edr,
    tenant,
  }) => {
    // The agent reports what ran on the endpoint, so the attacker writes this text.
    const payload = '<img src=x onerror="window.__xss = true">';
    const agent = await edr.registerAgent();
    await edr.sendEvents(agent, [
      event({
        type: 'process_start',
        process: { image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', commandLine: `powershell -enc ${payload}` },
      }),
    ]);
    const dialogs: string[] = [];
    page.on('dialog', (dialog) => {
      dialogs.push(dialog.message());
      void dialog.dismiss();
    });

    const login = new LoginPage(page);
    await login.open();
    await login.signIn(tenant.admin);

    const row = new ConsolePage(page).detectionOn(agent.hostname);
    await expect(row.getByRole('cell', { name: `powershell -enc ${payload}` })).toBeVisible();
    await expect(row.locator('img')).toHaveCount(0);
    expect(await page.evaluate(() => (window as Window & { __xss?: boolean }).__xss)).toBeUndefined();
    expect(dialogs).toEqual([]);
  });

  test('a rule switched off in the console stops detecting', async ({ page, edr, tenant }) => {
    const login = new LoginPage(page);
    await login.open();
    await login.signIn(tenant.admin);
    const view = new ConsolePage(page);
    await view.openRules();

    const toggle = view.ruleToggle('Encoded PowerShell command');
    await expect(toggle).toBeChecked();
    await toggle.uncheck();
    // The change is saved, not only drawn: the API reads it back.
    await expect.poll(async () => (await edr.rules()).find(({ id }) => id === 'R-1001')?.enabled).toBe(false);

    const agent = await edr.registerAgent();
    const { detections } = await edr.sendEvents(agent, scenario('R-1001').events);
    expect(detections).toEqual([]);
  });

  test('signing out ends the session', async ({ page, tenant }) => {
    const login = new LoginPage(page);
    await login.open();
    await login.signIn(tenant.admin);
    const view = new ConsolePage(page);
    await expect(view.tenantName()).toBeVisible();

    await view.signOut();
    await page.reload();
    await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
  });
});
