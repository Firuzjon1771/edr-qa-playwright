import type { Locator, Page } from '@playwright/test';

/** The console's sign-in form. */
export class LoginPage {
  constructor(private readonly page: Page) {}

  readonly error = (): Locator => this.page.getByRole('alert');

  async open(): Promise<void> {
    await this.page.goto('/');
  }

  async signIn({ email, password }: { email: string; password: string }): Promise<void> {
    await this.page.getByLabel('Email').fill(email);
    await this.page.getByLabel('Password').fill(password);
    await this.page.getByRole('button', { name: 'Sign in' }).click();
  }
}

/** The console once signed in: detections, rules, the tenant it belongs to. */
export class ConsolePage {
  constructor(private readonly page: Page) {}

  readonly tenantName = (): Locator => this.page.getByTestId('tenant-name');
  readonly detectionsTable = (): Locator => this.page.getByRole('table', { name: 'Detections' });
  readonly detectionRows = (): Locator => this.detectionsTable().getByRole('row').filter({ has: this.page.getByRole('cell') });
  readonly noDetections = (): Locator => this.page.getByText('No detections');
  readonly severityFilter = (): Locator => this.page.getByLabel('Severity');

  /** The row of a host's detection: every host in a test has a unique name. */
  readonly detectionOn = (hostname: string): Locator => this.detectionRows().filter({ hasText: hostname });

  async openRules(): Promise<void> {
    await this.page.getByRole('button', { name: 'Rules' }).click();
    await this.page.getByRole('table', { name: 'Detection rules' }).waitFor();
  }

  async openDetections(): Promise<void> {
    await this.page.getByRole('button', { name: 'Detections' }).click();
  }

  readonly ruleToggle = (ruleName: string): Locator => this.page.getByRole('checkbox', { name: `Enabled: ${ruleName}` });

  async signOut(): Promise<void> {
    await this.page.getByRole('button', { name: 'Sign out' }).click();
  }
}
