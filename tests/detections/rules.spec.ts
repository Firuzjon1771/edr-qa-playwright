import { EdrApi } from '../../src/edr-api.ts';
import { errorSchema, listOf, ruleSchema } from '../../src/schemas.ts';
import { ATTACKS } from '../data/mitre-scenarios.ts';
import { expect, test } from '../fixtures.ts';

const encodedPowerShell = ATTACKS.find(({ ruleId }) => ruleId === 'R-1001')!;

test('the rule list honours its contract and starts with every rule enabled', async ({ request, edr }) => {
  const response = await request.get('/api/v1/rules', { headers: edr.analystHeaders });
  expect(response.status()).toBe(200);
  const body = await response.json();
  expect(body).toMatchSchema(listOf(ruleSchema));
  expect(body.items.every((rule: { enabled: boolean }) => rule.enabled)).toBe(true);
});

test('a disabled rule stops detecting, and detects again once re-enabled', async ({ edr }) => {
  const agent = await edr.registerAgent();

  await edr.setRuleEnabled('R-1001', false);
  expect((await edr.sendEvents(agent, encodedPowerShell.events)).detections).toEqual([]);

  await edr.setRuleEnabled('R-1001', true);
  expect((await edr.sendEvents(agent, encodedPowerShell.events)).detections).toHaveLength(1);
});

test('a rule disabled in one tenant still detects in another', async ({ request, edr }) => {
  const other = await EdrApi.signIn(request, await EdrApi.createTenant(request, 'QA other tenant'));
  await edr.setRuleEnabled('R-1001', false);

  const agent = await other.registerAgent();
  expect((await other.sendEvents(agent, encodedPowerShell.events)).detections).toHaveLength(1);
});

test.describe('changing a rule is checked', () => {
  test('without a token it is refused', async ({ request }) => {
    const response = await request.patch('/api/v1/rules/R-1001', { data: { enabled: false } });
    expect(response.status()).toBe(401);
    expect(await response.json()).toMatchSchema(errorSchema);
  });

  test('an unknown rule is not found', async ({ request, edr }) => {
    const response = await request.patch('/api/v1/rules/R-9999', {
      headers: edr.analystHeaders,
      data: { enabled: false },
    });
    expect(response.status()).toBe(404);
  });

  for (const data of [{ enabled: 'false' }, { enabled: 0 }, {}, { enabled: false, severity: 'low' }]) {
    test(`the body ${JSON.stringify(data)} is rejected`, async ({ request, edr }) => {
      const response = await request.patch('/api/v1/rules/R-1001', { headers: edr.analystHeaders, data });
      expect(response.status()).toBe(400);
      const body = await response.json();
      expect(body).toMatchSchema(errorSchema);
      expect(body.error.code).toBe('validation_failed');
      // Nothing changed: the rule is still on.
      expect((await edr.rules()).find(({ id }) => id === 'R-1001')?.enabled).toBe(true);
    });
  }
});
