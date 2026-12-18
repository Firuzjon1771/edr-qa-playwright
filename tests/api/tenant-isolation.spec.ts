import { EdrApi } from '../../src/edr-api.ts';
import { ATTACKS } from '../data/mitre-scenarios.ts';
import { expect, test } from '../fixtures.ts';

/**
 * A multi-tenant EDR must never show one customer another customer's endpoints. Tenant A
 * raises a detection; tenant B, signed in on its own, tries every way to reach it.
 */
test.describe('tenant isolation', () => {
  const lsass = ATTACKS.find(({ ruleId }) => ruleId === 'R-1002')!;

  test('another tenant sees none of the detections, agents or data of this one', async ({ request, edr }) => {
    const agent = await edr.registerAgent();
    const [raised] = (await edr.sendEvents(agent, lsass.events)).detections;
    const other = await EdrApi.signIn(request, await EdrApi.createTenant(request, 'QA tenant B'));

    expect((await other.detections()).total, 'tenant B listed tenant A detections').toBe(0);

    // Not 403: "forbidden" would tell tenant B the detection exists.
    const byId = await request.get(`/api/v1/detections/${raised!.detectionId}`, { headers: other.analystHeaders });
    expect(byId.status()).toBe(404);

    const agents = await (await request.get('/api/v1/agents', { headers: other.analystHeaders })).json();
    expect(agents.items).toEqual([]);
  });

  test("another tenant's enrollment token cannot send telemetry as this tenant's agent", async ({ request, edr }) => {
    const agent = await edr.registerAgent();
    const other = await EdrApi.signIn(request, await EdrApi.createTenant(request, 'QA tenant B'));

    const response = await request.post(`/api/v1/agents/${agent.agentId}/events`, {
      headers: other.agentHeaders,
      data: { events: lsass.events },
    });
    expect(response.status()).toBe(404);
    expect((await edr.detections()).total, 'a forged batch raised a detection in tenant A').toBe(0);
  });
});
