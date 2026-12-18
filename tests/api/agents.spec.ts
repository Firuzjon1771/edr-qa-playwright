import { event } from '../../src/edr-api.ts';
import { agentSchema, errorSchema, listOf } from '../../src/schemas.ts';
import { expect, test } from '../fixtures.ts';

const VALID = { hostname: 'ws-finance-01', os: 'windows-11', agentVersion: '4.2.0' };

test.describe('agent enrollment', () => {
  test('an agent enrolls with its tenant token and is listed for the analyst', async ({ request, edr, tenant }) => {
    const response = await request.post('/api/v1/agents/register', { headers: edr.agentHeaders, data: VALID });
    expect(response.status()).toBe(201);
    const agent = await response.json();
    expect(agent).toMatchSchema(agentSchema);
    expect(agent).toMatchObject({ ...VALID, tenantId: tenant.tenantId, status: 'online' });

    const listed = await request.get('/api/v1/agents', { headers: edr.analystHeaders });
    const body = await listed.json();
    expect(body).toMatchSchema(listOf(agentSchema));
    expect(body.items.map(({ agentId }: { agentId: string }) => agentId)).toContain(agent.agentId);
  });

  for (const { why, headers } of [
    { why: 'no enrollment token', headers: {} },
    { why: 'a wrong enrollment token', headers: { 'X-Enrollment-Token': 'f'.repeat(64) } },
  ]) {
    test(`enrolling with ${why} is refused`, async ({ request }) => {
      const response = await request.post('/api/v1/agents/register', { headers, data: VALID });
      expect(response.status()).toBe(401);
      expect(await response.json()).toMatchSchema(errorSchema);
    });
  }

  for (const { why, data, field } of [
    { why: 'no hostname', data: { ...VALID, hostname: undefined }, field: 'hostname' },
    { why: 'markup in the hostname', data: { ...VALID, hostname: '<script>x</script>' }, field: 'hostname' },
    { why: 'an unsupported OS', data: { ...VALID, os: 'windows-xp' }, field: 'os' },
    { why: 'a version that is not x.y.z', data: { ...VALID, agentVersion: 'latest' }, field: 'agentVersion' },
    { why: 'an unknown field', data: { ...VALID, isAdmin: true }, field: 'isAdmin' },
  ]) {
    test(`enrolling with ${why} is a validation error on ${field}`, async ({ request, edr }) => {
      const response = await request.post('/api/v1/agents/register', { headers: edr.agentHeaders, data });
      expect(response.status()).toBe(400);
      const body = await response.json();
      expect(body).toMatchSchema(errorSchema);
      expect(body.error.details).toEqual([expect.objectContaining({ field })]);
    });
  }
});

test.describe('heartbeat', () => {
  test('a heartbeat from an enrolled agent is accepted', async ({ request, edr }) => {
    const agent = await edr.registerAgent();
    const response = await request.post(`/api/v1/agents/${agent.agentId}/heartbeat`, { headers: edr.agentHeaders });
    expect(response.status()).toBe(204);
  });

  test('a heartbeat for an agent that does not exist is not found', async ({ request, edr }) => {
    const response = await request.post(`/api/v1/agents/${crypto.randomUUID()}/heartbeat`, {
      headers: edr.agentHeaders,
    });
    expect(response.status()).toBe(404);
  });
});

test.describe('telemetry batches', () => {
  const benign = () => event({ type: 'network_connect' });

  for (const { why, data, field } of [
    { why: 'no events array', data: {}, field: 'events' },
    { why: 'an empty batch', data: { events: [] }, field: 'events' },
    { why: 'an unknown event type', data: { events: [{ ...benign(), type: 'keylogger' }] }, field: 'events[0].type' },
    { why: 'a timestamp that is not a date', data: { events: [{ ...benign(), timestamp: 'yesterday' }] }, field: 'events[0].timestamp' },
    { why: 'a process start without its image', data: { events: [event({ type: 'process_start' })] }, field: 'events[0].process.image' },
  ]) {
    test(`a batch with ${why} is rejected on ${field}`, async ({ request, edr }) => {
      const agent = await edr.registerAgent();
      const response = await request.post(`/api/v1/agents/${agent.agentId}/events`, {
        headers: edr.agentHeaders,
        data,
      });
      expect(response.status()).toBe(400);
      const body = await response.json();
      expect(body).toMatchSchema(errorSchema);
      expect(body.error.details.map((d: { field: string }) => d.field)).toContain(field);
    });
  }

  test('500 events in one batch are accepted, 501 are rejected', async ({ request, edr }) => {
    const agent = await edr.registerAgent();
    const post = (count: number) =>
      request.post(`/api/v1/agents/${agent.agentId}/events`, {
        headers: edr.agentHeaders,
        data: { events: Array.from({ length: count }, benign) },
      });
    expect((await post(500)).status()).toBe(202);
    expect((await post(501)).status()).toBe(400);
  });

  test('a body over 1 MB is refused with 413, not a crash', async ({ request, edr }) => {
    const agent = await edr.registerAgent();
    const huge = 'A'.repeat(1_100_000);
    const response = await request.post(`/api/v1/agents/${agent.agentId}/events`, {
      headers: edr.agentHeaders,
      data: { events: [event({ type: 'process_start', process: { image: 'x.exe', commandLine: huge } })] },
    });
    expect(response.status()).toBe(413);
    expect((await response.json()).error.code).toBe('payload_too_large');
  });
});
