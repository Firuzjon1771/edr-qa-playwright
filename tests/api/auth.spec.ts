import { errorSchema, loginSchema } from '../../src/schemas.ts';
import { expect, test } from '../fixtures.ts';

test('an analyst signs in and the token opens their tenant', async ({ request, tenant }) => {
  const response = await request.post('/api/v1/auth/login', { data: tenant.admin });
  expect(response.status()).toBe(200);
  const body = await response.json();
  expect(body).toMatchSchema(loginSchema);
  expect(body.tenant).toEqual({ id: tenant.tenantId, name: tenant.name });

  const me = await request.get('/api/v1/me', { headers: { Authorization: `Bearer ${body.token}` } });
  expect(me.status()).toBe(200);
  expect((await me.json()).tenant.id).toBe(tenant.tenantId);
});

test('a wrong password and an unknown email get the same answer (no account enumeration)', async ({
  request,
  tenant,
}) => {
  const wrongPassword = await request.post('/api/v1/auth/login', {
    data: { email: tenant.admin.email, password: 'not-the-password' },
  });
  const unknownEmail = await request.post('/api/v1/auth/login', {
    data: { email: 'nobody@nowhere.test', password: 'not-the-password' },
  });
  expect([wrongPassword.status(), unknownEmail.status()]).toEqual([401, 401]);
  const [a, b] = [await wrongPassword.json(), await unknownEmail.json()];
  expect(a).toMatchSchema(errorSchema);
  expect(a).toEqual(b);
});

test('the email is matched case-insensitively', async ({ request, tenant }) => {
  const response = await request.post('/api/v1/auth/login', {
    data: { email: tenant.admin.email.toUpperCase(), password: tenant.admin.password },
  });
  expect(response.status()).toBe(200);
});

for (const { why, data, fields } of [
  { why: 'no body fields', data: {}, fields: ['email', 'password'] },
  { why: 'no password', data: { email: 'a@b.test' }, fields: ['password'] },
  { why: 'a number as the email', data: { email: 42, password: 'x' }, fields: ['email'] },
  { why: 'empty strings', data: { email: '', password: '' }, fields: ['email', 'password'] },
]) {
  test(`a login with ${why} is a validation error naming each field`, async ({ request }) => {
    const response = await request.post('/api/v1/auth/login', { data });
    expect(response.status()).toBe(400);
    const body = await response.json();
    expect(body).toMatchSchema(errorSchema);
    expect(body.error.code).toBe('validation_failed');
    expect(body.error.details.map(({ field }: { field: string }) => field)).toEqual(fields);
  });
}

test('a body that is not JSON is a bad request, not a server error', async ({ request }) => {
  const response = await request.post('/api/v1/auth/login', {
    headers: { 'Content-Type': 'application/json' },
    // A Buffer goes out byte for byte; a string with a JSON content type would be encoded.
    data: Buffer.from('{"email": "a@b.test", "password": '),
  });
  expect(response.status()).toBe(400);
  expect((await response.json()).error.code).toBe('bad_request');
});

for (const { why, headers } of [
  { why: 'no token', headers: {} },
  { why: 'a made-up token', headers: { Authorization: `Bearer ${'0'.repeat(64)}` } },
  { why: 'a token without the Bearer scheme', headers: { Authorization: '0'.repeat(64) } },
]) {
  test(`reading detections with ${why} is refused`, async ({ request }) => {
    const response = await request.get('/api/v1/detections', { headers });
    expect(response.status()).toBe(401);
    expect(await response.json()).toMatchSchema(errorSchema);
  });
}
