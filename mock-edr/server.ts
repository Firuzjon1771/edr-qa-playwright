/**
 * A small in-memory EDR backend and admin console: the system under test for this suite.
 * Agents enroll with their tenant's enrollment token and send telemetry; the rule engine
 * turns matching events into detections; analysts sign in to the console to read them.
 * Every tenant sees only its own agents, detections and rules.
 *
 *   npm run edr:start    then open http://127.0.0.1:4010 (demo sign-in is printed)
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import {
  EVENT_TYPES,
  SEVERITIES,
  defaultRules,
  matchingRules,
  type EventType,
  type Rule,
  type TelemetryEvent,
} from './rules.ts';

const PORT = Number(process.env.EDR_PORT ?? 4010);
/** Test mode adds POST /api/v1/test/tenants, so each test gets a tenant of its own. */
const TEST_MODE = process.env.EDR_TEST_MODE === '1';
const MAX_BODY_BYTES = 1_000_000;
const MAX_EVENTS_PER_BATCH = 500;
const MAX_LIST_LIMIT = 1000;
const OPERATING_SYSTEMS = ['windows-10', 'windows-11', 'windows-server-2019', 'windows-server-2022'] as const;

// ── Model ──────────────────────────────────────────────────────────────────────

interface Tenant {
  id: string;
  name: string;
  enrollmentToken: string;
  admin: { email: string; password: string };
  rules: Rule[];
}

interface Agent {
  agentId: string;
  tenantId: string;
  hostname: string;
  os: (typeof OPERATING_SYSTEMS)[number];
  agentVersion: string;
  status: 'online' | 'offline';
  registeredAt: string;
  lastSeenAt: string;
}

interface Detection {
  id: string;
  tenantId: string;
  agentId: string;
  hostname: string;
  ruleId: string;
  ruleName: string;
  technique: string;
  tactic: string;
  severity: Rule['severity'];
  commandLine: string | null;
  detectedAt: string;
}

const tenants = new Map<string, Tenant>();
const sessions = new Map<string, { tenantId: string; email: string }>();
const agents = new Map<string, Agent>();
const detections: Detection[] = [];

const secret = (): string => randomBytes(32).toString('hex');

const addTenant = (name: string, email: string, password: string): Tenant => {
  const tenant: Tenant = {
    id: randomUUID(),
    name,
    enrollmentToken: secret(),
    admin: { email: email.toLowerCase(), password },
    rules: defaultRules(),
  };
  tenants.set(tenant.id, tenant);
  return tenant;
};

// Two demo tenants to explore the console by hand.
const DEMO_PASSWORD = 'Demo-Passw0rd!';
addTenant('Acme Corp', 'admin@acme.test', DEMO_PASSWORD);
addTenant('Globex', 'admin@globex.test', DEMO_PASSWORD);

// ── HTTP plumbing ──────────────────────────────────────────────────────────────

interface FieldProblem {
  field: string;
  problem: string;
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: FieldProblem[],
  ) {
    super(message);
  }
}

const unauthorized = (message: string) => new HttpError(401, 'unauthorized', message);
const notFound = (what: string) => new HttpError(404, 'not_found', `${what} not found`);
const invalid = (details: FieldProblem[]) =>
  new HttpError(400, 'validation_failed', 'the request body is not valid', details);

interface Reply {
  status: number;
  body?: unknown;
}

interface Context {
  req: IncomingMessage;
  url: URL;
  params: Record<string, string>;
}

type Handler = (ctx: Context) => Reply | Promise<Reply>;

const routes: { method: string; pattern: RegExp; handler: Handler }[] = [];
const route = (method: string, path: string, handler: Handler): void => {
  const pattern = new RegExp(`^${path.replace(/:(\w+)/g, '(?<$1>[^/]+)')}$`);
  routes.push({ method, pattern, handler });
};

/** The whole body as JSON; read to the end even when too big, so the reply is delivered. */
const readJson = async (req: IncomingMessage): Promise<unknown> => {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size <= MAX_BODY_BYTES) chunks.push(chunk as Buffer);
  }
  if (size > MAX_BODY_BYTES) {
    throw new HttpError(413, 'payload_too_large', `the body is over ${MAX_BODY_BYTES} bytes`);
  }
  if (size === 0) return undefined;
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new HttpError(400, 'bad_request', 'the body is not valid JSON');
  }
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Fields a body may not carry: a typo in a field name is an error, never ignored. */
const unknownFields = (body: Record<string, unknown>, allowed: string[]): FieldProblem[] =>
  Object.keys(body)
    .filter((field) => !allowed.includes(field))
    .map((field) => ({ field, problem: 'is not a known field' }));

// ── Auth ───────────────────────────────────────────────────────────────────────

/** The signed-in analyst's tenant, from the console's bearer token. */
const analystTenant = (req: IncomingMessage): Tenant => {
  const token = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1];
  const session = token ? sessions.get(token) : undefined;
  const tenant = session ? tenants.get(session.tenantId) : undefined;
  if (!tenant) throw unauthorized('a valid bearer token is required');
  return tenant;
};

/** The agent's tenant, from its enrollment token. */
const agentTenant = (req: IncomingMessage): Tenant => {
  const token = req.headers['x-enrollment-token'];
  const tenant = [...tenants.values()].find((t) => typeof token === 'string' && t.enrollmentToken === token);
  if (!tenant) throw unauthorized('a valid X-Enrollment-Token header is required');
  return tenant;
};

/** An agent of `tenant`: another tenant's agent is "not found", never "forbidden". */
const agentOf = (tenant: Tenant, agentId: string): Agent => {
  const agent = agents.get(agentId);
  if (!agent || agent.tenantId !== tenant.id) throw notFound('agent');
  return agent;
};

// ── Validation ─────────────────────────────────────────────────────────────────

const validateRegistration = (body: unknown): Pick<Agent, 'hostname' | 'os' | 'agentVersion'> => {
  if (!isRecord(body)) throw invalid([{ field: 'body', problem: 'must be a JSON object' }]);
  const problems = unknownFields(body, ['hostname', 'os', 'agentVersion']);
  const { hostname, os, agentVersion } = body;
  if (typeof hostname !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/.test(hostname)) {
    problems.push({ field: 'hostname', problem: 'must be a hostname (letters, digits, dots, dashes)' });
  }
  if (typeof os !== 'string' || !(OPERATING_SYSTEMS as readonly string[]).includes(os)) {
    problems.push({ field: 'os', problem: `must be one of ${OPERATING_SYSTEMS.join(', ')}` });
  }
  if (typeof agentVersion !== 'string' || !/^\d+\.\d+\.\d+$/.test(agentVersion)) {
    problems.push({ field: 'agentVersion', problem: 'must be a version like 4.2.0' });
  }
  if (problems.length) throw invalid(problems);
  return { hostname: hostname as string, os: os as Agent['os'], agentVersion: agentVersion as string };
};

const validateEvents = (body: unknown): TelemetryEvent[] => {
  if (!isRecord(body) || !Array.isArray(body.events)) {
    throw invalid([{ field: 'events', problem: 'must be an array of events' }]);
  }
  const { events } = body;
  if (events.length === 0) throw invalid([{ field: 'events', problem: 'must hold at least one event' }]);
  if (events.length > MAX_EVENTS_PER_BATCH) {
    throw invalid([{ field: 'events', problem: `must hold at most ${MAX_EVENTS_PER_BATCH} events` }]);
  }
  const problems: FieldProblem[] = [];
  events.forEach((event: unknown, index: number) => {
    const at = `events[${index}]`;
    if (!isRecord(event)) {
      problems.push({ field: at, problem: 'must be an object' });
      return;
    }
    if (!EVENT_TYPES.includes(event.type as EventType)) {
      problems.push({ field: `${at}.type`, problem: `must be one of ${EVENT_TYPES.join(', ')}` });
    }
    if (typeof event.timestamp !== 'string' || Number.isNaN(Date.parse(event.timestamp))) {
      problems.push({ field: `${at}.timestamp`, problem: 'must be an ISO 8601 date-time' });
    }
    const needs = (part: 'process' | 'target' | 'registry', field: 'image' | 'key') => {
      const value = event[part];
      if (!isRecord(value) || typeof value[field] !== 'string' || value[field] === '') {
        problems.push({ field: `${at}.${part}.${field}`, problem: 'is required for this event type' });
      }
    };
    if (event.type === 'process_start') needs('process', 'image');
    if (event.type === 'process_access') {
      needs('process', 'image');
      needs('target', 'image');
    }
    if (event.type === 'registry_set') needs('registry', 'key');
  });
  if (problems.length) throw invalid(problems);
  return events as TelemetryEvent[];
};

// ── Routes ─────────────────────────────────────────────────────────────────────

const CONSOLE_HTML = readFileSync(new URL('./console.html', import.meta.url), 'utf8');

route('GET', '/health', () => ({ status: 200, body: { status: 'ok' } }));

route('POST', '/api/v1/auth/login', async ({ req }) => {
  const body = await readJson(req);
  const email = isRecord(body) ? body.email : undefined;
  const password = isRecord(body) ? body.password : undefined;
  const problems: FieldProblem[] = [];
  if (typeof email !== 'string' || email === '') problems.push({ field: 'email', problem: 'is required' });
  if (typeof password !== 'string' || password === '') problems.push({ field: 'password', problem: 'is required' });
  if (problems.length) throw invalid(problems);
  const tenant = [...tenants.values()].find(
    ({ admin }) => admin.email === (email as string).toLowerCase() && admin.password === password,
  );
  // One message for an unknown email and a wrong password: no account enumeration.
  if (!tenant) throw unauthorized('invalid email or password');
  const token = secret();
  sessions.set(token, { tenantId: tenant.id, email: tenant.admin.email });
  return { status: 200, body: { token, tenant: { id: tenant.id, name: tenant.name } } };
});

route('GET', '/api/v1/me', ({ req }) => {
  const tenant = analystTenant(req);
  return { status: 200, body: { email: tenant.admin.email, tenant: { id: tenant.id, name: tenant.name } } };
});

route('POST', '/api/v1/agents/register', async ({ req }) => {
  const tenant = agentTenant(req);
  const { hostname, os, agentVersion } = validateRegistration(await readJson(req));
  const now = new Date().toISOString();
  const agent: Agent = {
    agentId: randomUUID(),
    tenantId: tenant.id,
    hostname,
    os,
    agentVersion,
    status: 'online',
    registeredAt: now,
    lastSeenAt: now,
  };
  agents.set(agent.agentId, agent);
  return { status: 201, body: agent };
});

route('POST', '/api/v1/agents/:agentId/heartbeat', ({ req, params }) => {
  const agent = agentOf(agentTenant(req), params.agentId ?? '');
  agent.lastSeenAt = new Date().toISOString();
  agent.status = 'online';
  return { status: 204 };
});

route('POST', '/api/v1/agents/:agentId/events', async ({ req, params }) => {
  const tenant = agentTenant(req);
  const agent = agentOf(tenant, params.agentId ?? '');
  const events = validateEvents(await readJson(req));
  const raised = events.flatMap((event) =>
    matchingRules(tenant.rules, event).map((rule): Detection => ({
      id: randomUUID(),
      tenantId: tenant.id,
      agentId: agent.agentId,
      hostname: agent.hostname,
      ruleId: rule.id,
      ruleName: rule.name,
      technique: rule.technique,
      tactic: rule.tactic,
      severity: rule.severity,
      commandLine: event.process?.commandLine ?? null,
      detectedAt: new Date().toISOString(),
    })),
  );
  detections.push(...raised);
  agent.lastSeenAt = new Date().toISOString();
  return {
    status: 202,
    body: {
      accepted: events.length,
      detections: raised.map(({ id, ruleId, technique }) => ({ detectionId: id, ruleId, technique })),
    },
  };
});

route('GET', '/api/v1/agents', ({ req }) => {
  const tenant = analystTenant(req);
  const items = [...agents.values()].filter((agent) => agent.tenantId === tenant.id);
  return { status: 200, body: { items, total: items.length } };
});

route('GET', '/api/v1/detections', ({ req, url }) => {
  const tenant = analystTenant(req);
  const severity = url.searchParams.get('severity');
  const technique = url.searchParams.get('technique');
  const agentId = url.searchParams.get('agentId');
  const limit = Number(url.searchParams.get('limit') ?? 100);
  if (severity && !(SEVERITIES as readonly string[]).includes(severity)) {
    throw new HttpError(400, 'bad_request', `severity must be one of ${SEVERITIES.join(', ')}`);
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIST_LIMIT) {
    throw new HttpError(400, 'bad_request', `limit must be a whole number from 1 to ${MAX_LIST_LIMIT}`);
  }
  const matching = detections
    .filter((d) => d.tenantId === tenant.id)
    .filter((d) => !severity || d.severity === severity)
    .filter((d) => !technique || d.technique === technique)
    .filter((d) => !agentId || d.agentId === agentId)
    .reverse();
  return { status: 200, body: { items: matching.slice(0, limit), total: matching.length } };
});

route('GET', '/api/v1/detections/:id', ({ req, params }) => {
  const tenant = analystTenant(req);
  const detection = detections.find((d) => d.id === params.id && d.tenantId === tenant.id);
  if (!detection) throw notFound('detection');
  return { status: 200, body: detection };
});

route('GET', '/api/v1/rules', ({ req }) => {
  const { rules } = analystTenant(req);
  return { status: 200, body: { items: rules, total: rules.length } };
});

route('PATCH', '/api/v1/rules/:id', async ({ req, params }) => {
  const tenant = analystTenant(req);
  const rule = tenant.rules.find(({ id }) => id === params.id);
  if (!rule) throw notFound('rule');
  const body = await readJson(req);
  if (!isRecord(body)) throw invalid([{ field: 'body', problem: 'must be a JSON object' }]);
  const problems = unknownFields(body, ['enabled']);
  if (typeof body.enabled !== 'boolean') problems.push({ field: 'enabled', problem: 'must be true or false' });
  if (problems.length) throw invalid(problems);
  rule.enabled = body.enabled as boolean;
  return { status: 200, body: rule };
});

if (TEST_MODE) {
  route('POST', '/api/v1/test/tenants', async ({ req }) => {
    const body = await readJson(req);
    const name = isRecord(body) && typeof body.name === 'string' && body.name ? body.name : 'QA tenant';
    const slug = randomUUID().slice(0, 8);
    const tenant = addTenant(name, `admin@${slug}.qa.test`, secret().slice(0, 24));
    return {
      status: 201,
      body: {
        tenantId: tenant.id,
        name: tenant.name,
        enrollmentToken: tenant.enrollmentToken,
        admin: tenant.admin,
      },
    };
  });
}

// ── Server ─────────────────────────────────────────────────────────────────────

const send = (res: ServerResponse, { status, body }: Reply): void => {
  if (body === undefined) {
    res.writeHead(status).end();
    return;
  }
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' }).end(JSON.stringify(body));
};

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
  try {
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(CONSOLE_HTML);
      return;
    }
    for (const { method, pattern, handler } of routes) {
      const match = pattern.exec(url.pathname);
      if (match && method === req.method) {
        send(res, await handler({ req, url, params: { ...match.groups } }));
        return;
      }
    }
    throw notFound('route');
  } catch (error) {
    if (error instanceof HttpError) {
      const { status, code, message, details } = error;
      send(res, { status, body: { error: { code, message, ...(details ? { details } : {}) } } });
      return;
    }
    console.error(error);
    send(res, { status: 500, body: { error: { code: 'internal', message: 'internal error' } } });
  }
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`mock EDR on http://127.0.0.1:${PORT}${TEST_MODE ? ' (test mode)' : ''}`);
  console.log(`demo sign-in: admin@acme.test or admin@globex.test / ${DEMO_PASSWORD}`);
});
