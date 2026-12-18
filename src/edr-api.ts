import type { APIRequestContext, APIResponse } from '@playwright/test';

export interface TenantCredentials {
  tenantId: string;
  name: string;
  enrollmentToken: string;
  admin: { email: string; password: string };
}

export interface Agent {
  agentId: string;
  tenantId: string;
  hostname: string;
  os: string;
  agentVersion: string;
  status: 'online' | 'offline';
}

export interface Detection {
  id: string;
  agentId: string;
  hostname: string;
  ruleId: string;
  ruleName: string;
  technique: string;
  tactic: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  commandLine: string | null;
}

export interface Rule {
  id: string;
  name: string;
  technique: string;
  severity: string;
  enabled: boolean;
}

export interface TelemetryEvent {
  type: 'process_start' | 'process_access' | 'registry_set' | 'network_connect';
  timestamp: string;
  process?: { image: string; commandLine?: string; pid?: number };
  target?: { image: string; grantedAccess?: string };
  registry?: { key: string; value?: string };
}

export interface EventsAccepted {
  accepted: number;
  detections: { detectionId: string; ruleId: string; technique: string }[];
}

/**
 * The parts of the EDR API a test drives on its happy path: an agent enrolling and sending
 * telemetry, an analyst reading detections and rules. Negative tests call the API directly,
 * so a helper never hides the status code they are about.
 */
export class EdrApi {
  private constructor(
    private readonly request: APIRequestContext,
    readonly tenant: TenantCredentials,
    private readonly token: string,
  ) {}

  /** A tenant of its own for one test: parallel tests never see each other's data. */
  static async createTenant(request: APIRequestContext, name: string): Promise<TenantCredentials> {
    return EdrApi.json(await request.post('/api/v1/test/tenants', { data: { name } }), 201);
  }

  static async signIn(request: APIRequestContext, tenant: TenantCredentials): Promise<EdrApi> {
    const { token } = await EdrApi.json<{ token: string }>(
      await request.post('/api/v1/auth/login', { data: tenant.admin }),
      200,
    );
    return new EdrApi(request, tenant, token);
  }

  get analystHeaders(): Record<string, string> {
    return { Authorization: `Bearer ${this.token}` };
  }

  get agentHeaders(): Record<string, string> {
    return { 'X-Enrollment-Token': this.tenant.enrollmentToken };
  }

  async registerAgent(overrides: Partial<{ hostname: string; os: string; agentVersion: string }> = {}): Promise<Agent> {
    const data = {
      hostname: `ws-${crypto.randomUUID().slice(0, 8)}`,
      os: 'windows-11',
      agentVersion: '4.2.0',
      ...overrides,
    };
    return EdrApi.json(
      await this.request.post('/api/v1/agents/register', { headers: this.agentHeaders, data }),
      201,
    );
  }

  async sendEvents(agent: Agent, events: TelemetryEvent[]): Promise<EventsAccepted> {
    return EdrApi.json(
      await this.request.post(`/api/v1/agents/${agent.agentId}/events`, {
        headers: this.agentHeaders,
        data: { events },
      }),
      202,
    );
  }

  async detections(query: Record<string, string> = {}): Promise<{ items: Detection[]; total: number }> {
    return EdrApi.json(
      await this.request.get('/api/v1/detections', { headers: this.analystHeaders, params: query }),
      200,
    );
  }

  async detection(id: string): Promise<Detection> {
    return EdrApi.json(await this.request.get(`/api/v1/detections/${id}`, { headers: this.analystHeaders }), 200);
  }

  async rules(): Promise<Rule[]> {
    const { items } = await EdrApi.json<{ items: Rule[] }>(
      await this.request.get('/api/v1/rules', { headers: this.analystHeaders }),
      200,
    );
    return items;
  }

  async setRuleEnabled(ruleId: string, enabled: boolean): Promise<Rule> {
    return EdrApi.json(
      await this.request.patch(`/api/v1/rules/${ruleId}`, { headers: this.analystHeaders, data: { enabled } }),
      200,
    );
  }

  /** The body of a response with the status expected; anything else fails with what came back. */
  private static async json<T>(response: APIResponse, status: number): Promise<T> {
    if (response.status() !== status) {
      throw new Error(
        `${response.url()} answered HTTP ${response.status()}, expected ${status}: ${await response.text()}`,
      );
    }
    return (await response.json()) as T;
  }
}

/** A telemetry event stamped now. */
export const event = (fields: Omit<TelemetryEvent, 'timestamp'>): TelemetryEvent => ({
  timestamp: new Date().toISOString(),
  ...fields,
});
