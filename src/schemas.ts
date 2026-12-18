/**
 * The API contract as JSON Schema. Objects are closed (`additionalProperties: false`): a
 * field the backend starts sending, or stops sending, fails the contract and is a
 * conversation with the developers, not a silent change.
 */

const uuid = { type: 'string', format: 'uuid' } as const;
const dateTime = { type: 'string', format: 'date-time' } as const;
const severity = { enum: ['low', 'medium', 'high', 'critical'] } as const;
/** T1059 or T1059.001 */
const technique = { type: 'string', pattern: '^T\\d{4}(\\.\\d{3})?$' } as const;

export const errorSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['error'],
  properties: {
    error: {
      type: 'object',
      additionalProperties: false,
      required: ['code', 'message'],
      properties: {
        code: { type: 'string', minLength: 1 },
        message: { type: 'string', minLength: 1 },
        details: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['field', 'problem'],
            properties: { field: { type: 'string' }, problem: { type: 'string' } },
          },
        },
      },
    },
  },
} as const;

export const loginSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['token', 'tenant'],
  properties: {
    token: { type: 'string', pattern: '^[0-9a-f]{64}$' },
    tenant: {
      type: 'object',
      additionalProperties: false,
      required: ['id', 'name'],
      properties: { id: uuid, name: { type: 'string', minLength: 1 } },
    },
  },
} as const;

export const agentSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['agentId', 'tenantId', 'hostname', 'os', 'agentVersion', 'status', 'registeredAt', 'lastSeenAt'],
  properties: {
    agentId: uuid,
    tenantId: uuid,
    hostname: { type: 'string', minLength: 1 },
    os: { enum: ['windows-10', 'windows-11', 'windows-server-2019', 'windows-server-2022'] },
    agentVersion: { type: 'string', pattern: '^\\d+\\.\\d+\\.\\d+$' },
    status: { enum: ['online', 'offline'] },
    registeredAt: dateTime,
    lastSeenAt: dateTime,
  },
} as const;

export const eventsAcceptedSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['accepted', 'detections'],
  properties: {
    accepted: { type: 'integer', minimum: 1 },
    detections: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['detectionId', 'ruleId', 'technique'],
        properties: { detectionId: uuid, ruleId: { type: 'string' }, technique },
      },
    },
  },
} as const;

export const detectionSchema = {
  type: 'object',
  additionalProperties: false,
  required: [
    'id', 'tenantId', 'agentId', 'hostname', 'ruleId', 'ruleName',
    'technique', 'tactic', 'severity', 'commandLine', 'detectedAt',
  ],
  properties: {
    id: uuid,
    tenantId: uuid,
    agentId: uuid,
    hostname: { type: 'string', minLength: 1 },
    ruleId: { type: 'string', pattern: '^R-\\d{4}$' },
    ruleName: { type: 'string', minLength: 1 },
    technique,
    tactic: { type: 'string', minLength: 1 },
    severity,
    commandLine: { type: ['string', 'null'] },
    detectedAt: dateTime,
  },
} as const;

export const ruleSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['id', 'name', 'technique', 'tactic', 'severity', 'enabled'],
  properties: {
    id: { type: 'string', pattern: '^R-\\d{4}$' },
    name: { type: 'string', minLength: 1 },
    technique,
    tactic: { type: 'string', minLength: 1 },
    severity,
    enabled: { type: 'boolean' },
  },
} as const;

/** A list endpoint's body: `{ items, total }`. */
export const listOf = <T extends object>(item: T) =>
  ({
    type: 'object',
    additionalProperties: false,
    required: ['items', 'total'],
    properties: { items: { type: 'array', items: item }, total: { type: 'integer', minimum: 0 } },
  }) as const;
