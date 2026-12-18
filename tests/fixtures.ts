import { expect as baseExpect, test as base } from '@playwright/test';
import { Ajv, type AnySchema, type ValidateFunction } from 'ajv';
import addFormats from 'ajv-formats';
import { EdrApi, type TenantCredentials } from '../src/edr-api.ts';

// Declared on Playwright's global matchers too: `expect.extend` alone does not offer a
// custom matcher on an `any` value, and `response.json()` is `any`.
declare global {
  namespace PlaywrightTest {
    interface Matchers<R, T = unknown> {
      /** The value honours its JSON Schema contract; a failure lists every violation. */
      toMatchSchema(schema: AnySchema): R;
    }
  }
}

const ajv = new Ajv({ allErrors: true, strict: true });
addFormats.default(ajv);
const compiled = new WeakMap<object, ValidateFunction>();

const validatorFor = (schema: AnySchema): ValidateFunction => {
  const key = schema as object;
  const known = compiled.get(key);
  if (known) return known;
  const validate = ajv.compile(schema);
  compiled.set(key, validate);
  return validate;
};

export const expect = baseExpect.extend({
  /** The body honours its JSON Schema contract; the failure lists every violation. */
  toMatchSchema(received: unknown, schema: AnySchema) {
    const validate = validatorFor(schema);
    const pass = validate(received);
    return {
      pass,
      name: 'toMatchSchema',
      message: () =>
        pass
          ? 'expected the body not to match the schema'
          : `the body breaks its contract:\n  ${ajv.errorsText(validate.errors, { separator: '\n  ' })}\n\nbody:\n${JSON.stringify(received, null, 2).slice(0, 2000)}`,
    };
  },
});

interface Fixtures {
  /** A fresh tenant for this test alone: its own agents, detections and rules. */
  tenant: TenantCredentials;
  /** That tenant's API, signed in as its admin. */
  edr: EdrApi;
}

export const test = base.extend<Fixtures>({
  tenant: async ({ request }, use, testInfo) => {
    await use(await EdrApi.createTenant(request, `QA ${testInfo.title.slice(0, 40)}`));
  },
  edr: async ({ request, tenant }, use) => {
    await use(await EdrApi.signIn(request, tenant));
  },
});
