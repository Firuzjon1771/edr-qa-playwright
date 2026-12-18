# EDR QA with Playwright + TypeScript

A test suite for an **EDR product**: Windows agents enroll and send telemetry, a rule engine
turns attacks into detections, analysts read them in a multi-tenant admin console. The
suite tests all three layers: the agent API, the detections, and the console.

In a security product a **false negative is a missed attack**, not a UI bug. So every
MITRE ATT&CK scenario here fails its test when the attack goes undetected, and every
benign look-alike fails its test when it raises an alert.

There is no real EDR to test in a public repository, so `mock-edr/` holds a small
in-memory stand-in with the same shape: enrollment tokens, telemetry
batches, five detection rules mapped to ATT&CK, tenants, and a console. The tests are the
point; the mock only gives them real behaviour to check.

```bash
npm ci
npx playwright install chromium
npm test                 # all 67 tests; the mock EDR starts by itself
npm run test:pr          # the PR gate: everything except @nightly (66 tests, a few seconds)
npm run report           # the HTML report, with traces and videos of failures
npm run edr:start        # the mock EDR by hand: http://127.0.0.1:4010
```

## What is tested

| Layer | Spec | What it proves |
|---|---|---|
| Agent API | `tests/api/agents.spec.ts` | Enrollment with a tenant token; every invalid body names its field (missing, markup in a hostname, unsupported OS, unknown fields); heartbeats; batch limits (500 events, 1 MB → 413). |
| Analyst API | `tests/api/auth.spec.ts` | Sign-in honours its contract; a wrong password and an unknown email answer the same (no account enumeration); malformed JSON is a 400, not a crash; every bad token is refused. |
| Tenants | `tests/api/tenant-isolation.spec.ts` | Another tenant cannot list, open (404, never 403) or forge telemetry into this tenant's data. |
| Detections | `tests/detections/mitre-detections.spec.ts` | 5 ATT&CK techniques detected with the right rule, technique and severity; 7 evasion variants (`-e`, `-ec`, `/EnC`, `pwsh`, WMIC, RunOnce…) still detected; 6 benign look-alikes raise nothing. |
| Rules | `tests/detections/rules.spec.ts` | A disabled rule stops detecting and detects again when re-enabled; disabling it in one tenant leaves the others untouched; bad bodies change nothing. |
| Console | `tests/e2e/console.spec.ts` | A detection raised over the API shows up with its technique link and severity; the severity filter; tenant isolation on screen; an attacker's command line is rendered as text (**no stored XSS**); a rule switched off on screen really stops detecting. |
| Load | `tests/perf/spike.spec.ts` `@nightly` | 25 agents send 200 batches (10,000 events) at once: nothing dropped, every attack detected, p95 batch latency under budget. |

Every response is checked against its **JSON Schema contract** (`src/schemas.ts`, Ajv).
Objects are closed, so a field the backend adds or drops fails the contract instead of
slipping through.

## Do the tests catch what they claim?

A test that passes whatever happens is worse than no test. Each key test was checked by
planting its bug in the mock and running it:

| Bug planted in the mock | Test that failed |
|---|---|
| The console stops escaping telemetry | `…shown as text, never run (no stored XSS)` |
| The detection list loses its tenant filter | both tenant isolation tests (`tenant B listed tenant A detections`) |
| The PowerShell rule forgets the `-ec` alias | `evasion variants… the documented alias -ec` |

## Design decisions

- **A fresh tenant per test** (`tests/fixtures.ts`). Tests run fully in parallel and never
  see each other's agents or detections, and there is nothing to clean up. The mock opens
  `POST /api/v1/test/tenants` only in test mode; a real product would use a seeding
  service or a tenant API.
- **Scenarios as data** (`tests/data/mitre-scenarios.ts`). Adding a technique, an evasion
  or a false-positive guard is one entry, not a new test. The failure message says which
  technique was missed.
- **Negative tests call the API directly.** The `EdrApi` helper serves the happy path only,
  so a helper never hides the status code a negative test is about.
- **Cross-layer checks.** Console tests raise detections through the agent API and check
  them on screen. Changes made on screen are read back over the API (`expect.poll`), so a
  toggle that is only drawn and never saved fails.
- **Locators a user would use**: roles, labels and accessible names (`getByRole`,
  `getByLabel`), with a `data-testid` only where nothing visible names the element. Page
  objects live in `tests/e2e/pages/`.
- **Flaky is visible, never hidden.** One retry in CI, where the HTML report marks any test
  that needed it as flaky. The release gate runs with no retries at all.

## CI: three gates, one workflow

`.github/workflows/qa.yml` picks the suite from the event that triggered it:

| Trigger | Gate | Runs |
|---|---|---|
| Pull request, push to `main` | PR gate | type check + every test except `@nightly` |
| Nightly schedule, manual run | Nightly | the full suite, spike test included |
| A `v*` tag | Release gate | the full suite with `--retries=0` |

The HTML report, traces and videos are kept as an artifact for 14 days.

## A bug report, the way I write them

> **Encoded PowerShell via the `-ec` alias is not detected (missed attack, T1059.001)**
>
> **Where:** agent API → rule R-1001 "Encoded PowerShell command", tenant `QA …`
> **Steps:**
> 1. Enroll an agent: `POST /api/v1/agents/register`.
> 2. Send one `process_start` event: image `powershell.exe`, command line
>    `powershell -ec dwBoAG8AYQBtAGkA`.
>
> **Expected:** `202` with one detection, `R-1001`, `T1059.001`, severity `high`.
> **Actual:** `202` with `"detections": []`.
> **Cause:** the rule matches prefixes of `-EncodedCommand` only. `-ec` is a documented
> alias, not a prefix.
> **Impact:** any attacker who writes `-ec` instead of `-enc` runs encoded PowerShell
> unseen.
> **Test:** `tests/detections/mitre-detections.spec.ts` › `the documented alias -ec`.

## Layout

```text
mock-edr/                 the system under test (in-memory backend + console)
src/
  edr-api.ts              typed API client for the happy path
  schemas.ts              the API contract as JSON Schema
tests/
  fixtures.ts             fresh tenant per test, toMatchSchema matcher
  data/mitre-scenarios.ts attacks, evasions, benign look-alikes
  api/                    auth, agents, tenant isolation
  detections/             ATT&CK detections, rule management
  e2e/                    console tests + page objects
  perf/                   spike test (@nightly)
.github/workflows/qa.yml  PR gate, nightly, release gate
```

## Next steps for the real product

- **Agent lifecycle on Windows VMs**: install, upgrade, uninstall and crash recovery
  against VM snapshots (Hyper-V/VMware), driven by PowerShell from the same CI.
- **Detections from real techniques**: run Atomic Red Team tests on an isolated VM and
  assert the backend raises the mapped detection within a time budget.
- **Soak and availability**: hours of steady telemetry with k6, watching memory, latency
  and dropped events, plus agent behaviour while the backend is down (buffer, then
  deliver).
- **Contract from OpenAPI**: generate the schemas from the backend's OpenAPI document, so
  a contract change shows up as a diff in review.
