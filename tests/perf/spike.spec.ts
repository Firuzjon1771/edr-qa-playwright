import { event, type Agent, type TelemetryEvent } from '../../src/edr-api.ts';
import { ATTACKS } from '../data/mitre-scenarios.ts';
import { expect, test } from '../fixtures.ts';

/**
 * A spike: many agents report at once, as after a fleet-wide reboot or an outbreak. Every
 * event must be accepted and every attack detected; a backend that drops events under load
 * misses attacks exactly when they matter. Nightly only: it is the slow one.
 */
const AGENTS = 25;
const BATCHES_PER_AGENT = 8;
const EVENTS_PER_BATCH = 50;
/** Local budget for one batch; a real target would be set per environment. */
const P95_BUDGET_MS = 500;

const percentile = (values: number[], p: number): number => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? 0;
};

/** One attack hidden among benign noise. */
const batch = (attack: TelemetryEvent): TelemetryEvent[] => [
  attack,
  ...Array.from({ length: EVENTS_PER_BATCH - 1 }, () => event({ type: 'network_connect' })),
];

test('a burst of telemetry from 25 agents is fully accepted and every attack detected', { tag: '@nightly' }, async ({
  edr,
}) => {
  test.setTimeout(120_000);
  const agents: Agent[] = await Promise.all(Array.from({ length: AGENTS }, () => edr.registerAgent()));
  const attacks = ATTACKS.map(({ events }) => events[0]!);

  const durations: number[] = [];
  const results = await Promise.all(
    agents.flatMap((agent, a) =>
      Array.from({ length: BATCHES_PER_AGENT }, async (_, b) => {
        const started = performance.now();
        const accepted = await edr.sendEvents(agent, batch(attacks[(a + b) % attacks.length]!));
        durations.push(performance.now() - started);
        return accepted;
      }),
    ),
  );

  const batches = AGENTS * BATCHES_PER_AGENT;
  expect(results.reduce((sum, { accepted }) => sum + accepted, 0)).toBe(batches * EVENTS_PER_BATCH);
  expect(results.reduce((sum, { detections }) => sum + detections.length, 0), 'attacks missed under load').toBe(batches);
  expect((await edr.detections({ limit: '1' })).total).toBe(batches);

  const p95 = percentile(durations, 95);
  test.info().annotations.push({ type: 'p95 batch latency', description: `${Math.round(p95)} ms over ${batches} batches` });
  expect(p95, `p95 batch latency ${Math.round(p95)} ms`).toBeLessThan(P95_BUDGET_MS);
});
