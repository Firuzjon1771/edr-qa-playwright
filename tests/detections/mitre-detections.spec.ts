import { detectionSchema, eventsAcceptedSchema } from '../../src/schemas.ts';
import { ATTACKS, BENIGN, EVASIONS, type AttackScenario } from '../data/mitre-scenarios.ts';
import { expect, test } from '../fixtures.ts';
import type { EdrApi } from '../../src/edr-api.ts';

/** The scenario raises exactly its rule's detection, with the right technique and severity. */
const expectDetected = async (edr: EdrApi, scenario: AttackScenario) => {
  const agent = await edr.registerAgent();
  const accepted = await edr.sendEvents(agent, scenario.events);
  expect(accepted).toMatchSchema(eventsAcceptedSchema);
  expect(
    accepted.detections.map(({ ruleId, technique }) => ({ ruleId, technique })),
    `missed attack: ${scenario.technique} "${scenario.name}" raised no ${scenario.ruleId} detection`,
  ).toEqual([{ ruleId: scenario.ruleId, technique: scenario.technique }]);

  // What the analyst reads must match what was raised, on the agent that raised it.
  const [raised] = accepted.detections;
  const detection = await edr.detection(raised!.detectionId);
  expect(detection).toMatchSchema(detectionSchema);
  expect(detection).toMatchObject({
    agentId: agent.agentId,
    hostname: agent.hostname,
    technique: scenario.technique,
    severity: scenario.severity,
  });
};

test.describe('MITRE ATT&CK techniques are detected', { tag: '@detection' }, () => {
  for (const scenario of ATTACKS) {
    test(`${scenario.technique}: ${scenario.name}`, { tag: `@${scenario.technique}` }, async ({ edr }) => {
      await expectDetected(edr, scenario);
    });
  }
});

test.describe('evasion variants are still detected', { tag: '@detection' }, () => {
  for (const scenario of EVASIONS) {
    test(`${scenario.technique}: ${scenario.name}`, { tag: `@${scenario.technique}` }, async ({ edr }) => {
      await expectDetected(edr, scenario);
    });
  }
});

test.describe('benign activity raises nothing', { tag: '@detection' }, () => {
  for (const { name, event } of BENIGN) {
    test(name, async ({ edr }) => {
      const agent = await edr.registerAgent();
      const accepted = await edr.sendEvents(agent, [event]);
      expect(accepted.detections, `false positive on "${name}"`).toEqual([]);
      expect((await edr.detections({ agentId: agent.agentId })).total).toBe(0);
    });
  }
});

test('one batch mixing attacks and benign events raises one detection per attack', async ({ edr }) => {
  const agent = await edr.registerAgent();
  const events = [...ATTACKS.flatMap(({ events }) => events), ...BENIGN.map(({ event }) => event)];
  const accepted = await edr.sendEvents(agent, events);
  expect(accepted.accepted).toBe(events.length);
  expect(accepted.detections.map(({ ruleId }) => ruleId).sort()).toEqual(
    ATTACKS.map(({ ruleId }) => ruleId).sort(),
  );
});
