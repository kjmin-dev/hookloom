import { describe, expect, it } from 'vitest';
import { generateVitestIdempotencySuite, inferZodSchemaSource } from '../src/index.js';

describe('@webhook-testkit/codegen schema inference and Vitest suite generation', () => {
  it('infers optional fields and nullable unions across evolving webhook deliveries', () => {
    const zodCode = inferZodSchemaSource('SubscriptionUpdatedSchema', [
      { id: 'evt_1', livemode: true, discount: null },
      { id: 'evt_2', livemode: false, discount: { coupon: 'LAUNCH20' }, cancelAt: 1_765_000_000 },
    ]);

    expect(zodCode).toContain('"cancelAt": z.number().optional()');
    expect(zodCode).toContain('"discount": z.union([');
    expect(zodCode).toContain('export type SubscriptionUpdatedSchemaPayload');
  });

  it('keeps the exact body and only the headers that describe the event', () => {
    const suite = generateVitestIdempotencySuite({
      provider: 'github',
      eventName: 'push',
      sampleRawBody: '{ "ref":"refs/heads/main",\r\n "n":1.0 }',
      headers: {
        'X-GitHub-Event': 'push',
        'X-Hub-Signature-256': 'sha256=captured',
        Cookie: 'session=1',
        Host: 'relay.example.com',
      },
    });

    expect(suite).toContain(String.raw`"{ \"ref\":\"refs/heads/main\",\r\n \"n\":1.0 }"`);
    expect(suite).toContain('"x-github-event": "push"');
    expect(suite).not.toMatch(/captured|session=1|relay\.example/);
    // GitHub signs no time, so there is no such thing as an expired delivery.
    expect(suite).not.toContain('15 minutes ago');
  });
});
