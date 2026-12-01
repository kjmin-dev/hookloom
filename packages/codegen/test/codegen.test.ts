import { describe, expect, it } from 'vitest';
import { generateVitestIdempotencySuite, inferZodSchemaSource } from '../src/index.js';

describe('@hookloom/codegen schema inference and Vitest suite generation', () => {
  it('infers optional fields and nullable unions across evolving webhook deliveries', () => {
    const zodCode = inferZodSchemaSource('SubscriptionUpdatedSchema', [
      { id: 'evt_1', livemode: true, discount: null },
      { id: 'evt_2', livemode: false, discount: { coupon: 'LAUNCH20' }, cancelAt: 1_765_000_000 },
    ]);

    expect(zodCode).toContain('"cancelAt": z.number().optional()');
    expect(zodCode).toContain('"discount": z.union([');
    expect(zodCode).toContain('export type SubscriptionUpdatedSchemaPayload');
  });

  it('generates an idempotency regression test template preserving exact raw JSON', () => {
    const suite = generateVitestIdempotencySuite({
      provider: 'stripe',
      eventName: 'invoice.paid',
      sampleRawBody: '{"id":"evt_1","type":"invoice.paid"}',
    });

    expect(suite).toContain("describe('stripe webhook handler — invoice.paid'");
    expect(suite).toContain('Array.from({ length: 5 }');
  });
});
