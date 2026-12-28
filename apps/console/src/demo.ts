import { parsePayload, type CaptureRecord } from './captures.js';

function demo(
  id: string,
  provider: CaptureRecord['provider'],
  eventName: string,
  verified: boolean,
  durationMs: number,
  receivedAtMs: number,
  rawBody: string,
): CaptureRecord {
  return {
    id,
    provider,
    eventName,
    verified,
    receivedAtMs,
    method: 'POST',
    path: `/webhooks/${provider}`,
    targetStatus: verified ? 200 : 400,
    durationMs,
    headers: { 'content-type': 'application/json' },
    rawBody,
    bodyIsText: true,
    payload: parsePayload(rawBody),
  };
}

/** Shown when no local capture API answers, so the studio is explorable without a running CLI. */
export const DEMO_CAPTURES: readonly CaptureRecord[] = [
  demo(
    'del_demo_a',
    'stripe',
    'customer.subscription.updated',
    true,
    22,
    1_764_590_001_000,
    '{"id":"evt_1","type":"customer.subscription.updated","livemode":true,"plan":"pro","cancelAt":null}',
  ),
  demo(
    'del_demo_b',
    'stripe',
    'customer.subscription.updated',
    true,
    38,
    1_764_590_002_000,
    '{"id":"evt_2","type":"customer.subscription.updated","livemode":true,"plan":"team","cancelAt":1766000000,"coupon":"BF26"}',
  ),
  demo(
    'del_demo_c',
    'paddle',
    'transaction.completed',
    false,
    4,
    1_764_590_003_000,
    '{"event_id":"ntf_9","event_type":"transaction.completed","status":"completed","currency_code":"KRW","total":49000}',
  ),
];
