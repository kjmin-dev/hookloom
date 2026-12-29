import { describe, expect, it } from 'vitest';

import {
  chaosRunCommand,
  deriveEventName,
  dominantEvent,
  latencyPoints,
  parseCapturesResponse,
  schemaNameFor,
} from '../src/captures.js';

function b64(text: string): string {
  return btoa(String.fromCharCode(...new TextEncoder().encode(text)));
}

const stripeRaw = '{"id":"evt_1",  "type":"invoice.paid","currency":"₩"}';

const stripeRow = {
  delivery_id: 'del_2',
  provider: 'stripe',
  verified: true,
  received_at_ms: 2_000,
  target_status: 200,
  target_duration_ms: 12,
  headers: { 'stripe-signature': 't=1,v1=ab' },
  raw_body_base64: b64(stripeRaw),
};

const githubRow = {
  delivery_id: 'del_1',
  provider: 'github',
  verified: false,
  received_at_ms: 2_000,
  target_status: null,
  target_duration_ms: null,
  headers: { 'X-GitHub-Event': 'pull_request' },
  raw_body_base64: b64('{"action":"opened"}'),
};

const apiResponse = {
  captures: [
    stripeRow,
    githubRow,
    { provider: 'stripe', raw_body_base64: '', received_at_ms: 1 },
    {
      delivery_id: 'del_custom',
      provider: null,
      method: 'PUT',
      path: '/hooks/custom?tenant=a',
      raw_body_base64: b64('a=1'),
      received_at_ms: 1,
    },
    'garbage',
  ],
};

describe('console capture feed', () => {
  it('parses /api/captures rows, keeping exact raw text and dropping malformed rows', () => {
    const captures = parseCapturesResponse(apiResponse);
    expect(captures.map((c) => c.id)).toEqual(['del_2', 'del_1', 'del_custom']);
    const [stripe, github, custom] = captures;
    expect(custom?.provider).toBe('unknown');
    expect(custom?.eventName).toBe('unknown.unknown');
    expect([custom?.method, custom?.path]).toEqual(['PUT', '/hooks/custom?tenant=a']);
    expect([stripe?.method, stripe?.path]).toEqual(['POST', null]);
    expect(stripe?.rawBody).toBe(stripeRaw);
    expect(stripe?.payload).toEqual({ id: 'evt_1', type: 'invoice.paid', currency: '₩' });
    expect(stripe?.eventName).toBe('invoice.paid');
    expect(stripe?.durationMs).toBe(12);
    expect(github?.eventName).toBe('pull_request.opened');
    expect(github?.targetStatus).toBeNull();
    expect(() => parseCapturesResponse({ nope: [] })).toThrow('unexpected /api/captures response');
  });

  it('derives provider-specific event names', () => {
    expect(deriveEventName('paddle', {}, { event_type: 'transaction.completed' })).toBe(
      'transaction.completed',
    );
    expect(deriveEventName('standard_webhooks', {}, { type: 'user.created' })).toBe('user.created');
    expect(deriveEventName('stripe', {}, null)).toBe('stripe.unknown');
    expect(deriveEventName('github', { 'x-github-event': 'push' }, {})).toBe('push');
    expect(deriveEventName('clerk', {}, { type: 'user.created' })).toBe('user.created');
    expect(deriveEventName('linear', {}, { type: 'Issue', action: 'update' })).toBe('Issue.update');
    expect(deriveEventName('linear', { 'Linear-Event': 'Comment' }, {})).toBe('Comment');
    expect(deriveEventName('shopify', { 'X-Shopify-Topic': 'orders/paid' }, {})).toBe(
      'orders/paid',
    );
    expect(deriveEventName('elevenlabs', {}, { type: 'post_call_transcription' })).toBe(
      'post_call_transcription',
    );
    expect(deriveEventName('polar', {}, { type: 'order.paid' })).toBe('order.paid');
    expect(deriveEventName('portone', {}, { type: 'Transaction.Paid' })).toBe('Transaction.Paid');
    expect(deriveEventName('shopify_events', {}, { topic: 'Product', action: 'update' })).toBe(
      'Product.update',
    );
    expect(
      deriveEventName('tosspayments', {}, { eventType: 'PAYMENT_STATUS_CHANGED', data: {} }),
    ).toBe('PAYMENT_STATUS_CHANGED');
    expect(
      deriveEventName('tosspayments', {}, { secret: 'ps_1', status: 'DONE', orderId: 'a' }),
    ).toBe('DEPOSIT_CALLBACK');
    expect(deriveEventName('tosspayments', {}, {})).toBe('tosspayments.unknown');
  });

  it('picks the most frequent event for codegen and names the schema', () => {
    const captures = parseCapturesResponse({
      captures: [stripeRow, { ...stripeRow, delivery_id: 'del_3' }, githubRow],
    });
    expect(dominantEvent(captures)).toEqual({ provider: 'stripe', eventName: 'invoice.paid' });
    expect(dominantEvent([])).toBeNull();
    expect(schemaNameFor('stripe', 'invoice.paid')).toBe('StripeInvoicePaid');
    expect(schemaNameFor('github', 'pull_request.opened')).toBe('GithubPullRequestOpened');
  });

  it('builds strictly increasing latency points from captures with timings', () => {
    const captures = parseCapturesResponse({
      captures: [
        { ...stripeRow, delivery_id: 'a', received_at_ms: 5_000, target_duration_ms: 3 },
        { ...stripeRow, delivery_id: 'b', received_at_ms: 5_000, target_duration_ms: 4 },
        { ...stripeRow, delivery_id: 'c', received_at_ms: 1_000, target_duration_ms: 9 },
        githubRow,
      ],
    });
    expect(latencyPoints(captures)).toEqual([
      { time: 1_000, value: 9 },
      { time: 5_000, value: 3 },
      { time: 5_001, value: 4 },
    ]);
  });
});

describe('chaosRunCommand', () => {
  it('replays the selected capture with the slider copy count', () => {
    const command = chaosRunCommand('del_123_45_6', 12);
    expect(command).toContain('--delivery del_123_45_6');
    expect(command).toContain('--target http://localhost:3000 ');
    expect(command).toContain('--mode duplicate-storm --copies 12');
    expect(command.split(' \\\n')).toHaveLength(5);
  });
});
