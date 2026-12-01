import { describe, expect, it } from 'vitest';
import worker, { EndpointRelayCoordinator } from '../src/index.js';

describe('@hookloom/relay-worker tunnel fanout and routing', () => {
  it('encodes exact raw bytes as base64 and fans out to connected CLI sinks', () => {
    const room = new EndpointRelayCoordinator('ep_stripe_prod');
    const received: string[] = [];
    const detach = room.attach({
      send: (msg) => {
        received.push(msg);
      },
    });

    const raw = new TextEncoder().encode('{"id":"evt_1","raw": true }');
    const result = room.forwardWebhook(
      'del_01',
      'POST',
      { 'stripe-signature': 't=123,v1=abc' },
      raw,
      1_764_590_000_000,
    );

    expect(result.deliveredTo).toBe(1);
    expect(received).toHaveLength(1);
    expect(atob(result.envelope.bodyBase64)).toBe('{"id":"evt_1","raw": true }');

    detach();
    expect(room.connectedCliCount()).toBe(0);
  });

  it('routes /ingest/:endpointId to the matching Durable Object stub', async () => {
    let routedEndpoint = '';
    const res = await worker.fetch(new Request('https://relay.example.com/ingest/ep_paddle_01'), {
      TUNNEL_HUB: {
        idFromName: (name) => {
          routedEndpoint = name;
          return name;
        },
        get: () => ({
          fetch: async () => Response.json({ relayed: true }, { status: 202 }),
        }),
      },
    });

    expect(routedEndpoint).toBe('ep_paddle_01');
    expect(res.status).toBe(202);
  });
});
