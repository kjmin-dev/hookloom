import { describe, expect, it } from 'vitest';

import {
  constantTimeEqualText,
  handleRelayRequest,
  parseRelayRoute,
  type RelayEnv,
} from '../src/router.js';

function fakeEnv(token?: string) {
  const routed: { endpointId: string; path: string }[] = [];
  const env: RelayEnv<string> = {
    TUNNEL_HUB: {
      idFromName: (name) => name,
      get: (id) => ({
        fetch: async (request) => {
          routed.push({ endpointId: id, path: new URL(request.url).pathname });
          return Response.json({ relayed: true }, { status: 202 });
        },
      }),
    },
    ...(token === undefined ? {} : { WEBHOOK_TESTKIT_RELAY_TOKEN: token }),
  };
  return { env, routed };
}

function connectRequest(endpoint: string, headers: Record<string, string>) {
  return new Request(`https://relay.test/connect/${endpoint}`, { headers });
}

describe('relay worker routing', () => {
  it('serves /healthz', async () => {
    const { env } = fakeEnv();
    const res = await handleRelayRequest(new Request('https://relay.test/healthz'), env);
    expect(await res.json()).toEqual({ ok: true, service: 'webhook-testkit-relay' });
  });

  it('routes public /ingest/:endpointId to the matching Durable Object without a token', async () => {
    const { env, routed } = fakeEnv('s3cret');
    const res = await handleRelayRequest(
      new Request('https://relay.test/ingest/ep_paddle_01', { method: 'POST', body: '{}' }),
      env,
    );
    expect(res.status).toBe(202);
    expect(routed).toEqual([{ endpointId: 'ep_paddle_01', path: '/ingest/ep_paddle_01' }]);
  });

  it('rejects unknown paths and malformed endpoint IDs', async () => {
    const { env, routed } = fakeEnv('s3cret');
    const paths = ['/', '/ingest/', '/ingest/a/b', '/ingest/bad.id', `/ingest/${'a'.repeat(65)}`];
    const responses = await Promise.all(
      paths.map((path) => handleRelayRequest(new Request(`https://relay.test${path}`), env)),
    );
    expect(responses.map((res) => res.status)).toEqual(paths.map(() => 404));
    expect(routed).toHaveLength(0);
    expect(parseRelayRoute(`/connect/${'a'.repeat(64)}`)).toEqual({
      kind: 'connect',
      endpointId: 'a'.repeat(64),
    });
  });

  it('requires a WebSocket upgrade on /connect', async () => {
    const { env } = fakeEnv('s3cret');
    const res = await handleRelayRequest(
      connectRequest('ep_1', { authorization: 'Bearer s3cret' }),
      env,
    );
    expect(res.status).toBe(426);
  });

  it('fails closed when no relay token is configured', async () => {
    const setups = [fakeEnv(), fakeEnv('')];
    const responses = await Promise.all(
      setups.map(({ env }) =>
        handleRelayRequest(
          connectRequest('ep_1', { upgrade: 'websocket', authorization: 'Bearer anything' }),
          env,
        ),
      ),
    );
    expect(responses.map((res) => res.status)).toEqual([503, 503]);
    expect(setups.flatMap(({ routed }) => routed)).toHaveLength(0);
  });

  it('rejects missing or wrong bearer tokens and admits the right one', async () => {
    const { env, routed } = fakeEnv('s3cret');
    const rejected = await Promise.all(
      [
        { upgrade: 'websocket' },
        { upgrade: 'websocket', authorization: 'Bearer s3cre' },
        { upgrade: 'websocket', authorization: 'Bearer s3cret2' },
        { upgrade: 'websocket', authorization: 'Basic s3cret' },
      ].map((headers) => handleRelayRequest(connectRequest('ep_1', headers), env)),
    );
    expect(rejected.map((res) => [res.status, res.headers.get('www-authenticate')])).toEqual(
      rejected.map(() => [401, 'Bearer']),
    );
    expect(routed).toHaveLength(0);

    const ok = await handleRelayRequest(
      connectRequest('ep_1', { upgrade: 'WebSocket', authorization: 'bearer s3cret' }),
      env,
    );
    expect(ok.status).toBe(202);
    expect(routed).toEqual([{ endpointId: 'ep_1', path: '/connect/ep_1' }]);
  });

  it('compares tokens by digest', async () => {
    expect(await constantTimeEqualText('abc', 'abc')).toBe(true);
    expect(await constantTimeEqualText('abc', 'abd')).toBe(false);
    expect(await constantTimeEqualText('abc', 'abcd')).toBe(false);
  });
});
