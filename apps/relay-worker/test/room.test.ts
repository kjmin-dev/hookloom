import { afterEach, describe, expect, it, vi } from 'vitest';

import forwardAckFixture from '../../../fixtures/tunnel/forward_ack.json';
import ingressFixture from '../../../fixtures/tunnel/webhook_ingress.json';
import pingFixture from '../../../fixtures/tunnel/ping.json';
import { encodeBytesToBase64, parseClientEnvelope } from '../src/protocol.js';
import { TunnelRoom, type RoomSocket } from '../src/room.js';

class FakeSocket implements RoomSocket {
  readonly sent: string[] = [];
  closed: { readonly code: number | undefined; readonly reason: string | undefined } | null = null;
  failSends = false;

  send(message: string): void {
    if (this.failSends) throw new Error('socket closed');
    this.sent.push(message);
  }

  close(code?: number, reason?: string): void {
    this.closed = { code, reason };
  }
}

function makeRoom(
  sockets: FakeSocket[],
  options: { ackTimeoutMs?: number; maxBodyBytes?: number } = {},
) {
  let counter = 0;
  return new TunnelRoom({
    sockets: () => sockets,
    now: () => 1_764_590_000_123,
    newDeliveryId: () => {
      counter += 1;
      return counter === 1 ? 'del_fixture_01' : `del_fixture_${String(counter).padStart(2, '0')}`;
    },
    ...options,
  });
}

function base64ToBytes(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
}

function toArrayBuffer(text: string): ArrayBuffer {
  const bytes = new TextEncoder().encode(text);
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

function lastIngress(socket: FakeSocket): Record<string, unknown> {
  const frame = socket.sent.at(-1);
  if (frame === undefined) throw new Error('no frame sent');
  const parsed: unknown = JSON.parse(frame);
  if (typeof parsed !== 'object' || parsed === null) throw new Error('frame is not an object');
  return { ...parsed };
}

/** Lets the ingest promise run up to its `await` on the ack. */
async function flush(): Promise<void> {
  await new Promise((resolve) => {
    setTimeout(resolve, 0);
  });
}

/** Runs one delivery whose CLI acknowledges with `statusCode`. */
async function ackWith(statusCode: number) {
  const cli = new FakeSocket();
  const room = makeRoom([cli]);
  const pending = room.ingest(
    'ep_1',
    new Request('https://relay.test/ingest/ep_1', { method: 'POST', body: 'x' }),
  );
  await flush();
  room.handleMessage(
    cli,
    'ep_1',
    JSON.stringify({ ...forwardAckFixture, status_code: statusCode }),
  );
  const res = await pending;
  return { status: res.status, body: await res.text() };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('TunnelRoom ingress', () => {
  it('answers 503 with Retry-After when no CLI is attached', async () => {
    const res = await makeRoom([]).ingest('ep_1', new Request('https://relay.test/ingest/ep_1'));
    expect(res.status).toBe(503);
    expect(res.headers.get('retry-after')).toBe('10');
    expect(await res.json()).toEqual({ error: 'no_cli_connected', endpoint_id: 'ep_1' });
  });

  it('emits the exact Rust TunnelEnvelope wire format with byte-exact base64 bodies', async () => {
    const cli = new FakeSocket();
    const room = makeRoom([cli]);
    const raw = base64ToBytes(ingressFixture.body_base64);
    const pending = room.ingest(
      'ep_stripe_dev',
      new Request('https://relay.test/ingest/ep_stripe_dev', {
        method: 'POST',
        headers: ingressFixture.headers,
        body: raw,
      }),
    );
    await flush();

    const frame = lastIngress(cli);
    expect(frame).toEqual(ingressFixture);

    room.handleMessage(cli, 'ep_stripe_dev', JSON.stringify(forwardAckFixture));
    const res = await pending;
    expect(res.status).toBe(200);
    expect(res.headers.get('x-webhook-testkit-delivery-id')).toBe('del_fixture_01');
    expect(await res.json()).toEqual({
      delivery_id: 'del_fixture_01',
      status_code: 200,
      duration_ms: 17,
      forwarded_to: 1,
    });
    expect(room.pendingCount()).toBe(0);
  });

  it('mirrors the local target status so the webhook sender retries on failures', async () => {
    const cli = new FakeSocket();
    const room = makeRoom([cli]);
    const pending = room.ingest(
      'ep_1',
      new Request('https://relay.test/ingest/ep_1', { method: 'POST', body: '{}' }),
    );
    await flush();
    const deliveryId = lastIngress(cli)['delivery_id'];
    room.handleMessage(
      cli,
      'ep_1',
      JSON.stringify({
        type: 'forward_ack',
        delivery_id: deliveryId,
        status_code: 401,
        duration_ms: 3,
      }),
    );
    expect((await pending).status).toBe(401);
  });

  it('answers 204 without a body and maps impossible statuses to 502', async () => {
    const [noContent, zero, tooHigh] = await Promise.all([ackWith(204), ackWith(0), ackWith(999)]);
    expect(noContent).toEqual({ status: 204, body: '' });
    expect(zero?.status).toBe(502);
    expect(tooHigh?.status).toBe(502);
  });

  it('fans out to every attached CLI and settles on the first ack only', async () => {
    const a = new FakeSocket();
    const b = new FakeSocket();
    const room = makeRoom([a, b]);
    const pending = room.ingest(
      'ep_1',
      new Request('https://relay.test/ingest/ep_1', { method: 'POST', body: 'x' }),
    );
    await flush();
    expect(a.sent).toHaveLength(1);
    expect(b.sent).toEqual(a.sent);

    room.handleMessage(b, 'ep_1', JSON.stringify({ ...forwardAckFixture, status_code: 202 }));
    room.handleMessage(a, 'ep_1', JSON.stringify({ ...forwardAckFixture, status_code: 500 }));
    const res = await pending;
    expect(res.status).toBe(202);
    expect(await res.json()).toMatchObject({ forwarded_to: 2 });
  });

  it('returns 504 when no ack arrives before the timeout', async () => {
    vi.useFakeTimers();
    const cli = new FakeSocket();
    const room = makeRoom([cli], { ackTimeoutMs: 1_000 });
    const pending = room.ingest(
      'ep_1',
      new Request('https://relay.test/ingest/ep_1', { method: 'POST', body: 'x' }),
    );
    await vi.advanceTimersByTimeAsync(1_000);
    const res = await pending;
    expect(res.status).toBe(504);
    expect(await res.json()).toMatchObject({ error: 'cli_ack_timeout', timeout_ms: 1_000 });
    expect(room.pendingCount()).toBe(0);
  });

  it('returns 502 when the last CLI disconnects mid-delivery or every send fails', async () => {
    const sockets = [new FakeSocket()];
    const room = makeRoom(sockets);
    const pending = room.ingest(
      'ep_1',
      new Request('https://relay.test/ingest/ep_1', { method: 'POST', body: 'x' }),
    );
    await flush();
    const [gone] = sockets;
    if (!gone) throw new Error('missing socket');
    room.handleClose(gone);
    expect((await pending).status).toBe(502);

    const broken = new FakeSocket();
    broken.failSends = true;
    const res = await makeRoom([broken]).ingest(
      'ep_1',
      new Request('https://relay.test/ingest/ep_1', { method: 'POST', body: 'x' }),
    );
    expect(res.status).toBe(502);
    expect(await res.json()).toMatchObject({ error: 'cli_disconnected' });
  });

  it('keeps waiting when another CLI is still attached after one disconnects', async () => {
    const a = new FakeSocket();
    const b = new FakeSocket();
    const sockets = [a, b];
    const room = makeRoom(sockets);
    const pending = room.ingest(
      'ep_1',
      new Request('https://relay.test/ingest/ep_1', { method: 'POST', body: 'x' }),
    );
    await flush();
    room.handleClose(a);
    expect(room.pendingCount()).toBe(1);
    room.handleMessage(b, 'ep_1', JSON.stringify(forwardAckFixture));
    expect((await pending).status).toBe(200);
  });

  it('rejects oversized bodies with 413 before forwarding', async () => {
    const cli = new FakeSocket();
    const room = makeRoom([cli], { maxBodyBytes: 4 });
    const res = await room.ingest(
      'ep_1',
      new Request('https://relay.test/ingest/ep_1', { method: 'POST', body: '12345' }),
    );
    expect(res.status).toBe(413);
    expect(cli.sent).toHaveLength(0);
  });
});

describe('TunnelRoom control frames', () => {
  it('answers ping with pong and closes sockets bound to a different endpoint', () => {
    const cli = new FakeSocket();
    const room = makeRoom([cli]);
    room.handleMessage(cli, 'ep_stripe_dev', JSON.stringify(pingFixture));
    expect(JSON.parse(cli.sent[0] ?? '')).toEqual({ type: 'pong', ts_ms: pingFixture.ts_ms });

    room.handleMessage(
      cli,
      'ep_stripe_dev',
      JSON.stringify({
        type: 'bind_endpoint',
        endpoint_id: 'ep_stripe_dev',
        client_version: '0.1.0',
      }),
    );
    expect(cli.closed).toBeNull();

    room.handleMessage(
      cli,
      'ep_stripe_dev',
      toArrayBuffer(
        JSON.stringify({ type: 'bind_endpoint', endpoint_id: 'ep_other', client_version: '0.1.0' }),
      ),
    );
    expect(cli.closed).toEqual({ code: 1008, reason: 'endpoint_mismatch' });
  });

  it('ignores malformed frames', () => {
    for (const raw of [
      'not json',
      '[]',
      '{"type":"forward_ack","delivery_id":1}',
      '{"type":"evil"}',
    ]) {
      expect(parseClientEnvelope(raw)).toBeNull();
    }
    expect(
      parseClientEnvelope(JSON.stringify({ ...forwardAckFixture, status_code: 70_000 })),
    ).toBeNull();
  });
});

describe('encodeBytesToBase64', () => {
  it('round-trips every byte value across chunk boundaries', () => {
    const bytes = new Uint8Array(0x8000 * 2 + 17);
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = (i * 31 + 7) % 256;
    expect(base64ToBytes(encodeBytesToBase64(bytes))).toEqual(bytes);
  });
});
