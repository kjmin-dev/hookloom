import {
  encodeBytesToBase64,
  parseClientEnvelope,
  type ForwardAckEnvelope,
  type WebhookIngressEnvelope,
} from './protocol.js';

/** The subset of a hibernatable server-side WebSocket the room uses. */
export interface RoomSocket {
  send(message: string): void;
  close(code?: number, reason?: string): void;
}

export interface TunnelRoomOptions {
  /** Sockets of the CLIs currently attached to this endpoint (`ctx.getWebSockets()` in production). */
  readonly sockets: () => readonly RoomSocket[];
  readonly ackTimeoutMs?: number;
  readonly maxBodyBytes?: number;
  readonly now?: () => number;
  readonly newDeliveryId?: () => string;
}

/** How long an ingress request waits for a `forward_ack` before answering the sender with 504. */
export const DEFAULT_ACK_TIMEOUT_MS = 30_000;

/**
 * Largest accepted webhook body. Base64 inflates it by 4/3, which keeps the envelope well under the
 * 32 MiB Durable Object WebSocket message limit.
 */
export const MAX_INGEST_BODY_BYTES = 16 * 1024 * 1024;

/** WebSocket close code for a policy violation (RFC 6455 §7.4.1). */
export const CLOSE_POLICY_VIOLATION = 1008;

type AckOutcome =
  | { readonly kind: 'ack'; readonly ack: ForwardAckEnvelope; readonly forwardedTo: number }
  | { readonly kind: 'timeout' }
  | { readonly kind: 'disconnected' };

interface PendingAck {
  readonly settle: (outcome: AckOutcome) => void;
  forwardedTo: number;
}

const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304]);

function jsonResponse(
  status: number,
  payload: Readonly<Record<string, unknown>>,
  headers: Readonly<Record<string, string>> = {},
): Response {
  const body = NULL_BODY_STATUSES.has(status) ? null : JSON.stringify(payload);
  return new Response(body, {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

/**
 * Per-endpoint tunnel state machine: fans raw webhook bytes out to attached CLIs and answers the
 * webhook sender with the local target's status from the first `forward_ack`.
 *
 * Runtime-agnostic so it runs unchanged inside the Durable Object and in Node unit tests.
 */
export class TunnelRoom {
  private readonly sockets: () => readonly RoomSocket[];
  private readonly ackTimeoutMs: number;
  private readonly maxBodyBytes: number;
  private readonly now: () => number;
  private readonly newDeliveryId: () => string;
  private readonly pending = new Map<string, PendingAck>();

  constructor(options: TunnelRoomOptions) {
    this.sockets = options.sockets;
    this.ackTimeoutMs = options.ackTimeoutMs ?? DEFAULT_ACK_TIMEOUT_MS;
    this.maxBodyBytes = options.maxBodyBytes ?? MAX_INGEST_BODY_BYTES;
    this.now = options.now ?? Date.now;
    this.newDeliveryId = options.newDeliveryId ?? (() => `del_${crypto.randomUUID()}`);
  }

  pendingCount(): number {
    return this.pending.size;
  }

  async ingest(endpointId: string, request: Request): Promise<Response> {
    const sockets = this.sockets();
    if (sockets.length === 0) {
      return jsonResponse(
        503,
        { error: 'no_cli_connected', endpoint_id: endpointId },
        { 'retry-after': '10' },
      );
    }

    const declaredLength = Number(request.headers.get('content-length') ?? '0');
    if (declaredLength > this.maxBodyBytes) {
      return jsonResponse(413, { error: 'body_too_large', max_bytes: this.maxBodyBytes });
    }
    const body = new Uint8Array(await request.arrayBuffer());
    if (body.byteLength > this.maxBodyBytes) {
      return jsonResponse(413, { error: 'body_too_large', max_bytes: this.maxBodyBytes });
    }

    const headers: Record<string, string> = {};
    request.headers.forEach((value, name) => {
      headers[name] = value;
    });

    const deliveryId = this.newDeliveryId();
    const envelope: WebhookIngressEnvelope = {
      type: 'webhook_ingress',
      delivery_id: deliveryId,
      endpoint_id: endpointId,
      method: request.method,
      headers,
      body_base64: encodeBytesToBase64(body),
      received_at_ms: this.now(),
    };
    const frame = JSON.stringify(envelope);

    // Register before sending so an ack can never arrive ahead of its waiter.
    const outcome = this.waitForAck(deliveryId);
    let forwardedTo = 0;
    for (const socket of sockets) {
      try {
        socket.send(frame);
        forwardedTo += 1;
      } catch {
        // A socket closing mid-send is not fatal while another CLI is still attached.
      }
    }
    const waiter = this.pending.get(deliveryId);
    if (waiter) waiter.forwardedTo = forwardedTo;
    if (forwardedTo === 0) this.settle(deliveryId, { kind: 'disconnected' });

    const result = await outcome;
    const idHeader = { 'x-webhook-testkit-delivery-id': deliveryId };
    switch (result.kind) {
      case 'ack': {
        const code = result.ack.status_code;
        const status = code >= 200 && code <= 599 ? code : 502;
        return jsonResponse(
          status,
          {
            delivery_id: deliveryId,
            status_code: code,
            duration_ms: result.ack.duration_ms,
            forwarded_to: result.forwardedTo,
          },
          idHeader,
        );
      }
      case 'timeout':
        return jsonResponse(
          504,
          { error: 'cli_ack_timeout', delivery_id: deliveryId, timeout_ms: this.ackTimeoutMs },
          idHeader,
        );
      case 'disconnected':
        return jsonResponse(502, { error: 'cli_disconnected', delivery_id: deliveryId }, idHeader);
    }
  }

  handleMessage(socket: RoomSocket, endpointId: string, message: string | ArrayBuffer): void {
    const text = typeof message === 'string' ? message : new TextDecoder().decode(message);
    const envelope = parseClientEnvelope(text);
    if (!envelope) return;

    switch (envelope.type) {
      case 'bind_endpoint':
        if (envelope.endpoint_id !== endpointId) {
          socket.close(CLOSE_POLICY_VIOLATION, 'endpoint_mismatch');
        }
        return;
      case 'forward_ack': {
        const waiter = this.pending.get(envelope.delivery_id);
        if (waiter) {
          this.settle(envelope.delivery_id, {
            kind: 'ack',
            ack: envelope,
            forwardedTo: waiter.forwardedTo,
          });
        }
        return;
      }
      case 'ping':
        socket.send(JSON.stringify({ type: 'pong', ts_ms: envelope.ts_ms }));
        return;
      case 'pong':
        return;
    }
  }

  /** Fails every in-flight delivery once the last attached CLI is gone. */
  handleClose(socket: RoomSocket): void {
    const remaining = this.sockets().filter((candidate) => candidate !== socket);
    if (remaining.length > 0) return;
    // Deleting the current entry while iterating a Map is well-defined.
    for (const deliveryId of this.pending.keys()) {
      this.settle(deliveryId, { kind: 'disconnected' });
    }
  }

  private waitForAck(deliveryId: string): Promise<AckOutcome> {
    return new Promise<AckOutcome>((resolve) => {
      const timer = setTimeout(() => {
        this.settle(deliveryId, { kind: 'timeout' });
      }, this.ackTimeoutMs);
      this.pending.set(deliveryId, {
        forwardedTo: 0,
        settle: (outcome) => {
          clearTimeout(timer);
          resolve(outcome);
        },
      });
    });
  }

  private settle(deliveryId: string, outcome: AckOutcome): void {
    const waiter = this.pending.get(deliveryId);
    if (!waiter) return;
    this.pending.delete(deliveryId);
    waiter.settle(outcome);
  }
}
