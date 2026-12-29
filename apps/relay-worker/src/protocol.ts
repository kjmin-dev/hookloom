/**
 * WebSocket wire envelopes shared with `webhook_testkit_core::TunnelEnvelope` (Rust).
 *
 * The wire format is the Rust serde representation: an internally tagged object whose `type`
 * and field names are snake_case. `fixtures/tunnel/*.json` pins the format for both languages.
 */

export interface BindEndpointEnvelope {
  readonly type: 'bind_endpoint';
  readonly endpoint_id: string;
  readonly client_version: string;
}

export interface WebhookIngressEnvelope {
  readonly type: 'webhook_ingress';
  readonly delivery_id: string;
  readonly endpoint_id: string;
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body_base64: string;
  readonly received_at_ms: number;
}

export interface ForwardAckEnvelope {
  readonly type: 'forward_ack';
  readonly delivery_id: string;
  readonly status_code: number;
  readonly duration_ms: number;
}

export interface PingEnvelope {
  readonly type: 'ping';
  readonly ts_ms: number;
}

export interface PongEnvelope {
  readonly type: 'pong';
  readonly ts_ms: number;
}

/** Envelopes a connected CLI may send to the relay. */
export type ClientEnvelope =
  | BindEndpointEnvelope
  | ForwardAckEnvelope
  | PingEnvelope
  | PongEnvelope;

const BASE64_CHUNK = 0x8000;

/** Base64-encodes exact bytes without any text decoding step. */
export function encodeBytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += BASE64_CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + BASE64_CHUNK));
  }
  return btoa(binary);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isUint(value: unknown, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= max;
}

/** Parses one text frame from a CLI, returning `null` for anything that is not a known envelope. */
export function parseClientEnvelope(raw: string): ClientEnvelope | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!isRecord(parsed)) return null;

  switch (parsed['type']) {
    case 'bind_endpoint': {
      const endpointId = parsed['endpoint_id'];
      const clientVersion = parsed['client_version'];
      if (typeof endpointId !== 'string' || typeof clientVersion !== 'string') return null;
      return { type: 'bind_endpoint', endpoint_id: endpointId, client_version: clientVersion };
    }
    case 'forward_ack': {
      const deliveryId = parsed['delivery_id'];
      const statusCode = parsed['status_code'];
      const durationMs = parsed['duration_ms'];
      if (
        typeof deliveryId !== 'string' ||
        !isUint(statusCode, 0xffff) ||
        !isUint(durationMs, 0xffff_ffff)
      ) {
        return null;
      }
      return {
        type: 'forward_ack',
        delivery_id: deliveryId,
        status_code: statusCode,
        duration_ms: durationMs,
      };
    }
    case 'ping':
    case 'pong': {
      const tsMs = parsed['ts_ms'];
      if (typeof tsMs !== 'number' || !Number.isSafeInteger(tsMs)) return null;
      return { type: parsed['type'], ts_ms: tsMs };
    }
    default:
      return null;
  }
}
