/** Capture records served by `webhook-testkit listen` / `webhook-testkit connect` at `GET /api/captures`. */

export type ProviderName =
  | 'stripe'
  | 'paddle'
  | 'github'
  | 'standard_webhooks'
  | 'clerk'
  | 'linear'
  | 'shopify'
  | 'shopify_events'
  | 'elevenlabs'
  | 'polar'
  | 'portone'
  | 'tosspayments'
  /** No recognized signature header (`provider: null` from the API). */
  | 'unknown';

export interface CaptureRecord {
  readonly id: string;
  readonly provider: ProviderName;
  readonly eventName: string;
  readonly verified: boolean;
  readonly receivedAtMs: number;
  /** HTTP method and path the handler received; `path` is null for captures recorded before it was stored. */
  readonly method: string;
  readonly path: string | null;
  readonly targetStatus: number | null;
  readonly durationMs: number | null;
  readonly headers: Readonly<Record<string, string>>;
  /** Exact captured bytes, decoded as UTF-8 for display; never re-serialized. */
  readonly rawBody: string;
  /** Whether `rawBody` encodes back to exactly the captured bytes, so an edit of it is faithful. */
  readonly bodyIsText: boolean;
  /** `JSON.parse(rawBody)` when it is a JSON object, for schema inference only. */
  readonly payload: Readonly<Record<string, unknown>> | null;
}

export interface LatencyPoint {
  readonly time: number;
  readonly value: number;
}

const PROVIDERS: readonly ProviderName[] = [
  'stripe',
  'paddle',
  'github',
  'standard_webhooks',
  'clerk',
  'linear',
  'shopify',
  'shopify_events',
  'elevenlabs',
  'polar',
  'portone',
  'tosspayments',
  'unknown',
];

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isProvider(value: unknown): value is ProviderName {
  return PROVIDERS.some((p) => p === value);
}

export function optionalNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

export function decodeBase64Utf8(b64: string): string {
  const bytes = Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

export function encodeBase64Utf8(text: string): string {
  const chunk = 0x8000;
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += chunk) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunk));
  }
  return btoa(binary);
}

export function parsePayload(rawBody: string): Readonly<Record<string, unknown>> | null {
  try {
    const parsed: unknown = JSON.parse(rawBody);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Event name as each provider labels it: `type` (Stripe, Standard Webhooks, Clerk, ElevenLabs,
 * Polar, PortOne), `event_type` (Paddle), `eventType` (Toss Payments), `X-GitHub-Event` + `action`
 * (GitHub), `type` + `action` (Linear), the `X-Shopify-Topic` header (Shopify webhooks), and
 * `topic` + `action` (Shopify Events).
 */
export function deriveEventName(
  provider: ProviderName,
  headers: Readonly<Record<string, string>>,
  payload: Readonly<Record<string, unknown>> | null,
): string {
  const field = (name: string): string | null => {
    const value = payload?.[name];
    return typeof value === 'string' && value.length > 0 ? value : null;
  };
  const header = (name: string): string | undefined =>
    Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1];
  switch (provider) {
    case 'github': {
      const event = header('x-github-event');
      const action = field('action');
      if (event) return action ? `${event}.${action}` : event;
      return action ?? 'github.unknown';
    }
    case 'paddle':
      return field('event_type') ?? field('type') ?? 'paddle.unknown';
    case 'linear': {
      const kind = field('type') ?? header('linear-event');
      const action = field('action');
      if (kind) return action ? `${kind}.${action}` : kind;
      return 'linear.unknown';
    }
    case 'shopify':
      return header('x-shopify-topic') ?? 'shopify.unknown';
    case 'shopify_events': {
      const topic = field('topic') ?? header('shopify-topic');
      const action = field('action');
      if (topic) return action ? `${topic}.${action}` : topic;
      return 'shopify_events.unknown';
    }
    case 'tosspayments':
      // The one event without a type.
      return (
        field('eventType') ??
        (field('secret') && field('status') ? 'DEPOSIT_CALLBACK' : 'tosspayments.unknown')
      );
    default:
      return field('type') ?? `${provider}.unknown`;
  }
}

function parseCapture(value: unknown): CaptureRecord | null {
  if (!isRecord(value)) return null;
  const id = value['delivery_id'];
  // `null` (no recognized signature) and names from a newer CLI both show as `unknown`,
  // so no capture disappears from the list.
  const providerValue = value['provider'];
  const provider: ProviderName = isProvider(providerValue) ? providerValue : 'unknown';
  const method = value['method'];
  const path = value['path'];
  const rawB64 = value['raw_body_base64'];
  const headersValue = value['headers'];
  const receivedAt = value['received_at_ms'];
  if (typeof id !== 'string' || typeof rawB64 !== 'string' || typeof receivedAt !== 'number') {
    return null;
  }
  const headers: Record<string, string> = {};
  if (isRecord(headersValue)) {
    for (const [name, headerValue] of Object.entries(headersValue)) {
      if (typeof headerValue === 'string') headers[name] = headerValue;
    }
  }
  let rawBody: string;
  try {
    rawBody = decodeBase64Utf8(rawB64);
  } catch {
    return null;
  }
  const payload = parsePayload(rawBody);
  return {
    id,
    provider,
    eventName: deriveEventName(provider, headers, payload),
    verified: value['verified'] === true,
    receivedAtMs: receivedAt,
    method: typeof method === 'string' && method.length > 0 ? method : 'POST',
    path: typeof path === 'string' ? path : null,
    targetStatus: optionalNumber(value['target_status']),
    durationMs: optionalNumber(value['target_duration_ms']),
    headers,
    rawBody,
    bodyIsText: encodeBase64Utf8(rawBody) === rawB64,
    payload,
  };
}

/** Validates an `/api/captures` response, dropping malformed rows rather than failing the page. */
export function parseCapturesResponse(json: unknown): CaptureRecord[] {
  if (!isRecord(json) || !Array.isArray(json['captures'])) {
    throw new Error('unexpected /api/captures response');
  }
  const out: CaptureRecord[] = [];
  for (const item of json['captures']) {
    const capture = parseCapture(item);
    if (capture) out.push(capture);
  }
  return out;
}

/** Most frequent `provider` + `eventName` pair, so codegen merges samples of one event shape. */
export function dominantEvent(
  captures: readonly CaptureRecord[],
): { readonly provider: ProviderName; readonly eventName: string } | null {
  const counts = new Map<string, { provider: ProviderName; eventName: string; count: number }>();
  for (const c of captures) {
    const key = `${c.provider}\u0000${c.eventName}`;
    const entry = counts.get(key) ?? { provider: c.provider, eventName: c.eventName, count: 0 };
    entry.count += 1;
    counts.set(key, entry);
  }
  let best: { provider: ProviderName; eventName: string; count: number } | null = null;
  for (const entry of counts.values()) {
    if (!best || entry.count > best.count) best = entry;
  }
  return best ? { provider: best.provider, eventName: best.eventName } : null;
}

/** Latency points sorted by time with strictly increasing timestamps, as the chart requires. */
export function latencyPoints(captures: readonly CaptureRecord[]): LatencyPoint[] {
  const points = captures
    .filter((c): c is CaptureRecord & { durationMs: number } => c.durationMs !== null)
    .map((c) => ({ time: c.receivedAtMs, value: c.durationMs }))
    .toSorted((a, b) => a.time - b.time);
  const out: LatencyPoint[] = [];
  for (const point of points) {
    const prev = out.at(-1);
    out.push(prev && point.time <= prev.time ? { ...point, time: prev.time + 1 } : point);
  }
  return out;
}

/** PascalCase schema identifier from an event name, e.g. `invoice.paid` -> `StripeInvoicePaid`. */
export function schemaNameFor(provider: ProviderName, eventName: string): string {
  const words = `${provider} ${eventName}`.split(/[^A-Za-z0-9]+/).filter(Boolean);
  const name = words.map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join('');
  return /^[A-Za-z]/.test(name) ? name : `Webhook${name}`;
}

/**
 * The `webhook-testkit chaos run` invocation that replays one capture as a duplicate storm. The target is
 * an origin, so the replay goes to the path the capture was originally delivered to.
 */
export function chaosRunCommand(deliveryId: string, copies: number): string {
  return [
    'webhook-testkit chaos run --db webhook-testkit.db',
    '  --target http://localhost:3000',
    `  --delivery ${deliveryId}`,
    `  --mode duplicate-storm --copies ${copies}`,
    '  --secret "$WEBHOOK_TESTKIT_SECRET"',
  ].join(' \\\n');
}
