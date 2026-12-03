/** Capture records served by `hookloom listen` / `hookloom connect` at `GET /api/captures`. */

export type ProviderName = 'stripe' | 'paddle' | 'github' | 'standard_webhooks';

export interface CaptureRecord {
  readonly id: string;
  readonly provider: ProviderName;
  readonly eventName: string;
  readonly verified: boolean;
  readonly receivedAtMs: number;
  readonly targetStatus: number | null;
  readonly durationMs: number | null;
  readonly headers: Readonly<Record<string, string>>;
  /** Exact captured bytes, decoded as UTF-8 for display; never re-serialized. */
  readonly rawBody: string;
  /** `JSON.parse(rawBody)` when it is a JSON object, for schema inference only. */
  readonly payload: Readonly<Record<string, unknown>> | null;
}

export interface LatencyPoint {
  readonly time: number;
  readonly value: number;
}

const PROVIDERS: readonly ProviderName[] = ['stripe', 'paddle', 'github', 'standard_webhooks'];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isProvider(value: unknown): value is ProviderName {
  return PROVIDERS.some((p) => p === value);
}

function optionalNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

export function decodeBase64Utf8(b64: string): string {
  const bytes = Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

export function parsePayload(rawBody: string): Readonly<Record<string, unknown>> | null {
  try {
    const parsed: unknown = JSON.parse(rawBody);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Event name as each provider labels it: `type` (Stripe, Standard Webhooks), `event_type` (Paddle), `X-GitHub-Event` + `action` (GitHub). */
export function deriveEventName(
  provider: ProviderName,
  headers: Readonly<Record<string, string>>,
  payload: Readonly<Record<string, unknown>> | null,
): string {
  const field = (name: string): string | null => {
    const value = payload?.[name];
    return typeof value === 'string' && value.length > 0 ? value : null;
  };
  if (provider === 'github') {
    const event = Object.entries(headers).find(([k]) => k.toLowerCase() === 'x-github-event')?.[1];
    const action = field('action');
    if (event) return action ? `${event}.${action}` : event;
    return action ?? 'github.unknown';
  }
  if (provider === 'paddle') return field('event_type') ?? field('type') ?? 'paddle.unknown';
  return field('type') ?? `${provider}.unknown`;
}

function parseCapture(value: unknown): CaptureRecord | null {
  if (!isRecord(value)) return null;
  const id = value['delivery_id'];
  const provider = value['provider'];
  const rawB64 = value['raw_body_base64'];
  const headersValue = value['headers'];
  const receivedAt = value['received_at_ms'];
  if (
    typeof id !== 'string' ||
    !isProvider(provider) ||
    typeof rawB64 !== 'string' ||
    typeof receivedAt !== 'number'
  ) {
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
    targetStatus: optionalNumber(value['target_status']),
    durationMs: optionalNumber(value['target_duration_ms']),
    headers,
    rawBody,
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

/** The `hookloom chaos run` invocation that replays one capture as a duplicate storm. */
export function chaosRunCommand(deliveryId: string, copies: number): string {
  return [
    'hookloom chaos run --db hookloom.db',
    '  --target http://localhost:3000/webhooks',
    `  --delivery ${deliveryId}`,
    `  --mode duplicate-storm --copies ${copies}`,
    '  --secret "$HOOKLOOM_WEBHOOK_SECRET"',
  ].join(' \\\n');
}
