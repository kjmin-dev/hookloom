/** Client for the CLI's `/api/replay`: sends one capture, edited or not, to a local handler. */

import {
  decodeBase64Utf8,
  encodeBase64Utf8,
  isRecord,
  optionalNumber,
  type CaptureRecord,
  type ProviderName,
} from './captures.js';

/** Same-origin path; the Vite server proxies it to the CLI. */
export const REPLAY_URL = '/api/replay';
export const FALLBACK_TARGET = 'http://localhost:3000';

export type SignatureMode = 'resign' | 'preserve';

export interface ReplayDefaults {
  /** `webhook-testkit connect --forward`; `null` for `webhook-testkit listen`. */
  readonly defaultTarget: string | null;
  /** Whether the CLI holds a signing secret. The secret itself is never sent here. */
  readonly hasSecret: boolean;
}

export interface ReplayOptions {
  readonly capture: CaptureRecord;
  /** Edited text, or `null` to replay the captured bytes as they are. */
  readonly draft: string | null;
  readonly target: string;
  readonly signature: SignatureMode;
  readonly newDeliveryId: boolean;
  /** Overrides the CLI's secret for this request; empty uses the CLI's. */
  readonly secret: string;
}

export interface ReplayResult {
  readonly method: string;
  readonly url: string;
  readonly signatureStatus: 'valid' | 'invalid' | 'unchecked';
  readonly signatureError: string | null;
  readonly sentHeaders: Readonly<Record<string, string>>;
  readonly sentBodySha256: string;
  readonly statusCode: number;
  readonly durationMs: number;
  readonly responseBody: string;
  readonly responseBytes: number;
  readonly responseTruncated: boolean;
  readonly error: string | null;
}

/** Providers whose delivery ID is a header. The others identify an event by `id` in the body. */
const ID_HEADERS: Partial<Record<ProviderName, string>> = {
  github: 'x-github-delivery',
  standard_webhooks: 'webhook-id',
  clerk: 'svix-id',
  linear: 'linear-delivery',
  shopify: 'x-shopify-webhook-id',
  shopify_events: 'shopify-webhook-id',
  polar: 'webhook-id',
  portone: 'webhook-id',
};

export function deliveryIdHeader(provider: ProviderName): string | null {
  return ID_HEADERS[provider] ?? null;
}

export type LineEndings = 'lf' | 'crlf' | 'mixed';

export function lineEndingsOf(text: string): LineEndings {
  if (!text.includes('\r')) return 'lf';
  const withoutPairs = text.replaceAll('\r\n', '');
  return withoutPairs.includes('\r') || withoutPairs.includes('\n') ? 'mixed' : 'crlf';
}

/**
 * Undoes what a `<textarea>` does to its text: browsers turn every line ending into `\n`. A body
 * captured with `\r\n` throughout gets them back. Mixed endings cannot be recovered.
 */
export function restoreLineEndings(edited: string, captured: string): string {
  return lineEndingsOf(captured) === 'crlf' ? edited.replaceAll(/\r?\n/g, '\r\n') : edited;
}

/** The text a `<textarea>` reports for `text`, to tell a real edit from the browser's rewrite. */
export function asTextareaValue(text: string): string {
  return text.replaceAll(/\r\n?/g, '\n');
}

/** The draft to keep after the editor reports `value`: `null` once it matches the capture again. */
export function nextDraft(value: string, captured: string): string | null {
  return asTextareaValue(value) === asTextareaValue(captured)
    ? null
    : restoreLineEndings(value, captured);
}

export function buildReplayRequest(options: ReplayOptions): Record<string, unknown> {
  const { capture, draft, signature } = options;
  const target = options.target.trim();
  return {
    delivery_id: capture.id,
    signature,
    ...(target === '' ? {} : { target }),
    ...(draft === null ? {} : { body_base64: encodeBase64Utf8(draft) }),
    ...(signature === 'resign' && options.newDeliveryId ? { new_delivery_id: true } : {}),
    ...(options.secret === '' ? {} : { secret: options.secret }),
  };
}

export function parseReplayDefaults(json: unknown): ReplayDefaults {
  if (!isRecord(json)) throw new Error('unexpected /api/replay response');
  const target = json['default_target'];
  return {
    defaultTarget: typeof target === 'string' ? target : null,
    hasSecret: json['has_secret'] === true,
  };
}

function optionalString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

export function parseReplayResult(json: unknown): ReplayResult {
  if (!isRecord(json)) throw new Error('unexpected /api/replay response');
  const statusCode = optionalNumber(json['status_code']);
  const responseBase64 = json['response_body_base64'];
  const status = json['signature_status'];
  if (statusCode === null || typeof responseBase64 !== 'string') {
    throw new Error('unexpected /api/replay response');
  }
  const sentHeaders: Record<string, string> = {};
  if (isRecord(json['sent_headers'])) {
    for (const [name, value] of Object.entries(json['sent_headers'])) {
      if (typeof value === 'string') sentHeaders[name] = value;
    }
  }
  return {
    method: optionalString(json['method']) ?? 'POST',
    url: optionalString(json['url']) ?? '',
    signatureStatus: status === 'valid' || status === 'invalid' ? status : 'unchecked',
    signatureError: optionalString(json['signature_error']),
    sentHeaders,
    sentBodySha256: optionalString(json['sent_body_sha256']) ?? '',
    statusCode,
    durationMs: optionalNumber(json['duration_ms']) ?? 0,
    responseBody: decodeBase64Utf8(responseBase64),
    responseBytes: optionalNumber(json['response_bytes']) ?? 0,
    responseTruncated: json['response_truncated'] === true,
    error: optionalString(json['error']),
  };
}

/** The CLI's explanation of a refused request, or the bare status when there is none. */
export function replayErrorMessage(status: number, json: unknown): string {
  const message = isRecord(json) ? optionalString(json['message']) : null;
  return message ?? `HTTP ${status}`;
}

async function readJson(res: Response): Promise<unknown> {
  try {
    return await res.json();
  } catch {
    return null;
  }
}

export async function fetchReplayDefaults(signal: AbortSignal): Promise<ReplayDefaults> {
  const res = await fetch(REPLAY_URL, { signal });
  const json = await readJson(res);
  if (!res.ok) throw new Error(replayErrorMessage(res.status, json));
  return parseReplayDefaults(json);
}

export async function sendReplay(options: ReplayOptions): Promise<ReplayResult> {
  const res = await fetch(REPLAY_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(buildReplayRequest(options)),
  });
  const json = await readJson(res);
  if (!res.ok) throw new Error(replayErrorMessage(res.status, json));
  return parseReplayResult(json);
}
