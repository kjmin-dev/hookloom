export interface DurableStubLike {
  fetch(request: Request): Promise<Response>;
}

export interface DurableNamespaceLike<Id> {
  idFromName(name: string): Id;
  get(id: Id): DurableStubLike;
}

export interface RelayEnv<Id = unknown> {
  readonly TUNNEL_HUB: DurableNamespaceLike<Id>;
  /** Shared secret a CLI must present as `Authorization: Bearer <token>` to attach. */
  readonly WEBHOOK_TESTKIT_RELAY_TOKEN?: string;
}

export type RelayRoute =
  | { readonly kind: 'ingest'; readonly endpointId: string }
  | { readonly kind: 'connect'; readonly endpointId: string };

const ROUTE_PATTERN = /^\/(ingest|connect)\/([A-Za-z0-9_-]{1,64})$/;

export function parseRelayRoute(pathname: string): RelayRoute | null {
  const match = ROUTE_PATTERN.exec(pathname);
  const kind = match?.[1];
  const endpointId = match?.[2];
  if (!endpointId) return null;
  if (kind === 'ingest') return { kind: 'ingest', endpointId };
  if (kind === 'connect') return { kind: 'connect', endpointId };
  return null;
}

/**
 * Compares two secrets without leaking where they differ: both sides are hashed to fixed-length
 * SHA-256 digests first, then folded with XOR so the loop never exits early.
 */
export async function constantTimeEqualText(a: string, b: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [left, right] = await Promise.all([
    crypto.subtle.digest('SHA-256', encoder.encode(a)),
    crypto.subtle.digest('SHA-256', encoder.encode(b)),
  ]);
  const lhs = new Uint8Array(left);
  const rhs = new Uint8Array(right);
  let diff = 0;
  for (let i = 0; i < lhs.length; i += 1) {
    diff |= (lhs[i] ?? 0) ^ (rhs[i] ?? 0);
  }
  return diff === 0;
}

function bearerToken(request: Request): string | null {
  const header = request.headers.get('authorization');
  if (!header) return null;
  const match = /^Bearer\s+(\S+)\s*$/i.exec(header);
  return match?.[1] ?? null;
}

function errorResponse(status: number, error: string, headers: Record<string, string> = {}) {
  return Response.json({ error }, { status, headers });
}

/**
 * Worker entry routing. `/ingest/:id` is public (senders sign their own payloads and the local app
 * verifies them); `/connect/:id` requires the relay token and fails closed when none is configured.
 */
export async function handleRelayRequest<Id>(
  request: Request,
  env: RelayEnv<Id>,
): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === '/healthz') {
    return Response.json({ ok: true, service: 'webhook-testkit-relay' });
  }

  const route = parseRelayRoute(url.pathname);
  if (!route) return errorResponse(404, 'not_found');

  if (route.kind === 'connect') {
    if (request.headers.get('upgrade')?.toLowerCase() !== 'websocket') {
      return errorResponse(426, 'websocket_upgrade_required', { upgrade: 'websocket' });
    }
    const expected = env.WEBHOOK_TESTKIT_RELAY_TOKEN;
    if (!expected) return errorResponse(503, 'relay_token_not_configured');
    const presented = bearerToken(request);
    if (!presented || !(await constantTimeEqualText(presented, expected))) {
      return errorResponse(401, 'invalid_relay_token', { 'www-authenticate': 'Bearer' });
    }
  }

  const stub = env.TUNNEL_HUB.get(env.TUNNEL_HUB.idFromName(route.endpointId));
  return stub.fetch(request);
}
