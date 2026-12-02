import { DurableObject } from 'cloudflare:workers';

import { TunnelRoom } from './room.js';
import { handleRelayRequest, parseRelayRoute, type RelayEnv } from './router.js';

export { encodeBytesToBase64, parseClientEnvelope } from './protocol.js';
export type {
  BindEndpointEnvelope,
  ClientEnvelope,
  ForwardAckEnvelope,
  PingEnvelope,
  PongEnvelope,
  WebhookIngressEnvelope,
} from './protocol.js';
export { TunnelRoom } from './room.js';
export { handleRelayRequest, parseRelayRoute } from './router.js';
export type { RelayEnv } from './router.js';

type Env = RelayEnv<DurableObjectId>;

interface SocketAttachment {
  readonly endpointId: string;
  readonly connectedAtMs: number;
}

function isSocketAttachment(value: unknown): value is SocketAttachment {
  return (
    typeof value === 'object' &&
    value !== null &&
    'endpointId' in value &&
    typeof value.endpointId === 'string'
  );
}

/**
 * One Durable Object per endpoint ID. CLIs attach through hibernatable WebSockets, so an idle
 * tunnel costs no duration charges; ingress requests keep the object awake while they wait for a
 * `forward_ack`.
 */
export class TunnelEndpointRoom extends DurableObject<Env> {
  private readonly room: TunnelRoom;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.room = new TunnelRoom({ sockets: () => ctx.getWebSockets() });
  }

  override async fetch(request: Request): Promise<Response> {
    const route = parseRelayRoute(new URL(request.url).pathname);
    if (!route) return Response.json({ error: 'not_found' }, { status: 404 });

    if (route.kind === 'ingest') {
      return this.room.ingest(route.endpointId, request);
    }

    const { 0: client, 1: server } = new WebSocketPair();
    const attachment: SocketAttachment = {
      endpointId: route.endpointId,
      connectedAtMs: Date.now(),
    };
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment(attachment);
    return new Response(null, { status: 101, webSocket: client });
  }

  override webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    const attachment: unknown = ws.deserializeAttachment();
    if (!isSocketAttachment(attachment)) {
      ws.close(1011, 'missing_attachment');
      return;
    }
    this.room.handleMessage(ws, attachment.endpointId, message);
  }

  override webSocketClose(ws: WebSocket, code: number, reason: string): void {
    this.room.handleClose(ws);
    try {
      // The runtime auto-replies to Close frames on compatibility dates >= 2026-04-07; echoing the
      // code keeps older dates correct and is a no-op otherwise.
      ws.close(code === 1005 ? 1000 : code, reason);
    } catch {
      // Already closed.
    }
  }

  override webSocketError(ws: WebSocket): void {
    this.room.handleClose(ws);
  }
}

export default {
  fetch(request, env) {
    return handleRelayRequest(request, env);
  },
} satisfies ExportedHandler<Env>;
