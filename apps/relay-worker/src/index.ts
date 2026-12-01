export interface WebhookIngressEnvelope {
  readonly type: 'webhook_ingress';
  readonly deliveryId: string;
  readonly endpointId: string;
  readonly method: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly bodyBase64: string;
  readonly receivedAtMs: number;
}

export interface TunnelSink {
  send(serializedJson: string): void;
}

export interface DurableNamespaceStub {
  fetch(request: Request): Promise<Response>;
}

export interface DurableNamespaceBinding {
  idFromName(name: string): unknown;
  get(id: unknown): DurableNamespaceStub;
}

export interface RelayEnv {
  readonly TUNNEL_HUB: DurableNamespaceBinding;
  readonly HOOKLOOM_RELAY_TOKEN?: string;
}

export function encodeBytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

/**
 * Pure relay coordinator logic shared between the Durable Object class and unit tests.
 */
export class EndpointRelayCoordinator {
  private readonly endpointId: string;
  private readonly sinks = new Set<TunnelSink>();

  constructor(endpointId: string) {
    this.endpointId = endpointId;
  }

  attach(sink: TunnelSink): () => void {
    this.sinks.add(sink);
    return () => {
      this.sinks.delete(sink);
    };
  }

  connectedCliCount(): number {
    return this.sinks.size;
  }

  forwardWebhook(
    deliveryId: string,
    method: string,
    headers: Readonly<Record<string, string>>,
    rawBody: Uint8Array,
    receivedAtMs: number,
  ): { readonly deliveredTo: number; readonly envelope: WebhookIngressEnvelope } {
    const envelope: WebhookIngressEnvelope = {
      type: 'webhook_ingress',
      deliveryId,
      endpointId: this.endpointId,
      method,
      headers,
      bodyBase64: encodeBytesToBase64(rawBody),
      receivedAtMs,
    };
    const payload = JSON.stringify(envelope);
    for (const sink of this.sinks) {
      sink.send(payload);
    }
    return { deliveredTo: this.sinks.size, envelope };
  }
}

export default {
  async fetch(request: Request, env: RelayEnv): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/healthz') {
      return Response.json({ ok: true, service: 'hookloom-relay' });
    }

    const match = /^\/ingest\/([a-zA-Z0-9_-]+)$/.exec(url.pathname);
    const endpointId = match?.[1];
    if (!endpointId) {
      return Response.json({ error: 'not_found' }, { status: 404 });
    }

    const id = env.TUNNEL_HUB.idFromName(endpointId);
    return env.TUNNEL_HUB.get(id).fetch(request);
  },
};
