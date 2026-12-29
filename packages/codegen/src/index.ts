export type SchemaNode =
  | { readonly kind: 'string' | 'number' | 'boolean' | 'null' | 'unknown' }
  | { readonly kind: 'array'; readonly element: SchemaNode }
  | {
      readonly kind: 'object';
      readonly fields: readonly {
        readonly key: string;
        readonly optional: boolean;
        readonly schema: SchemaNode;
      }[];
    }
  | { readonly kind: 'union'; readonly variants: readonly SchemaNode[] };

function nodeKey(node: SchemaNode): string {
  switch (node.kind) {
    case 'string':
    case 'number':
    case 'boolean':
    case 'null':
    case 'unknown':
      return node.kind;
    case 'array':
      return `array<${nodeKey(node.element)}>`;
    case 'object':
      return `obj{${node.fields.map((f) => `${f.key}${f.optional ? '?' : ''}:${nodeKey(f.schema)}`).join(',')}}`;
    case 'union':
      return `union(${node.variants.map((v) => nodeKey(v)).join('|')})`;
  }
}

export function inferSingleSample(sample: unknown): SchemaNode {
  if (sample === null) return { kind: 'null' };
  switch (typeof sample) {
    case 'string':
      return { kind: 'string' };
    case 'number':
      return { kind: 'number' };
    case 'boolean':
      return { kind: 'boolean' };
    case 'object': {
      if (Array.isArray(sample)) {
        if (sample.length === 0) {
          return { kind: 'array', element: { kind: 'unknown' } };
        }
        const merged = mergeSchemaNodes(sample.map((item) => inferSingleSample(item)));
        return { kind: 'array', element: merged };
      }
      const record = sample as Record<string, unknown>;
      const keys = Object.keys(record).toSorted();
      return {
        kind: 'object',
        fields: keys.map((key) => ({
          key,
          optional: false,
          schema: inferSingleSample(record[key]),
        })),
      };
    }
    default:
      return { kind: 'unknown' };
  }
}

export function mergeSchemaNodes(nodes: readonly SchemaNode[]): SchemaNode {
  if (nodes.length === 0) return { kind: 'unknown' };
  const first = nodes[0];
  if (nodes.length === 1 && first) return first;

  const flattened: SchemaNode[] = [];
  for (const n of nodes) {
    if (n.kind === 'union') {
      flattened.push(...n.variants);
    } else {
      flattened.push(n);
    }
  }

  const objects = flattened.filter(
    (n): n is Extract<SchemaNode, { readonly kind: 'object' }> => n.kind === 'object',
  );
  const nonObjects = flattened.filter((n) => n.kind !== 'object');

  const deduplicated: SchemaNode[] = [];
  const seen = new Set<string>();

  if (objects.length > 0) {
    const mergedObj = mergeObjectNodes(objects);
    seen.add(nodeKey(mergedObj));
    deduplicated.push(mergedObj);
  }

  for (const item of nonObjects) {
    const k = nodeKey(item);
    if (!seen.has(k)) {
      seen.add(k);
      deduplicated.push(item);
    }
  }

  const only = deduplicated[0];
  if (deduplicated.length === 1 && only) return only;
  return { kind: 'union', variants: deduplicated };
}

function mergeObjectNodes(
  objects: readonly Extract<SchemaNode, { readonly kind: 'object' }>[],
): Extract<SchemaNode, { readonly kind: 'object' }> {
  const allKeys = new Set<string>();
  for (const obj of objects) {
    for (const f of obj.fields) {
      allKeys.add(f.key);
    }
  }
  const sortedKeys = [...allKeys].toSorted();
  const fields = sortedKeys.map((key) => {
    const childSchemas: SchemaNode[] = [];
    let presentCount = 0;
    let anyOptional = false;
    for (const obj of objects) {
      const found = obj.fields.find((f) => f.key === key);
      if (found) {
        presentCount += 1;
        if (found.optional) anyOptional = true;
        childSchemas.push(found.schema);
      }
    }
    return {
      key,
      optional: anyOptional || presentCount < objects.length,
      schema: mergeSchemaNodes(childSchemas),
    };
  });
  return { kind: 'object', fields };
}

export function renderZodExpression(node: SchemaNode): string {
  switch (node.kind) {
    case 'string':
      return 'z.string()';
    case 'number':
      return 'z.number()';
    case 'boolean':
      return 'z.boolean()';
    case 'null':
      return 'z.null()';
    case 'unknown':
      return 'z.unknown()';
    case 'array':
      return `z.array(${renderZodExpression(node.element)})`;
    case 'object': {
      if (node.fields.length === 0) return 'z.object({})';
      const props = node.fields
        .map((f) => {
          const base = renderZodExpression(f.schema);
          return `  ${JSON.stringify(f.key)}: ${f.optional ? `${base}.optional()` : base},`;
        })
        .join('\n');
      return `z.object({\n${props}\n})`;
    }
    case 'union':
      return `z.union([${node.variants.map((v) => renderZodExpression(v)).join(', ')}])`;
  }
}

export function inferZodSchemaSource(schemaName: string, samples: readonly unknown[]): string {
  const merged = mergeSchemaNodes(samples.map((s) => inferSingleSample(s)));
  return `import { z } from 'zod';\n\nexport const ${schemaName} = ${renderZodExpression(merged)};\nexport type ${schemaName}Payload = z.infer<typeof ${schemaName}>;\n`;
}

export type SuiteProvider =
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
  | 'unknown';

export interface VitestSuiteOptions {
  readonly provider: SuiteProvider;
  readonly eventName: string;
  readonly sampleRawBody: string;
  /** Captured headers. Only those that describe the event, such as `x-github-event`, are used. */
  readonly headers?: Readonly<Record<string, string>>;
}

interface Signing {
  /** Body of `sign(rawBody, timestampSec)`, which returns the signature headers. */
  readonly sign: string;
  /** Whether the signature covers its time, so that an old one can be refused. */
  readonly expires: boolean;
}

const hmac = (key: string, message: string, encoding: 'hex' | 'base64') =>
  `createHmac('sha256', ${key}).update(${message}).digest('${encoding}')`;

const MESSAGE_ID = `const id = \`msg_\${createHash('sha256').update(rawBody).digest('hex').slice(0, 24)}\`;`;

const svix = (prefix: 'svix' | 'webhook'): Signing => ({
  sign: `  ${MESSAGE_ID}
  const key = Buffer.from(SECRET.replace(/^whsec_/, ''), 'base64');
  const mac = ${hmac('key', '`${id}.${timestampSec}.${rawBody}`', 'base64')};
  return {
    '${prefix}-id': id,
    '${prefix}-timestamp': String(timestampSec),
    '${prefix}-signature': \`v1,\${mac}\`,
  };`,
  expires: true,
});

const SIGNING: Readonly<Record<Exclude<SuiteProvider, 'unknown'>, Signing>> = {
  stripe: {
    sign: `  const mac = ${hmac('SECRET', '`${timestampSec}.${rawBody}`', 'hex')};
  return { 'stripe-signature': \`t=\${timestampSec},v1=\${mac}\` };`,
    expires: true,
  },
  paddle: {
    sign: `  const mac = ${hmac('SECRET', '`${timestampSec}:${rawBody}`', 'hex')};
  return { 'paddle-signature': \`ts=\${timestampSec};h1=\${mac}\` };`,
    expires: true,
  },
  github: {
    sign: `  const mac = ${hmac('SECRET', 'rawBody', 'hex')};
  return { 'x-hub-signature-256': \`sha256=\${mac}\` };`,
    expires: false,
  },
  standard_webhooks: svix('webhook'),
  clerk: svix('svix'),
  linear: {
    sign: `  return { 'linear-signature': ${hmac('SECRET', 'rawBody', 'hex')} };`,
    expires: true,
  },
  shopify: {
    sign: `  return { 'x-shopify-hmac-sha256': ${hmac('SECRET', 'rawBody', 'base64')} };`,
    expires: false,
  },
  shopify_events: {
    sign: `  return { 'shopify-hmac-sha256': ${hmac('SECRET', 'rawBody', 'base64')} };`,
    expires: false,
  },
  elevenlabs: {
    sign: `  const mac = ${hmac('SECRET', '`${timestampSec}.${rawBody}`', 'hex')};
  return { 'elevenlabs-signature': \`t=\${timestampSec},v0=\${mac}\` };`,
    expires: true,
  },
  // Polar's first secrets are used as text, prefix included. Nothing in a secret tells which it is,
  // so there is a signature for each reading, which is what Standard Webhooks allows during a
  // rotation. Without the prefix it is the secret of `polar webhook listen`, which is text too.
  polar: {
    sign: `  ${MESSAGE_ID}
  const keys = SECRET.startsWith('whsec_')
    ? [Buffer.from(SECRET.slice(6), 'base64'), SECRET]
    : [SECRET];
  const macs = keys.map((key) => ${hmac('key', '`${id}.${timestampSec}.${rawBody}`', 'base64')});
  return {
    'webhook-id': id,
    'webhook-timestamp': String(timestampSec),
    'webhook-signature': macs.map((mac) => \`v1,\${mac}\`).join(' '),
  };`,
    expires: true,
  },
  portone: svix('webhook'),
  tosspayments: {
    sign: `  const koreanTime = new Date((timestampSec + 9 * 3600) * 1000).toISOString();
  const time = \`\${koreanTime.slice(0, 19)}+09:00\`;
  const mac = ${hmac('SECRET', '`${rawBody}:${time}`', 'base64')};
  return {
    // New for every attempt, so it does not identify the event.
    'tosspayments-webhook-transmission-id': \`whtrans_\${randomUUID().replaceAll('-', '')}\`,
    'tosspayments-webhook-transmission-time': time,
    'tosspayments-webhook-signature': \`v1:\${mac}\`,
  };`,
    expires: true,
  },
};

const EVENT_HEADER =
  /^(?:content-type|x-github-.+|(?:x-)?shopify-.+|linear-.+|tosspayments-.+|webhook-api-version)$/;
const SIGNATURE_HEADER = /(?:signature|hmac|timestamp|transmission-(?:id|time))/;

function eventHeaders(headers: Readonly<Record<string, string>>): Record<string, string> {
  const kept = Object.entries(headers)
    .map(([name, value]) => [name.toLowerCase(), value] as const)
    .filter(([name]) => EVENT_HEADER.test(name) && !SIGNATURE_HEADER.test(name));
  return { 'content-type': 'application/json', ...Object.fromEntries(kept) };
}

/**
 * Emits a Vitest suite that sends the sampled event to the user's running webhook handler: valid,
 * as concurrent copies, tampered with, expired and unsigned. What the handler stored is only
 * checked once the user fills in `countEffects`; until then that test is reported as skipped.
 */
export function generateVitestIdempotencySuite(options: VitestSuiteOptions): string {
  const signing = options.provider === 'unknown' ? null : SIGNING[options.provider];
  const cryptoImports = ['createHash', 'createHmac', 'randomUUID']
    .filter((name) => signing?.sign.includes(`${name}(`))
    .join(', ');
  const title = JSON.stringify(`${options.provider} webhook handler: ${options.eventName}`);
  // Linear signs a time inside the body, so a delivery is dated there before it is signed.
  const dated =
    options.provider === 'linear'
      ? 'RAW_BODY.replace(/("webhookTimestamp"\\s*:\\s*)\\d+/, `$1${timestampSec * 1000}`)'
      : 'RAW_BODY';

  const setup = signing
    ? `const SECRET = process.env.WEBHOOK_SECRET ?? '';

function sign(rawBody: string, timestampSec: number): Record<string, string> {
${signing.sign}
}

/** The event as the provider would send it at \`timestampSec\`. */
function signed(timestampSec = Math.floor(Date.now() / 1000)) {
  const rawBody = ${dated};
  return { rawBody, headers: sign(rawBody, timestampSec) };
}`
    : `/** The event as it was captured. No known signature was found, so none is sent. */
function signed() {
  return { rawBody: RAW_BODY, headers: {} };
}`;

  const rejections = signing
    ? `
  it('rejects a body that was changed after signing', async () => {
    const { rawBody, headers } = signed();
    expect(await deliver({ rawBody: rawBody.replace('{', '{ '), headers })).toBe('4xx');
  });

  it('rejects a delivery without a signature', async () => {
    expect(await deliver({ rawBody: signed().rawBody, headers: {} })).toBe('4xx');
  });
${
  signing.expires
    ? `
  it('rejects a delivery that was signed 15 minutes ago', async () => {
    expect(await deliver(signed(Math.floor(Date.now() / 1000) - 900))).toBe('4xx');
  });
`
    : ''
}`
    : '';

  return `// Start your server, then run this with ${signing ? 'WEBHOOK_URL and WEBHOOK_SECRET' : 'WEBHOOK_URL'} set, e.g.
// WEBHOOK_URL=http://localhost:3000/webhooks/${options.provider}
${signing ? `import { ${cryptoImports} } from 'node:crypto';\n` : ''}import { beforeAll, describe, expect, it } from 'vitest';

const URL = process.env.WEBHOOK_URL ?? '';
const RAW_BODY = ${JSON.stringify(options.sampleRawBody)};
const EVENT_HEADERS = ${JSON.stringify(eventHeaders(options.headers ?? {}), null, 2)};

/**
 * Return how often this event has taken effect, e.g. how many payments your database has for it.
 * Most handlers give every copy the same answer, so only this shows a second write.
 */
async function countEffects(): Promise<number | null> {
  return null;
}

${setup}

/** Delivers the event and returns the class of the answer, e.g. '2xx'. */
async function deliver(delivery: { rawBody: string; headers: Record<string, string> }) {
  const response = await fetch(URL, {
    method: 'POST',
    headers: { ...EVENT_HEADERS, ...delivery.headers },
    body: delivery.rawBody,
  });
  await response.arrayBuffer();
  return \`\${Math.floor(response.status / 100)}xx\`;
}

describe(${title}, () => {
  beforeAll(() => {
    if (URL === ''${signing ? " || SECRET === ''" : ''}) {
      throw new Error('Set ${signing ? 'WEBHOOK_URL and WEBHOOK_SECRET' : 'WEBHOOK_URL'} to your running server.');
    }
  });

  it('accepts the event', async () => {
    expect(await deliver(signed())).toBe('2xx');
  });

  it('accepts concurrent copies of it', async () => {
    const copies = Array.from({ length: 8 }, () => signed());
    expect(await Promise.all(copies.map(deliver))).toEqual(copies.map(() => '2xx'));
  });

  it('takes effect once, however often it is delivered', async (context) => {
    const effects = await countEffects();
    context.skip(effects === null, 'countEffects() is not implemented yet');
    expect(effects).toBe(1);
  });
${rejections}});
`;
}
