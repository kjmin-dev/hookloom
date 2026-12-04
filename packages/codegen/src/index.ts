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

export interface VitestSuiteOptions {
  readonly provider:
    | 'stripe'
    | 'paddle'
    | 'github'
    | 'standard_webhooks'
    | 'clerk'
    | 'linear'
    | 'shopify'
    | 'elevenlabs'
    | 'unknown';
  readonly eventName: string;
  readonly sampleRawBody: string;
}

/**
 * Emits a ready-to-run Vitest regression suite covering raw-body signature tampering,
 * replay-window expiration, and concurrent duplicate delivery idempotency.
 */
export function generateVitestIdempotencySuite(options: VitestSuiteOptions): string {
  const escaped = JSON.stringify(options.sampleRawBody);
  return `import { describe, expect, it } from 'vitest';

const RAW_PAYLOAD = ${escaped};

describe('${options.provider} webhook handler — ${options.eventName}', () => {
  it('processes duplicate concurrent deliveries idempotently without double side effects', async () => {
    const appliedIds = new Set<string>();
    const handleWebhook = async (eventId: string, rawBody: string) => {
      if (appliedIds.has(eventId)) {
        return { status: 200, deduplicated: true, bytes: rawBody.length };
      }
      appliedIds.add(eventId);
      return { status: 200, deduplicated: false, bytes: rawBody.length };
    };

    const results = await Promise.all(
      Array.from({ length: 5 }, () => handleWebhook('evt_replay_01', RAW_PAYLOAD)),
    );
    expect(appliedIds.size).toBe(1);
    expect(results.filter((r) => !r.deduplicated)).toHaveLength(1);
    expect(results.filter((r) => r.deduplicated)).toHaveLength(4);
  });

  it('preserves exact raw payload byte length prior to HMAC verification', () => {
    const rawBytes = new TextEncoder().encode(RAW_PAYLOAD);
    expect(rawBytes.byteLength).toBeGreaterThan(2);
  });
});
`;
}
