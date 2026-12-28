import { execFile } from 'node:child_process';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { generateVitestIdempotencySuite, type SuiteProvider } from '../src/index.js';

/** Valid as a plain secret and as a Standard Webhooks base64 secret. */
const SECRET = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
const TOLERANCE_SEC = 300;

const PROVIDERS: readonly SuiteProvider[] = [
  'stripe',
  'paddle',
  'github',
  'standard_webhooks',
  'clerk',
  'linear',
  'shopify',
  'elevenlabs',
  'unknown',
];

const mac = (key: string | Buffer, message: string) =>
  createHmac('sha256', key).update(message).digest();

const hex = (text = '') => Buffer.from(text, 'hex');
const base64 = (text = '') => Buffer.from(text, 'base64');

/** The digest a provider's documentation asks for, the one it got, and the signed time if any. */
function claim(provider: string, headers: IncomingHttpHeaders, raw: string) {
  const header = (name: string) => String(headers[name] ?? '');
  const fields = (name: string, separator: string) =>
    Object.fromEntries(
      header(name)
        .split(separator)
        .map((part) => part.split('=') as [string, string]),
    );
  switch (provider) {
    case 'stripe':
    case 'elevenlabs': {
      const { t, v0, v1 } = fields(`${provider}-signature`, ',');
      return { given: hex(v1 ?? v0), expected: mac(SECRET, `${t}.${raw}`), at: Number(t) };
    }
    case 'paddle': {
      const { ts, h1 } = fields('paddle-signature', ';');
      return { given: hex(h1), expected: mac(SECRET, `${ts}:${raw}`), at: Number(ts) };
    }
    case 'github':
      return {
        given: hex(header('x-hub-signature-256').replace('sha256=', '')),
        expected: mac(SECRET, raw),
      };
    case 'shopify':
      return { given: base64(header('x-shopify-hmac-sha256')), expected: mac(SECRET, raw) };
    case 'linear':
      return {
        given: hex(header('linear-signature')),
        expected: mac(SECRET, raw),
        at: Number((JSON.parse(raw) as { webhookTimestamp: number }).webhookTimestamp) / 1000,
      };
    default: {
      const prefix = provider === 'clerk' ? 'svix' : 'webhook';
      const time = header(`${prefix}-timestamp`);
      return {
        given: base64(header(`${prefix}-signature`).replace('v1,', '')),
        expected: mac(base64(SECRET.slice(6)), `${header(`${prefix}-id`)}.${time}.${raw}`),
        at: Number(time),
      };
    }
  }
}

function isAuthentic(provider: string, headers: IncomingHttpHeaders, raw: string): boolean {
  if (provider === 'unknown') return true;
  const { given, expected, at } = claim(provider, headers, raw);
  const fresh = at === undefined || Math.abs(Date.now() / 1000 - at) <= TOLERANCE_SEC;
  return fresh && given.length === expected.length && timingSafeEqual(given, expected);
}

interface FileResult {
  readonly name: string;
  readonly assertionResults: readonly { readonly title: string; readonly status: string }[];
}

let server: Server;
let dir: string;
let results: ReadonlyMap<string, ReadonlyMap<string, string>>;

/**
 * Runs the generated suites with the real Vitest against a real server: `/verifies/<provider>`
 * checks signatures as that provider documents them, `/trusts/<provider>` accepts everything.
 */
beforeAll(async () => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const [, mode, provider = ''] = (req.url ?? '').split('/');
      const raw = Buffer.concat(chunks).toString('utf8');
      res.statusCode = mode === 'trusts' || isAuthentic(provider, req.headers, raw) ? 200 : 400;
      res.end('{"received":true}');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;

  // Inside the package, so that the suites resolve the same `vitest`.
  dir = await mkdtemp(join(import.meta.dirname, 'generated-'));
  const suite = (mode: string, provider: SuiteProvider) =>
    generateVitestIdempotencySuite({
      provider,
      eventName: 'invoice.paid',
      sampleRawBody: '{ "id":"evt_1",  "webhookTimestamp" : 1700000000000, "name":"Zoë" }',
    }).replace(
      "process.env.WEBHOOK_URL ?? ''",
      JSON.stringify(`http://127.0.0.1:${port}/${mode}/${provider}`),
    );
  const counted = (effects: number) =>
    suite('verifies', 'stripe').replace('return null;', `return ${effects};`);
  await Promise.all([
    ...PROVIDERS.map((p) => writeFile(join(dir, `${p}.test.ts`), suite('verifies', p))),
    writeFile(join(dir, 'trusting.test.ts'), suite('trusts', 'stripe')),
    writeFile(join(dir, 'once.test.ts'), counted(1)),
    writeFile(join(dir, 'twice.test.ts'), counted(2)),
  ]);

  const report = join(dir, 'report.json');
  await new Promise<void>((resolve) => {
    execFile(
      process.execPath,
      [
        join(import.meta.dirname, '../node_modules/vitest/vitest.mjs'),
        'run',
        `--root=${dir}`,
        '--reporter=json',
        `--outputFile=${report}`,
      ],
      { env: { ...process.env, WEBHOOK_SECRET: SECRET } },
      // Exits 1, because some suites are meant to fail.
      () => resolve(),
    );
  });
  const { testResults } = JSON.parse(await readFile(report, 'utf8')) as {
    testResults: readonly FileResult[];
  };
  results = new Map(
    testResults.map((file) => [
      file.name.replace(/^.*\/|\.test\.ts$/g, ''),
      new Map(file.assertionResults.map((test) => [test.title, test.status])),
    ]),
  );
}, 60_000);

afterAll(async () => {
  server?.close();
  if (dir) await rm(dir, { recursive: true, force: true });
});

const ONCE = 'takes effect once, however often it is delivered';
const withStatus = (name: string, status: string) =>
  [...(results.get(name) ?? [])].filter(([, s]) => s === status).map(([title]) => title);

describe('generated Vitest suites, run against a server', () => {
  it.each(PROVIDERS)('passes a handler that verifies %s signatures', (provider) => {
    expect(withStatus(provider, 'failed')).toEqual([]);
    // An unfinished check must not look like a passed one.
    expect(withStatus(provider, 'skipped')).toEqual([ONCE]);
    const unsigned = provider === 'unknown';
    const undated = provider === 'github' || provider === 'shopify';
    expect(withStatus(provider, 'passed')).toHaveLength(unsigned ? 2 : undated ? 4 : 5);
  });

  it('fails a handler that accepts forgeries', () => {
    expect(withStatus('trusting', 'failed')).toEqual([
      'rejects a body that was changed after signing',
      'rejects a delivery without a signature',
      'rejects a delivery that was signed 15 minutes ago',
    ]);
  });

  it('fails a handler that writes twice, once countEffects is filled in', () => {
    expect(withStatus('once', 'failed')).toEqual([]);
    expect(withStatus('once', 'skipped')).toEqual([]);
    expect(withStatus('twice', 'failed')).toEqual([ONCE]);
  });
});
