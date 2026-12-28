// End-to-end tunnel check on the real Workers runtime:
// webhook sender -> relay Worker + Durable Object (`wrangler dev`, local workerd)
//   -> `webhook-testkit connect` (WebSocket) -> local target that verifies HMACs over the raw bytes.
//
// Usage: node scripts/e2e-tunnel.mjs   (builds the CLI first; needs `pnpm install` for wrangler)

import { spawn, execFileSync } from 'node:child_process';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, request as httpRequest } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const TOKEN = 'e2e-relay-token';
const STRIPE_SECRET = 'whsec_e2e_stripe';
const GITHUB_SECRET = 'gh_e2e_secret';
const ENDPOINT = 'ep_e2e';

const children = [];
const workDir = mkdtempSync(join(tmpdir(), 'webhook-testkit-e2e-'));
let failures = 0;

function check(name, ok, detail = '') {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}

function freePort() {
  return new Promise((resolvePort, reject) => {
    const server = createNetServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolvePort(port));
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitFor(name, probe, timeoutMs = 60_000) {
  const deadline = Date.now() + timeoutMs;
  const attempt = async () => {
    const ready = await probe().catch(() => false);
    if (ready) return;
    if (Date.now() >= deadline) throw new Error(`timed out waiting for ${name}`);
    await sleep(200);
    return attempt();
  };
  return attempt();
}

function start(name, command, args, options = {}) {
  const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], ...options });
  child.output = '';
  const collect = (chunk) => {
    child.output += chunk.toString();
  };
  child.stdout.on('data', collect);
  child.stderr.on('data', collect);
  child.label = name;
  children.push(child);
  return child;
}

function stop(child) {
  return new Promise((done) => {
    if (child.exitCode !== null || child.signalCode !== null) return done();
    child.once('exit', () => done());
    child.kill('SIGINT');
    setTimeout(() => child.kill('SIGKILL'), 5_000).unref();
  });
}

function hmacHex(secret, message) {
  return createHmac('sha256', secret).update(message).digest();
}

function safeEqualHex(expected, hex) {
  const provided = Buffer.from(hex ?? '', 'hex');
  return provided.length === expected.length && timingSafeEqual(provided, expected);
}

/** Local app: verifies Stripe or GitHub signatures over the exact bytes it receives. */
function startTarget(port) {
  const received = [];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      let ok = false;
      const stripe = req.headers['stripe-signature'];
      const github = req.headers['x-hub-signature-256'];
      if (typeof stripe === 'string') {
        const parts = Object.fromEntries(stripe.split(',').map((p) => p.split('=')));
        const signed = Buffer.concat([Buffer.from(`${parts.t}.`), body]);
        const fresh = Math.abs(Date.now() / 1000 - Number(parts.t)) <= 300;
        ok = fresh && safeEqualHex(hmacHex(STRIPE_SECRET, signed), parts.v1);
      } else if (typeof github === 'string') {
        ok = safeEqualHex(hmacHex(GITHUB_SECRET, body), github.replace(/^sha256=/, ''));
      }
      received.push({ headers: req.headers, body, ok });
      res.writeHead(ok ? 200 : 400, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ verified: ok }));
    });
  });
  return new Promise((r) => server.listen(port, '127.0.0.1', () => r({ server, received })));
}

function sign(cli, provider, secret, payload) {
  const out = execFileSync(
    cli,
    ['sign', '--provider', provider, '--secret', secret, '--payload', payload],
    {
      encoding: 'utf8',
    },
  );
  return JSON.parse(out);
}

async function main() {
  console.log('building webhook-testkit CLI…');
  execFileSync('cargo', ['build', '-q', '-p', 'webhook-testkit'], { cwd: root, stdio: 'inherit' });
  const cli = join(root, 'target', 'debug', 'webhook-testkit');

  const [relayPort, targetPort, apiPort, inspectorPort] = await Promise.all([
    freePort(),
    freePort(),
    freePort(),
    freePort(),
  ]);
  const relayBase = `http://127.0.0.1:${relayPort}`;
  const ingestUrl = `${relayBase}/ingest/${ENDPOINT}`;
  const { server: target, received } = await startTarget(targetPort);

  console.log(`starting wrangler dev on :${relayPort}…`);
  const relay = start(
    'wrangler',
    'pnpm',
    [
      'exec',
      'wrangler',
      'dev',
      '--ip',
      '127.0.0.1',
      '--port',
      String(relayPort),
      '--inspector-port',
      String(inspectorPort),
      '--var',
      `WEBHOOK_TESTKIT_RELAY_TOKEN:${TOKEN}`,
      '--persist-to',
      join(workDir, 'wrangler-state'),
      '--show-interactive-dev-session=false',
      '--log-level',
      'warn',
    ],
    {
      cwd: join(root, 'apps', 'relay-worker'),
      env: { ...process.env, WRANGLER_SEND_METRICS: 'false' },
    },
  );
  await waitFor('relay /healthz', async () => (await fetch(`${relayBase}/healthz`)).ok, 120_000);

  const noCli = await fetch(ingestUrl, { method: 'POST', body: '{}' });
  check('ingest without an attached CLI answers 503', noCli.status === 503, `got ${noCli.status}`);

  const badToken = spawn(
    cli,
    [
      'connect',
      '--relay',
      relayBase,
      '--endpoint',
      ENDPOINT,
      '--forward',
      `http://127.0.0.1:${targetPort}/`,
      '--no-api',
      '--db',
      join(workDir, 'bad.db'),
    ],
    {
      env: { ...process.env, WEBHOOK_TESTKIT_RELAY_TOKEN: 'wrong-token' },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  let badOutput = '';
  badToken.stderr.on('data', (c) => (badOutput += c));
  const badExit = await new Promise((r) => badToken.once('exit', r));
  check(
    'connect with a wrong token exits non-zero without retrying',
    badExit !== 0 && badOutput.includes('401'),
    badOutput.trim().split('\n').at(-1),
  );

  const tunnel = start(
    'webhook-testkit connect',
    cli,
    [
      'connect',
      '--relay',
      relayBase,
      '--endpoint',
      ENDPOINT,
      '--forward',
      `http://127.0.0.1:${targetPort}/webhooks`,
      '--secret',
      STRIPE_SECRET,
      '--db',
      join(workDir, 'captures.db'),
      '--api',
      `127.0.0.1:${apiPort}`,
    ],
    { env: { ...process.env, WEBHOOK_TESTKIT_RELAY_TOKEN: TOKEN } },
  );
  await waitFor('tunnel up', async () => tunnel.output.includes('tunnel up'), 30_000);

  // Whitespace, key order and a multi-byte character are part of the signed bytes.
  const stripeBody =
    '{\n  "id": "evt_e2e_1" ,"type":"invoice.paid",  "amount": 49000, "currency": "₩" }';
  const stripeHeaders = sign(cli, 'stripe', STRIPE_SECRET, stripeBody);
  const signedRes = await fetch(ingestUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...stripeHeaders },
    body: stripeBody,
  });
  const signedJson = await signedRes.json();
  check(
    'signed Stripe webhook reaches the target and returns its 200',
    signedRes.status === 200,
    JSON.stringify(signedJson),
  );
  check('relay reports target timing in the response', Number.isInteger(signedJson.duration_ms));
  const stripeSeen = received.at(-1);
  check(
    'target received byte-identical body',
    stripeSeen?.body.equals(Buffer.from(stripeBody, 'utf8')) === true,
  );
  check(
    'target saw its own Host header',
    stripeSeen?.headers.host === `127.0.0.1:${targetPort}`,
    stripeSeen?.headers.host,
  );

  const tamperedRes = await fetch(ingestUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...stripeHeaders },
    body: stripeBody.replace('"id":', '"id" :'),
  });
  check(
    'tampered Stripe body is rejected by the target (400 mirrored)',
    tamperedRes.status === 400,
    `got ${tamperedRes.status}`,
  );

  const githubBody = '{"action":"opened","number":7,  "pull_request":{"title":"tunnel"}}';
  const githubHeaders = sign(cli, 'github', GITHUB_SECRET, githubBody);
  const githubRes = await fetch(ingestUrl, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-github-event': 'pull_request',
      ...githubHeaders,
    },
    body: githubBody,
  });
  check(
    'signed GitHub webhook reaches the target and returns its 200',
    githubRes.status === 200,
    `got ${githubRes.status}`,
  );

  const big = `{"blob":"${'x'.repeat(2 * 1024 * 1024)}"}`;
  // Too large for argv, so sign this one with node:crypto.
  const bigHeaders = {
    'x-hub-signature-256': `sha256=${hmacHex(GITHUB_SECRET, big).toString('hex')}`,
  };
  const bigRes = await fetch(ingestUrl, { method: 'POST', headers: bigHeaders, body: big });
  check(
    '2 MiB payload survives the tunnel intact',
    bigRes.status === 200 && received.at(-1)?.body.length === big.length,
    `got ${bigRes.status}`,
  );

  // The CLI acknowledges a delivery before recording it, so the last one may still be in flight.
  let captures = [];
  await waitFor(
    'every delivery to be recorded',
    async () => {
      const api = await fetch(`http://127.0.0.1:${apiPort}/api/captures?limit=10`);
      ({ captures } = await api.json());
      return captures.length >= 4;
    },
    10_000,
  ).catch(() => {});
  const stripeCapture = captures.find((c) => c.provider === 'stripe' && c.target_status === 200);
  check('capture API lists tunneled deliveries', captures.length === 4, `got ${captures.length}`);
  check(
    'capture keeps exact bytes, status, timing and local verification',
    stripeCapture !== undefined &&
      Buffer.from(stripeCapture.raw_body_base64, 'base64').equals(
        Buffer.from(stripeBody, 'utf8'),
      ) &&
      stripeCapture.verified === true &&
      Number.isInteger(stripeCapture.target_duration_ms),
  );
  // fetch() silently drops a custom Host header, so use node:http to simulate DNS rebinding.
  const forbiddenStatus = await new Promise((done, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port: apiPort,
        path: '/api/captures',
        headers: { host: 'evil.example' },
      },
      (res) => {
        res.resume();
        done(res.statusCode);
      },
    );
    req.once('error', reject);
    req.end();
  });
  check(
    'capture API refuses non-loopback Host headers',
    forbiddenStatus === 403,
    `got ${forbiddenStatus}`,
  );

  // The console's editor: change the amount, let the CLI re-sign, and use the --forward URL.
  const editedBody = stripeBody.replace('49000', '1');
  const replay = async (signature) => {
    const res = await fetch(`http://127.0.0.1:${apiPort}/api/replay`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        delivery_id: stripeCapture?.delivery_id,
        signature,
        body_base64: Buffer.from(editedBody, 'utf8').toString('base64'),
      }),
    });
    return res.json();
  };
  const resigned = await replay('resign');
  check(
    'edited capture is re-signed and accepted by the forward target',
    resigned.status_code === 200 &&
      resigned.signature_status === 'valid' &&
      received.at(-1)?.body.equals(Buffer.from(editedBody, 'utf8')) === true,
    JSON.stringify(resigned).slice(0, 300),
  );
  const preserved = await replay('preserve');
  check(
    'edited capture with its captured signature is rejected by the forward target',
    preserved.status_code === 400 && preserved.signature_status === 'invalid',
    JSON.stringify(preserved).slice(0, 300),
  );

  await stop(tunnel);
  check('connect exits cleanly on SIGINT', tunnel.exitCode === 0, `exit ${tunnel.exitCode}`);
  let afterStop = 0;
  await waitFor(
    'relay to notice the CLI left',
    async () => {
      afterStop = (await fetch(ingestUrl, { method: 'POST', body: '{}' })).status;
      return afterStop === 503;
    },
    10_000,
  ).catch(() => {});
  check('relay answers 503 again once the CLI disconnects', afterStop === 503, `got ${afterStop}`);

  await stop(relay);
  target.close();
}

try {
  await main();
} catch (err) {
  failures += 1;
  console.error(err instanceof Error ? (err.stack ?? err.message).slice(0, 2_000) : err);
  for (const child of children) {
    console.error(`--- ${child.label} output ---\n${child.output}`);
  }
} finally {
  await Promise.all(children.map(stop));
  rmSync(workDir, { recursive: true, force: true });
}

if (failures > 0) {
  console.error(`\n${failures} tunnel e2e check(s) failed`);
  process.exit(1);
}
console.log('\nall tunnel e2e checks passed');
process.exit(0);
