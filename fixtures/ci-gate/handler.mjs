// The server CI runs the gate against: a Stripe webhook route that verifies the exact bytes it
// received and handles each event once. `REGRESSION` reintroduces one common mistake. With `FETCH`
// it asks Stripe for every event first, at an address that nothing outside this file can change.
import { execFile } from 'node:child_process';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';

const PORT = Number(process.env.PORT ?? 3000);
const SECRET = process.env.STRIPE_WEBHOOK_SECRET ?? '';
const REGRESSION = process.env.REGRESSION ?? '';
const FETCH = process.env.FETCH !== undefined;
const TOLERANCE_SEC = 300;

const orders = new Map();
let created = 0;

function isAuthentic(rawBody, header) {
  const parts = header.split(',').map((part) => part.split('='));
  const timestamp = parts.find(([key]) => key === 't')?.[1] ?? '';
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > TOLERANCE_SEC) return false;
  const expected = createHmac('sha256', SECRET).update(`${timestamp}.`).update(rawBody).digest();
  return parts
    .filter(([key]) => key === 'v1')
    .map(([, hex]) => Buffer.from(hex ?? '', 'hex'))
    .some((given) => given.length === expected.length && timingSafeEqual(given, expected));
}

function handleOnce(eventId) {
  const known = orders.get(eventId);
  if (known !== undefined && REGRESSION !== 'duplicates') return known;
  created += 1;
  orders.set(eventId, created);
  return created;
}

// Curl, because it follows the proxy and certificate variables with every version of Node.
function isKnownToStripe(eventId) {
  if (!FETCH) return Promise.resolve(true);
  const url = `https://api.stripe.com/v1/events/${eventId}`;
  return new Promise((resolve) => {
    execFile('curl', ['-sSf', '-u', 'sk_test_ci:', url], (error, _body, stderr) => {
      if (error) console.error(stderr);
      resolve(!error);
    });
  });
}

function reply(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

const server = createServer((req, res) => {
  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));
  req.on('end', async () => {
    if (req.method !== 'POST' || req.url !== '/webhooks/stripe') {
      reply(res, 404, { error: 'not_found' });
      return;
    }
    const rawBody = Buffer.concat(chunks);
    const signature = String(req.headers['stripe-signature'] ?? '');
    if (REGRESSION !== 'unverified' && !isAuthentic(rawBody, signature)) {
      reply(res, 400, { error: 'bad_signature' });
      return;
    }
    const { id } = JSON.parse(rawBody.toString('utf8'));
    if (!(await isKnownToStripe(id))) {
      reply(res, 500, { error: 'stripe_unavailable' });
      return;
    }
    reply(res, 200, { order: handleOnce(id) });
  });
});

server.listen(PORT, () => console.log(`listening on :${PORT}`));
