// The server CI runs the gate against: a Stripe webhook route that verifies the exact bytes it
// received and handles each event once. `REGRESSION` reintroduces one common mistake.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';

const PORT = Number(process.env.PORT ?? 3000);
const SECRET = process.env.STRIPE_WEBHOOK_SECRET ?? '';
const REGRESSION = process.env.REGRESSION ?? '';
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

function reply(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

const server = createServer((req, res) => {
  const chunks = [];
  req.on('data', (chunk) => chunks.push(chunk));
  req.on('end', () => {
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
    reply(res, 200, { order: handleOnce(JSON.parse(rawBody.toString('utf8')).id) });
  });
});

server.listen(PORT, () => console.log(`listening on :${PORT}`));
