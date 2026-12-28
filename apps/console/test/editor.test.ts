import { describe, expect, it } from 'vitest';

import { decodeBase64Utf8, encodeBase64Utf8, parseCapturesResponse } from '../src/captures.js';
import { diffBodies, diffLines, foldUnchanged } from '../src/diff.js';
import { layoutJson } from '../src/json-layout.js';
import {
  buildReplayRequest,
  lineEndingsOf,
  nextDraft,
  parseReplayDefaults,
  parseReplayResult,
  replayErrorMessage,
  type ReplayOptions,
} from '../src/replay.js';

function captureOf(bytes: Uint8Array, provider = 'stripe') {
  const [capture] = parseCapturesResponse({
    captures: [
      {
        delivery_id: 'del_1',
        provider,
        received_at_ms: 1,
        headers: {},
        raw_body_base64: btoa(String.fromCharCode(...bytes)),
      },
    ],
  });
  if (!capture) throw new Error('capture did not parse');
  return capture;
}

function textCapture(text: string, provider?: string) {
  return captureOf(new TextEncoder().encode(text), provider);
}

function numberedLines(prefix: string, count: number): string {
  return Array.from({ length: count }, (_, i) => `${prefix}${i}`).join('\n');
}

describe('layoutJson', () => {
  it('changes only whitespace between tokens', () => {
    // JSON.parse + JSON.stringify would alter every one of these values.
    const source =
      '{"id":12345678901234567890,"price":1.0,"big":1E400,"dup":1,"dup":2,"esc":"\\u20a9 \\/ {a, b: [1]} \\"x\\"","empty":{},"list":[],"n":[ 1 , {"k":null} ]}';
    const pretty = layoutJson(source, 'pretty');
    expect(pretty).toBe(
      [
        '{',
        '  "id": 12345678901234567890,',
        '  "price": 1.0,',
        '  "big": 1E400,',
        '  "dup": 1,',
        '  "dup": 2,',
        '  "esc": "\\u20a9 \\/ {a, b: [1]} \\"x\\"",',
        '  "empty": {},',
        '  "list": [],',
        '  "n": [',
        '    1,',
        '    {',
        '      "k": null',
        '    }',
        '  ]',
        '}',
      ].join('\n'),
    );
    expect(layoutJson(pretty ?? '', 'compact')).toBe(
      source.replace('[ 1 , {"k":null} ]', '[1,{"k":null}]'),
    );
  });

  it('matches JSON.stringify for ordinary payloads and refuses invalid JSON', () => {
    const value = { a: [1, 'two', { b: true }], c: { d: null, e: -0.5 }, s: 'back\\slash' };
    expect(layoutJson(JSON.stringify(value), 'pretty')).toBe(JSON.stringify(value, null, 2));
    expect(layoutJson(JSON.stringify(value, null, 4), 'compact')).toBe(JSON.stringify(value));
    expect(layoutJson('"scalar"', 'pretty')).toBe('"scalar"');
    for (const bad of ['', '{', '{"a":1,}', 'a=1&b=2']) {
      expect(layoutJson(bad, 'pretty')).toBeNull();
    }
  });
});

describe('body diff', () => {
  it('shows one edited value of a compact payload as one changed line', () => {
    const before = '{"id":"evt_1","data":{"plan":"pro","seats":5},"type":"x"}';
    const diff = diffBodies(before, before.replace('"pro"', '"team"'));
    expect(diff.kind).toBe('changed');
    const changed = diff.kind === 'changed' ? diff.rows.filter((r) => r.kind !== 'same') : [];
    expect(changed).toEqual([
      { kind: 'removed', text: '    "plan": "pro",' },
      { kind: 'added', text: '    "plan": "team",' },
    ]);
  });

  it('tells whitespace-only edits from no edit, and falls back to raw text for non-JSON', () => {
    expect(diffBodies('{"a":1}', '{"a":1}')).toEqual({ kind: 'unchanged' });
    expect(diffBodies('{"a":1}', '{ "a": 1 }')).toEqual({ kind: 'whitespace' });
    expect(diffBodies('{"a":1}', '{"a":1')).toEqual({
      kind: 'changed',
      rows: [
        { kind: 'removed', text: '{"a":1}' },
        { kind: 'added', text: '{"a":1' },
      ],
    });
  });

  it('reconstructs both sides and folds distant unchanged lines', () => {
    const before = Array.from({ length: 30 }, (_, i) => `line ${i}`);
    const after = before.toSpliced(20, 1, 'new a', 'new b').toSpliced(5, 1);
    const lines = diffLines(before.join('\n'), after.join('\n'));
    const side = (drop: string) => lines.filter((l) => l.kind !== drop).map((l) => l.text);
    expect(side('added')).toEqual(before);
    expect(side('removed')).toEqual(after);

    const rows = foldUnchanged(lines, 2);
    expect(rows.filter((r) => r.kind === 'skipped')).toEqual([
      { kind: 'skipped', count: 3 },
      { kind: 'skipped', count: 10 },
      { kind: 'skipped', count: 7 },
    ]);
  });

  it('stays bounded on bodies too large to align', () => {
    const lines = diffLines(numberedLines('a', 3_000), numberedLines('b', 3_000));
    expect(lines).toHaveLength(6_000);
    expect(lines[0]?.kind).toBe('removed');
  });
});

describe('replay requests', () => {
  const base: Omit<ReplayOptions, 'capture'> = {
    draft: null,
    target: ' http://localhost:3000 ',
    signature: 'resign',
    newDeliveryId: true,
    secret: '',
  };

  it('sends edited text as exact UTF-8 bytes and leaves an unedited body to the CLI', () => {
    const capture = textCapture('{"a":1}');
    expect(buildReplayRequest({ ...base, capture })).toEqual({
      delivery_id: 'del_1',
      signature: 'resign',
      target: 'http://localhost:3000',
      new_delivery_id: true,
    });
    const draft = '{ "currency":\t"₩" }\n';
    const request = buildReplayRequest({
      ...base,
      capture,
      draft,
      signature: 'preserve',
      target: '',
      secret: 'whsec_x',
    });
    // Preserving the captured headers excludes a new delivery ID.
    expect(request).toEqual({
      delivery_id: 'del_1',
      signature: 'preserve',
      body_base64: encodeBase64Utf8(draft),
      secret: 'whsec_x',
    });
    expect(decodeBase64Utf8(encodeBase64Utf8(draft))).toBe(draft);
  });

  it('marks bodies that text editing would corrupt as not editable', () => {
    expect(textCapture('{"currency":"₩"}').bodyIsText).toBe(true);
    expect(captureOf(new Uint8Array([0x7b, 0xff, 0x7d])).bodyIsText).toBe(false);
    // TextDecoder drops a byte order mark, so it would be lost on the way back.
    expect(captureOf(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])).bodyIsText).toBe(false);
  });

  it('gives CRLF bodies back the line endings a textarea removes', () => {
    const captured = '{\r\n  "a": 1\r\n}';
    expect(nextDraft('{\n  "a": 1\n}', captured)).toBeNull();
    expect(nextDraft('{\n  "a": 2\n}', captured)).toBe('{\r\n  "a": 2\r\n}');
    expect(nextDraft('{"a":2}', '{"a":1}')).toBe('{"a":2}');
    expect([captured, 'a\nb', 'a\r\nb\nc', 'a\rb'].map(lineEndingsOf)).toEqual([
      'crlf',
      'lf',
      'mixed',
      'mixed',
    ]);
  });

  it('parses results, defaults and refusals', () => {
    expect(parseReplayDefaults({ default_target: null, has_secret: true })).toEqual({
      defaultTarget: null,
      hasSecret: true,
    });
    const result = parseReplayResult({
      method: 'POST',
      url: 'http://localhost:3000/hooks',
      signature_status: 'invalid',
      signature_error: 'HMAC digest mismatch',
      sent_headers: { 'stripe-signature': 't=1', odd: 3 },
      sent_body_sha256: 'ab',
      status_code: 401,
      duration_ms: 3,
      response_body_base64: encodeBase64Utf8('거부'),
      response_bytes: 6,
      response_truncated: false,
      error: null,
    });
    expect(result).toMatchObject({
      signatureStatus: 'invalid',
      signatureError: 'HMAC digest mismatch',
      sentHeaders: { 'stripe-signature': 't=1' },
      statusCode: 401,
      responseBody: '거부',
      error: null,
    });
    expect(() => parseReplayResult({ status_code: 200 })).toThrow('unexpected');
    expect(replayErrorMessage(422, { error: 'secret_required', message: 'no secret' })).toBe(
      'no secret',
    );
    expect(replayErrorMessage(502, null)).toBe('HTTP 502');
  });
});
