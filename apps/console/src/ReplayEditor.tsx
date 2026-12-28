import { useDeferredValue, useEffect, useId, useMemo, useState } from 'react';

import type { CaptureRecord } from './captures.js';
import { diffBodies, type DiffRow } from './diff.js';
import { layoutJson, type JsonLayout } from './json-layout.js';
import {
  asTextareaValue,
  deliveryIdHeader,
  FALLBACK_TARGET,
  fetchReplayDefaults,
  lineEndingsOf,
  nextDraft,
  sendReplay,
  type ReplayDefaults,
  type ReplayResult,
  type SignatureMode,
} from './replay.js';

interface ReplayEditorProps {
  readonly capture: CaptureRecord;
  /** Edited body, or `null` while it equals the captured bytes. */
  readonly draft: string | null;
  readonly onDraftChange: (draft: string | null) => void;
  /** Called once the user works with this capture, so newly received ones do not replace it. */
  readonly onEngage: () => void;
  /** Whether the capture comes from a running CLI, which is what sends the replay. */
  readonly live: boolean;
}

type Outcome =
  | { readonly kind: 'sending'; readonly captureId: string }
  | { readonly kind: 'done'; readonly captureId: string; readonly result: ReplayResult }
  | { readonly kind: 'refused'; readonly captureId: string; readonly message: string };

const FIELD =
  'w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-200 focus:border-amber-600 focus:outline-none';
const BUTTON =
  'rounded bg-zinc-800 px-2.5 py-1 font-mono text-xs text-zinc-300 disabled:cursor-not-allowed disabled:opacity-40';

function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

function useReplayDefaults(live: boolean): ReplayDefaults | null {
  const [defaults, setDefaults] = useState<ReplayDefaults | null>(null);
  useEffect(() => {
    if (!live) return undefined;
    const controller = new AbortController();
    fetchReplayDefaults(controller.signal).then(setDefaults, () => {
      // An older CLI has no replay API; sending a replay will report that.
      if (!controller.signal.aborted) setDefaults(null);
    });
    return () => controller.abort();
  }, [live]);
  return live ? defaults : null;
}

const ROW_STYLE: Record<DiffRow['kind'], string> = {
  same: 'text-zinc-500',
  removed: 'bg-rose-500/10 text-rose-300',
  added: 'bg-emerald-500/10 text-emerald-300',
  skipped: 'text-zinc-600 italic',
};
const ROW_MARK: Record<DiffRow['kind'], string> = {
  same: ' ',
  removed: '-',
  added: '+',
  skipped: ' ',
};

function DiffView({ rows }: { readonly rows: readonly DiffRow[] }) {
  return (
    <pre
      aria-label="Changes from the captured body"
      className="max-h-64 overflow-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs"
    >
      {rows.map((row, i) => (
        // Rows have no identity of their own and are always replaced as a whole.
        // oxlint-disable-next-line react/no-array-index-key
        <div key={i} className={ROW_STYLE[row.kind]}>
          {ROW_MARK[row.kind]}{' '}
          {row.kind === 'skipped' ? `… ${row.count} unchanged lines` : row.text}
        </div>
      ))}
    </pre>
  );
}

const SIGNATURE_LABEL: Record<ReplayResult['signatureStatus'], string> = {
  valid: 'sent with a valid signature',
  invalid: 'sent with an invalid signature',
  unchecked: 'signature not checked',
};

function ReplayOutcome({ result }: { readonly result: ReplayResult }) {
  const ok = result.error === null && result.statusCode >= 200 && result.statusCode < 300;
  return (
    <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-950/70 p-3 text-xs">
      <p className="flex flex-wrap items-center gap-2 font-mono">
        <span
          className={`rounded px-2 py-0.5 ${
            ok ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300'
          }`}
        >
          {result.error === null ? result.statusCode : 'no response'} · {result.durationMs} ms
        </span>
        <span className="break-all text-zinc-400">
          {result.method} {result.url}
        </span>
      </p>
      <p className="text-zinc-300">
        {SIGNATURE_LABEL[result.signatureStatus]}
        {result.signatureError !== null && ` (${result.signatureError})`}
      </p>
      {result.error !== null && <p className="text-rose-300">{result.error}</p>}
      {result.responseBytes > 0 && (
        <pre
          aria-label="Response body"
          className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-zinc-900 p-2 font-mono text-zinc-300"
        >
          {result.responseBody}
          {result.responseTruncated && `\n… truncated, ${result.responseBytes} bytes in total`}
        </pre>
      )}
      <details className="text-zinc-400">
        <summary className="cursor-pointer">Sent headers</summary>
        <pre className="overflow-auto p-2 font-mono">
          {Object.entries(result.sentHeaders)
            .map(([name, value]) => `${name}: ${value}`)
            .join('\n')}
          {`\n\nbody sha256: ${result.sentBodySha256}`}
        </pre>
      </details>
    </div>
  );
}

/** Edits one captured body, shows what changed, and replays it through the CLI. */
export function ReplayEditor({ capture, draft, onDraftChange, onEngage, live }: ReplayEditorProps) {
  const defaults = useReplayDefaults(live);
  const [typedTarget, setTypedTarget] = useState<string | null>(null);
  const [preferredMode, setPreferredMode] = useState<SignatureMode>('resign');
  const [newDeliveryId, setNewDeliveryId] = useState(true);
  const [secret, setSecret] = useState('');
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const modeName = useId();

  const text = draft ?? capture.rawBody;
  const deferredText = useDeferredValue(text);
  const diff = useMemo(
    () => diffBodies(capture.rawBody, deferredText),
    [capture.rawBody, deferredText],
  );
  const isJson = useMemo(() => layoutJson(deferredText, 'compact') !== null, [deferredText]);

  const canResign = capture.provider !== 'unknown';
  const signature: SignatureMode = canResign ? preferredMode : 'preserve';
  const idHeader = deliveryIdHeader(capture.provider);
  const target = typedTarget ?? defaults?.defaultTarget ?? FALLBACK_TARGET;
  const shown = outcome?.captureId === capture.id ? outcome : null;
  const sending = outcome?.kind === 'sending';

  const edit = (value: string) => onDraftChange(nextDraft(value, capture.rawBody));
  const relayout = (layout: JsonLayout) => {
    const next = layoutJson(text, layout);
    if (next !== null) edit(next);
  };

  const send = async () => {
    const captureId = capture.id;
    onEngage();
    setOutcome({ kind: 'sending', captureId });
    try {
      const result = await sendReplay({
        capture,
        draft,
        target,
        signature,
        newDeliveryId: newDeliveryId && idHeader !== null,
        secret,
      });
      setOutcome({ kind: 'done', captureId, result });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setOutcome({ kind: 'refused', captureId, message });
    }
  };

  return (
    <section
      onFocus={onEngage}
      className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-medium text-zinc-300">
          Edit &amp; Replay
          <span className="ml-2 font-mono text-xs text-zinc-500">
            {capture.eventName} · {capture.id}
          </span>
        </h2>
        <div className="flex gap-2">
          <button
            type="button"
            className={BUTTON}
            disabled={!capture.bodyIsText || !isJson}
            onClick={() => relayout('pretty')}
          >
            Indent
          </button>
          <button
            type="button"
            className={BUTTON}
            disabled={!capture.bodyIsText || !isJson}
            onClick={() => relayout('compact')}
          >
            Compact
          </button>
          <button
            type="button"
            className={BUTTON}
            disabled={draft === null}
            onClick={() => onDraftChange(null)}
          >
            Reset
          </button>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-2">
          <textarea
            aria-label="Request body"
            className={`${FIELD} h-64 resize-y whitespace-pre-wrap break-all`}
            spellCheck={false}
            readOnly={!capture.bodyIsText}
            value={asTextareaValue(text)}
            onChange={(e) => edit(e.target.value)}
          />
          <p className="font-mono text-xs text-zinc-500">
            {draft === null
              ? `captured bytes, unchanged · ${byteLength(capture.rawBody)} bytes`
              : `edited · ${byteLength(capture.rawBody)} → ${byteLength(draft)} bytes`}
          </p>
          {!capture.bodyIsText && (
            <p className="text-xs text-amber-300">
              This body is not plain UTF-8 text, so it can be replayed but not edited.
            </p>
          )}
          {draft !== null && !isJson && (
            <p className="text-xs text-amber-300">
              Not valid JSON. It will be sent exactly as written.
            </p>
          )}
          {draft !== null && lineEndingsOf(capture.rawBody) === 'mixed' && (
            <p className="text-xs text-amber-300">
              The captured body mixes line endings; the edited one uses \n throughout.
            </p>
          )}
          {diff.kind === 'whitespace' && (
            <p className="text-xs text-zinc-400">
              Only whitespace differs. That still changes the signed bytes.
            </p>
          )}
          {diff.kind === 'changed' && <DiffView rows={diff.rows} />}
        </div>

        <form
          className="space-y-3 text-xs text-zinc-300"
          onSubmit={(e) => {
            e.preventDefault();
            void send();
          }}
        >
          <label className="block space-y-1">
            <span>Target (a local handler; an origin alone keeps the captured path)</span>
            <input
              className={FIELD}
              value={target}
              spellCheck={false}
              onChange={(e) => setTypedTarget(e.target.value)}
            />
          </label>

          <fieldset className="space-y-1">
            <legend className="mb-1">Signature</legend>
            <label className="flex items-center gap-2">
              <input
                type="radio"
                name={modeName}
                checked={signature === 'resign'}
                disabled={!canResign}
                onChange={() => setPreferredMode('resign')}
              />
              Re-sign with the dev secret, dated now
            </label>
            <label className="flex items-center gap-2">
              <input
                type="radio"
                name={modeName}
                checked={signature === 'preserve'}
                onChange={() => setPreferredMode('preserve')}
              />
              Keep the captured signature (an edited body should be rejected)
            </label>
            {!canResign && (
              <p className="text-amber-300">
                No known signature scheme, so this capture cannot be re-signed.
              </p>
            )}
          </fieldset>

          {signature === 'resign' && (
            <>
              {idHeader === null ? (
                <p className="text-zinc-400">
                  This provider identifies events by the ID in the body. Change it to get past a
                  handler that skips events it has already seen.
                </p>
              ) : (
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={newDeliveryId}
                    onChange={(e) => setNewDeliveryId(e.target.checked)}
                  />
                  <span>
                    New <code className="text-zinc-400">{idHeader}</code>, so a handler that skips
                    known deliveries processes it
                  </span>
                </label>
              )}
              <label className="block space-y-1">
                <span>
                  Signing secret{' '}
                  {defaults?.hasSecret === true
                    ? "(empty uses the CLI's --secret)"
                    : '(the CLI has none)'}
                </span>
                <input
                  type="password"
                  autoComplete="off"
                  className={FIELD}
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                />
              </label>
            </>
          )}

          <button
            type="submit"
            disabled={!live || sending}
            className="rounded bg-amber-500 px-3 py-1.5 font-mono text-xs font-semibold text-zinc-950 disabled:cursor-not-allowed disabled:opacity-40"
          >
            {sending ? 'Sending…' : 'Replay'}
          </button>
          {!live && (
            <span className="ml-3 text-zinc-500">Demo data. Start the CLI to replay captures.</span>
          )}
          {shown?.kind === 'refused' && (
            <p role="alert" className="text-rose-300">
              {shown.message}
            </p>
          )}
          {shown?.kind === 'done' && <ReplayOutcome result={shown.result} />}
        </form>
      </div>
    </section>
  );
}
