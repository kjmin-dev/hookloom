import { generateVitestIdempotencySuite, inferZodSchemaSource } from '@webhook-testkit/codegen';
import { createChart, type ChartApi, type SeriesApi } from '@lumen-ticks/core';
import { useEffect, useMemo, useRef, useState } from 'react';

import {
  chaosRunCommand,
  dominantEvent,
  latencyPoints,
  parseCapturesResponse,
  schemaNameFor,
  type CaptureRecord,
} from './captures.js';
import { DEMO_CAPTURES } from './demo.js';
import { ReplayEditor } from './ReplayEditor.js';

/** Served by `webhook-testkit listen` / `webhook-testkit connect`; the Vite dev server proxies it same-origin. */
const CAPTURES_URL = '/api/captures?limit=200';
const POLL_MS = 3_000;

type Feed =
  | { readonly source: 'loading'; readonly captures: readonly CaptureRecord[] }
  | { readonly source: 'live'; readonly captures: readonly CaptureRecord[] }
  | {
      readonly source: 'demo';
      readonly captures: readonly CaptureRecord[];
      readonly reason: string;
    };

function sameCaptures(a: readonly CaptureRecord[], b: readonly CaptureRecord[]): boolean {
  return (
    a.length === b.length &&
    a.every((c, i) => c.id === b[i]?.id && c.targetStatus === b[i]?.targetStatus)
  );
}

function useCaptureFeed(): Feed {
  const [feed, setFeed] = useState<Feed>({ source: 'loading', captures: [] });

  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;

    const poll = async () => {
      try {
        const res = await fetch(CAPTURES_URL, { signal: controller.signal });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const captures = parseCapturesResponse(await res.json());
        setFeed((prev) =>
          prev.source === 'live' && sameCaptures(prev.captures, captures)
            ? prev
            : { source: 'live', captures },
        );
      } catch (err) {
        if (controller.signal.aborted) return;
        const reason = err instanceof Error ? err.message : String(err);
        setFeed((prev) =>
          prev.source === 'demo' && prev.reason === reason
            ? prev
            : { source: 'demo', captures: DEMO_CAPTURES, reason },
        );
      }
      if (!controller.signal.aborted) timer = setTimeout(() => void poll(), POLL_MS);
    };
    void poll();

    return () => {
      controller.abort();
      if (timer !== undefined) clearTimeout(timer);
    };
  }, []);

  return feed;
}

function StatusBadge({ capture }: { readonly capture: CaptureRecord }) {
  const status = capture.targetStatus;
  const ok = status !== null && status >= 200 && status < 300;
  return (
    <span
      className={`rounded px-2 py-0.5 font-mono text-xs ${
        status === null
          ? 'bg-zinc-800 text-zinc-400'
          : ok
            ? 'bg-emerald-500/20 text-emerald-300'
            : 'bg-rose-500/20 text-rose-300'
      }`}
    >
      {status ?? '—'}
      {capture.durationMs !== null ? ` · ${capture.durationMs} ms` : ''}
    </span>
  );
}

export function App() {
  const feed = useCaptureFeed();
  const captures = feed.captures;
  const [activeTab, setActiveTab] = useState<'zod' | 'vitest'>('zod');
  const [chaosCopies, setChaosCopies] = useState(8);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  /** Unsent edits by capture ID, kept while another capture is selected or the feed reconnects. */
  const [drafts, setDrafts] = useState<Readonly<Record<string, string>>>({});
  const chartHostRef = useRef<HTMLDivElement | null>(null);
  const chartRef = useRef<{ chart: ChartApi; series: SeriesApi<'histogram'> } | null>(null);

  // Follow the newest capture until one is picked, then never switch to another on our own: the
  // editor would silently replay the wrong one.
  const selected =
    (selectedId === null ? captures[0] : captures.find((c) => c.id === selectedId)) ?? null;
  const focus = useMemo(() => dominantEvent(captures), [captures]);
  const focusCaptures = useMemo(
    () =>
      focus
        ? captures.filter((c) => c.provider === focus.provider && c.eventName === focus.eventName)
        : [],
    [captures, focus],
  );

  const zodOutput = useMemo(() => {
    if (!focus) return '// No captures yet.';
    const samples = focusCaptures.flatMap((c) => (c.payload ? [c.payload] : []));
    if (samples.length === 0) return '// The captured bodies for this event are not JSON objects.';
    return inferZodSchemaSource(schemaNameFor(focus.provider, focus.eventName), samples);
  }, [focus, focusCaptures]);

  const vitestOutput = useMemo(() => {
    const sample = focusCaptures[0];
    if (!focus || !sample) return '// No captures yet.';
    return generateVitestIdempotencySuite({
      provider: focus.provider,
      eventName: focus.eventName,
      sampleRawBody: sample.rawBody,
      headers: sample.headers,
    });
  }, [focus, focusCaptures]);

  const points = useMemo(() => latencyPoints(captures), [captures]);
  const changeDraft = (id: string, draft: string | null) => {
    setSelectedId(id);
    setDrafts(({ [id]: _previous, ...others }) =>
      draft === null ? others : { ...others, [id]: draft },
    );
  };
  const chaosCommand = selected ? chaosRunCommand(selected.id, chaosCopies) : null;

  useEffect(() => {
    const el = chartHostRef.current;
    if (!el) return undefined;
    const chart = createChart(el, { worker: false, theme: 'dark' });
    chartRef.current = { chart, series: chart.addSeries('histogram') };
    return () => {
      chartRef.current = null;
      chart.destroy();
    };
  }, []);

  useEffect(() => {
    const current = chartRef.current;
    if (!current) return;
    current.series.setData(points);
    current.chart.timeScale().fitContent();
  }, [points]);

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-zinc-800 pb-4">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-amber-400">
            webhook-testkit · raw-byte wiretap, edge DO relay &amp; chaos studio
          </p>
          <h1 className="text-2xl font-semibold tracking-tight">
            Webhook Capture Vault &amp; Schema Codegen
          </h1>
        </div>
        <div className="flex items-center gap-3 rounded-lg border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs">
          <span className="text-zinc-300">Duplicate Storm Copies:</span>
          <input
            type="range"
            min={2}
            max={32}
            value={chaosCopies}
            onChange={(e) => setChaosCopies(Number(e.target.value))}
          />
          <span className="font-mono font-semibold text-amber-400">{chaosCopies}x burst</span>
        </div>
      </header>

      <div
        role="status"
        className={`rounded-lg border px-4 py-2 font-mono text-xs ${
          feed.source === 'live'
            ? 'border-emerald-800 bg-emerald-950/40 text-emerald-300'
            : 'border-amber-800 bg-amber-950/30 text-amber-300'
        }`}
      >
        {feed.source === 'live' &&
          `live · ${captures.length} capture${captures.length === 1 ? '' : 's'} from the local capture vault`}
        {feed.source === 'loading' && 'connecting to the local capture API…'}
        {feed.source === 'demo' &&
          `demo data · no capture API (${feed.reason}). Run \`webhook-testkit listen\` or \`webhook-testkit connect\` (API on 127.0.0.1:4242, or set WEBHOOK_TESTKIT_API).`}
      </div>

      <section className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <h2 className="mb-2 text-sm font-medium text-zinc-300">
          Target Handler Delivery Latency (ms · @lumen-ticks/core)
        </h2>
        {/* The chart auto-sizes to this element, so it needs an explicit height. */}
        <div ref={chartHostRef} className="h-[180px] w-full overflow-hidden rounded-lg" />
      </section>

      {selected && (
        <ReplayEditor
          capture={selected}
          draft={drafts[selected.id] ?? null}
          onDraftChange={(draft) => changeDraft(selected.id, draft)}
          onEngage={() => setSelectedId(selected.id)}
          live={feed.source === 'live'}
        />
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="space-y-2 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <h2 className="text-sm font-medium text-zinc-300">Captured Raw-Byte Deliveries</h2>
          {captures.length === 0 && (
            <p className="text-sm text-zinc-500">No deliveries captured yet.</p>
          )}
          <div className="max-h-96 space-y-2 overflow-auto">
            {captures.map((item) => (
              <button
                type="button"
                key={item.id}
                onClick={() => setSelectedId(item.id)}
                className={`flex w-full items-center justify-between gap-3 rounded-lg border px-3.5 py-2.5 text-left text-sm ${
                  selected?.id === item.id
                    ? 'border-amber-600 bg-zinc-900'
                    : 'border-zinc-800 bg-zinc-950/70'
                }`}
              >
                <div className="min-w-0">
                  <span className="mr-2 font-mono text-xs uppercase text-amber-300">
                    {item.provider}
                  </span>
                  <span className="font-medium text-zinc-100">{item.eventName}</span>
                  <p className="truncate font-mono text-xs text-zinc-500">
                    {item.method} {item.path ?? '(path not recorded)'} · {item.id}
                  </p>
                </div>
                <div className="flex shrink-0 flex-col items-end gap-1">
                  <StatusBadge capture={item} />
                  <span
                    className={`font-mono text-[10px] ${
                      item.verified ? 'text-emerald-400' : 'text-zinc-500'
                    }`}
                  >
                    {item.verified ? 'HMAC OK' : 'NOT VERIFIED'}
                  </span>
                </div>
              </button>
            ))}
          </div>
          {selectedId !== null && !selected && (
            <p className="text-sm text-amber-300">
              The selected capture ({selectedId}) is not in the current list. Pick another one.
            </p>
          )}
          {chaosCommand && (
            <div className="space-y-1">
              <p className="text-xs text-zinc-400">
                Replay this capture as a {chaosCopies}x duplicate storm (exit 3 if the handler is
                not idempotent):
              </p>
              <pre className="overflow-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs text-amber-200">
                {chaosCommand}
              </pre>
            </div>
          )}
        </section>

        <section className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-medium text-zinc-300">
              Live @webhook-testkit/codegen Output
              {focus && (
                <span className="ml-2 font-mono text-xs text-zinc-500">
                  {focus.eventName} · {focusCaptures.length} sample
                  {focusCaptures.length === 1 ? '' : 's'}
                </span>
              )}
            </h2>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setActiveTab('zod')}
                className={`rounded px-2.5 py-1 font-mono text-xs ${
                  activeTab === 'zod' ? 'bg-amber-500 text-zinc-950' : 'bg-zinc-800 text-zinc-300'
                }`}
              >
                Zod Schema
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('vitest')}
                className={`rounded px-2.5 py-1 font-mono text-xs ${
                  activeTab === 'vitest'
                    ? 'bg-amber-500 text-zinc-950'
                    : 'bg-zinc-800 text-zinc-300'
                }`}
              >
                Vitest Suite
              </button>
            </div>
          </div>
          <pre className="max-h-80 overflow-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs text-zinc-300">
            {activeTab === 'zod' ? zodOutput : vitestOutput}
          </pre>
        </section>
      </div>
    </div>
  );
}
