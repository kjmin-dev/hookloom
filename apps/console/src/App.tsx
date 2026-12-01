import { generateVitestIdempotencySuite, inferZodSchemaSource } from '@hookloom/codegen';
import { createChart } from '@lumen-ticks/core';
import { useEffect, useMemo, useRef, useState } from 'react';

interface DemoCapture {
  readonly id: string;
  readonly provider: 'stripe' | 'paddle' | 'github' | 'standard_webhooks';
  readonly eventName: string;
  readonly verified: boolean;
  readonly durationMs: number;
  readonly timeMs: number;
  readonly payload: Record<string, unknown>;
}

const CAPTURES: readonly DemoCapture[] = [
  {
    id: 'del_01jdx_a',
    provider: 'stripe',
    eventName: 'customer.subscription.updated',
    verified: true,
    durationMs: 22,
    timeMs: 1_764_590_001_000,
    payload: { id: 'evt_1', livemode: true, plan: 'pro', cancelAt: null },
  },
  {
    id: 'del_01jdx_b',
    provider: 'stripe',
    eventName: 'customer.subscription.updated',
    verified: true,
    durationMs: 38,
    timeMs: 1_764_590_002_000,
    payload: { id: 'evt_2', livemode: true, plan: 'team', cancelAt: 1_766_000_000, coupon: 'BF26' },
  },
  {
    id: 'del_01jdx_c',
    provider: 'paddle',
    eventName: 'transaction.completed',
    verified: false,
    durationMs: 4,
    timeMs: 1_764_590_003_000,
    payload: { event_id: 'ntf_9', status: 'completed', currency_code: 'KRW', total: 49000 },
  },
];

export function App() {
  const [activeTab, setActiveTab] = useState<'zod' | 'vitest'>('zod');
  const [chaosCopies, setChaosCopies] = useState(8);
  const chartRef = useRef<HTMLDivElement | null>(null);

  const stripeSamples = useMemo(
    () => CAPTURES.filter((c) => c.provider === 'stripe').map((c) => c.payload),
    [],
  );

  const zodOutput = useMemo(
    () => inferZodSchemaSource('StripeSubscriptionUpdated', stripeSamples),
    [stripeSamples],
  );

  const vitestOutput = useMemo(
    () =>
      generateVitestIdempotencySuite({
        provider: 'stripe',
        eventName: 'customer.subscription.updated',
        sampleRawBody: JSON.stringify(CAPTURES[0]?.payload ?? {}),
      }),
    [],
  );

  useEffect(() => {
    const el = chartRef.current;
    if (!el) return undefined;
    const chart = createChart(el, { worker: false, theme: 'dark', height: 180 });
    const hist = chart.addSeries('histogram');
    hist.setData(CAPTURES.map((c) => ({ time: c.timeMs, value: c.durationMs })));
    chart.timeScale().fitContent();
    return () => {
      chart.destroy();
    };
  }, []);

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-zinc-800 pb-4">
        <div>
          <p className="font-mono text-xs uppercase tracking-widest text-amber-400">
            hookloom · raw-byte wiretap, edge DO relay &amp; chaos studio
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

      <section className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
        <h2 className="mb-2 text-sm font-medium text-zinc-300">
          Target Handler Delivery Latency (ms · @lumen-ticks/core)
        </h2>
        <div ref={chartRef} className="w-full overflow-hidden rounded-lg" />
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="space-y-2 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <h2 className="text-sm font-medium text-zinc-300">Captured Raw-Byte Deliveries</h2>
          {CAPTURES.map((item) => (
            <div
              key={item.id}
              className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950/70 px-3.5 py-2.5 text-sm"
            >
              <div>
                <span className="mr-2 font-mono text-xs uppercase text-amber-300">
                  {item.provider}
                </span>
                <span className="font-medium text-zinc-100">{item.eventName}</span>
                <p className="font-mono text-xs text-zinc-500">{item.id}</p>
              </div>
              <span
                className={`rounded px-2 py-0.5 font-mono text-xs ${
                  item.verified
                    ? 'bg-emerald-500/20 text-emerald-300'
                    : 'bg-rose-500/20 text-rose-300'
                }`}
              >
                {item.verified ? 'HMAC OK' : 'INVALID SIG'}
              </span>
            </div>
          ))}
        </section>

        <section className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-medium text-zinc-300">Live @hookloom/codegen Output</h2>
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
