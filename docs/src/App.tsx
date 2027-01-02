import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ArrowRightLeft,
  CheckCircle2,
  Cpu,
  Github,
  Network,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Zap,
} from 'lucide-react';
import {
  FaultRule,
  PoolStrategy,
  runWasmSimulation,
  SimStep,
  SimulationReport,
} from './wasmBridge';

type Lang = 'en' | 'tr';

interface Scenario {
  id: string;
  titleEn: string;
  titleTr: string;
  descEn: string;
  descTr: string;
  sql: string;
  rules: FaultRule[];
}

const SCENARIOS: Scenario[] = [
  {
    id: 'pgbouncer_26000',
    titleEn: 'PgBouncer Transaction-Pooling Prepared Statement Collision (SQLSTATE 26000)',
    titleTr: 'PgBouncer Transaction-Pooling Prepared Statement Çakışması (SQLSTATE 26000)',
    descEn: 'Rotates backend PostgreSQL connection on ReadyForQuery(I); catches named PREPARE/Bind breaking with 26000.',
    descTr: 'ReadyForQuery(I) sınırında arka uç sunucuyu değiştirir; isimli PREPARE/Bind kullanımında 26000 hatasını yakalar.',
    sql: [
      'PREPARE get_order AS SELECT id, status, cents FROM orders WHERE id = $1',
      'BEGIN',
      'EXECUTE get_order(1042)',
      'COMMIT',
    ].join('\n'),
    rules: [
      {
        id: 'PGBOUNCER-TX-SWAP',
        enabled: true,
        sql_contains: '',
        target_verb: null,
        every_n: 1,
        max_fires: 0,
        action: { type: 'pooler_backend_swap' },
      },
    ],
  },
  {
    id: 'ser_40001',
    titleEn: 'SQLSTATE 40001 Serialization Failure + Unit-of-Work Replay',
    titleTr: 'SQLSTATE 40001 Serialization Hatası & Transaction Tekrarı',
    descEn: 'Injects ErrorResponse 40001 + ReadyForQuery(E) on the first UPDATE; verifies ROLLBACK + backoff recovery.',
    descTr: 'İlk UPDATE sorgusunda 40001 + ReadyForQuery(E) enjekte eder; ROLLBACK ve backoff ile kurtarmayı doğrular.',
    sql: [
      'BEGIN ISOLATION LEVEL SERIALIZABLE',
      'SELECT balance FROM accounts WHERE id = 42 FOR UPDATE',
      'UPDATE accounts SET balance = balance - 250 WHERE id = 42',
      'INSERT INTO ledger_events (account_id, delta) VALUES (42, -250)',
      'COMMIT',
    ].join('\n'),
    rules: [
      {
        id: 'INJECT-40001-UPDATE',
        enabled: true,
        sql_contains: 'UPDATE accounts',
        target_verb: null,
        every_n: 1,
        max_fires: 1,
        action: {
          type: 'pg_error',
          sqlstate: '40001',
          severity: 'ERROR',
          message: 'could not serialize access due to concurrent update',
          close_after: false,
        },
      },
    ],
  },
  {
    id: 'deadlock_40p01',
    titleEn: 'SQLSTATE 40P01 Lock-Order Deadlock Injection',
    titleTr: 'SQLSTATE 40P01 Kilit Sırası Deadlock Enjeksiyonu',
    descEn: 'Simulates lock-graph cycle abort on SELECT ... FOR UPDATE twice before succeeding on attempt #3.',
    descTr: 'SELECT ... FOR UPDATE üzerinde 2 kez 40P01 deadlock üretip 3. denemede kurtarmayı test eder.',
    sql: [
      'BEGIN',
      'SELECT * FROM seats WHERE flight_id = 900 AND seat_no = 12 FOR UPDATE',
      'UPDATE seats SET reserved_by = 7712 WHERE flight_id = 900 AND seat_no = 12',
      'COMMIT',
    ].join('\n'),
    rules: [
      {
        id: 'INJECT-40P01-TWICE',
        enabled: true,
        sql_contains: 'FOR UPDATE',
        target_verb: null,
        every_n: 1,
        max_fires: 2,
        action: {
          type: 'pg_error',
          sqlstate: '40P01',
          severity: 'ERROR',
          message: 'deadlock detected: Process 18421 waits for ShareLock on transaction 99412',
          close_after: false,
        },
      },
    ],
  },
  {
    id: 'commit_drop',
    titleEn: 'Mid-COMMIT TCP Reset (In-Doubt 08006 Ambiguity)',
    titleTr: 'COMMIT Sırasında TCP Kopması (Belirsiz 08006 Durumu)',
    descEn: 'Drops the socket right as COMMIT hits the wire — exposes duplicate-charge risk without idempotency keys.',
    descTr: 'COMMIT paketi teldeyken TCP bağlantısını koparır; idempotency anahtarı olmadan çift çekim riskini gösterir.',
    sql: [
      'BEGIN',
      "INSERT INTO payment_intents (idempotency_key, cents) VALUES ('idem_991a', 4900) ON CONFLICT DO NOTHING",
      'COMMIT',
    ].join('\n'),
    rules: [
      {
        id: 'DROP-AT-COMMIT-ONCE',
        enabled: true,
        sql_contains: 'COMMIT',
        target_verb: 'commit',
        every_n: 1,
        max_fires: 1,
        action: { type: 'drop_connection_at_commit' },
      },
    ],
  },
  {
    id: 'split_frame_jitter',
    titleEn: '5-Byte TCP Packet Fragmentation + L7 Latency Jitter',
    titleTr: '5 Baytlık TCP Paket Parçalanması + L7 Gecikme Jitter',
    descEn: 'Fragments pgwire SimpleQuery frames into 5-byte TCP chunks with +35ms jitter to stress stream parsers.',
    descTr: 'pgwire çerçevelerini 5 baytlık TCP parçalarına böler ve +35ms gecikme ekleyerek akış okuyucularını zorlar.',
    sql: [
      'BEGIN',
      'SELECT id, payload FROM outbox_queue WHERE dispatched_at IS NULL LIMIT 25 FOR UPDATE SKIP LOCKED',
      'UPDATE outbox_queue SET dispatched_at = NOW() WHERE id = 101',
      'COMMIT',
    ].join('\n'),
    rules: [
      {
        id: 'TCP-5B-FRAGMENT',
        enabled: true,
        sql_contains: 'SELECT',
        target_verb: null,
        every_n: 1,
        max_fires: 0,
        action: { type: 'split_tcp_packet', chunk_size: 5, inter_chunk_delay_ms: 3 },
      },
      {
        id: 'JITTER-35MS',
        enabled: true,
        sql_contains: 'UPDATE',
        target_verb: null,
        every_n: 1,
        max_fires: 0,
        action: { type: 'latency_jitter', delay_ms: 35 },
      },
    ],
  },
];

export default function App() {
  const [lang, setLang] = useState<Lang>('en');
  const [activeId, setActiveId] = useState<string>(SCENARIOS[0].id);
  const [sqlText, setSqlText] = useState<string>(SCENARIOS[0].sql);
  const [rules, setRules] = useState<FaultRule[]>(SCENARIOS[0].rules);
  const [strategy, setStrategy] = useState<PoolStrategy>('tx_aware_exponential_retry');
  const [maxRetries, setMaxRetries] = useState<number>(3);
  const [report, setReport] = useState<SimulationReport | null>(null);
  const [selectedStep, setSelectedStep] = useState<SimStep | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function executeSim(
    nextSql = sqlText,
    nextRules = rules,
    nextStrategy = strategy,
    nextRetries = maxRetries,
  ) {
    try {
      setErr(null);
      const statements = nextSql
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      const rep = await runWasmSimulation({
        sql_statements: statements,
        policy: { rules: nextRules },
        strategy: nextStrategy,
        max_retries: nextRetries,
        base_backoff_ms: 25,
      });
      setReport(rep);
      const faultStep = rep.steps.find((s) => s.fault_injected) || rep.steps[0] || null;
      setSelectedStep(faultStep);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    void executeSim();
  }, []);

  function pickScenario(sc: Scenario) {
    setActiveId(sc.id);
    setSqlText(sc.sql);
    setRules(sc.rules);
    void executeSim(sc.sql, sc.rules, strategy, maxRetries);
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800/80 bg-slate-900/60 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/15 ring-1 ring-sky-500/40">
              <Network className="h-5 w-5 text-sky-400" />
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="font-mono text-xl font-bold tracking-tight text-white">pgwire-fault</h1>
                <span className="rounded-full bg-sky-500/15 px-2.5 py-0.5 font-mono text-xs font-medium text-sky-300 ring-1 ring-sky-500/30">
                  v0.3.0 · Rust Tokio + WASM
                </span>
              </div>
              <p className="text-xs text-slate-400">
                {lang === 'en'
                  ? 'L7 PostgreSQL v3 wire-protocol chaos proxy & connection-pool retry resilience simulator.'
                  : 'L7 PostgreSQL v3 protokol kaos vekili ve bağlantı havuzu retry dayanıklılık simülatörü.'}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden items-center gap-1.5 rounded-lg bg-slate-800/90 px-3 py-1.5 font-mono text-xs text-sky-300 ring-1 ring-slate-700 md:inline-flex">
              <Cpu className="h-3.5 w-3.5" />
              {lang === 'en'
                ? 'Rust -> WASM Codec Active (pgwire_fault_wasm.wasm)'
                : 'Gerçek Rust -> WASM Protokol Motoru Aktif'}
            </span>
            <button
              onClick={() => setLang(lang === 'en' ? 'tr' : 'en')}
              className="rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 font-mono text-xs font-semibold text-slate-200 hover:border-slate-500"
            >
              {lang === 'en' ? 'TR' : 'EN'}
            </button>
            <a
              href="https://github.com/zaidrain06/pgwire-fault"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-500/60"
            >
              <Github className="h-3.5 w-3.5" />
              GitHub
            </a>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        {err && (
          <div className="rounded-xl border border-red-500/40 bg-red-950/40 p-4 text-sm text-red-200">
            {err}
          </div>
        )}

        <section className="grid gap-3 md:grid-cols-4">
          {SCENARIOS.map((sc) => {
            const active = activeId === sc.id;
            return (
              <button
                key={sc.id}
                onClick={() => pickScenario(sc)}
                className={`rounded-xl border p-3.5 text-left transition ${
                  active
                    ? 'border-sky-500/70 bg-sky-950/25 ring-1 ring-sky-500/30'
                    : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
                }`}
              >
                <div className="font-mono text-xs font-semibold text-white">
                  {lang === 'en' ? sc.titleEn : sc.titleTr}
                </div>
                <div className="mt-1 text-[11px] leading-relaxed text-slate-400">
                  {lang === 'en' ? sc.descEn : sc.descTr}
                </div>
              </button>
            );
          })}
        </section>

        <section className="grid gap-6 lg:grid-cols-12">
          <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-5">
            <div className="flex items-center justify-between">
              <h2 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
                <Zap className="h-4 w-4 text-amber-400" />
                {lang === 'en' ? 'Transaction Workload & Pool Strategy' : 'SQL İş Yükü & Havuz Stratejisi'}
              </h2>
              <button
                onClick={() => void executeSim()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 font-mono text-xs font-bold text-slate-950 hover:bg-sky-400"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {lang === 'en' ? 'Simulate Wire' : 'Simüle Et'}
              </button>
            </div>

            <textarea
              value={sqlText}
              onChange={(e) => setSqlText(e.target.value)}
              rows={6}
              className="w-full rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-sky-200 focus:border-sky-500 focus:outline-none"
            />

            <div className="grid grid-cols-2 gap-3">
              <button
                onClick={() => {
                  setStrategy('tx_aware_exponential_retry');
                  void executeSim(sqlText, rules, 'tx_aware_exponential_retry', maxRetries);
                }}
                className={`rounded-lg border p-2.5 text-left font-mono text-xs ${
                  strategy === 'tx_aware_exponential_retry'
                    ? 'border-emerald-500/70 bg-emerald-950/30 text-emerald-200'
                    : 'border-slate-800 bg-slate-950/60 text-slate-400'
                }`}
              >
                <div className="font-bold">Tx-Aware Retry Pool</div>
                <div className="mt-0.5 text-[10px] opacity-80">ROLLBACK + Jitter Backoff</div>
              </button>

              <button
                onClick={() => {
                  setStrategy('naive_no_retry');
                  void executeSim(sqlText, rules, 'naive_no_retry', maxRetries);
                }}
                className={`rounded-lg border p-2.5 text-left font-mono text-xs ${
                  strategy === 'naive_no_retry'
                    ? 'border-rose-500/70 bg-rose-950/30 text-rose-200'
                    : 'border-slate-800 bg-slate-950/60 text-slate-400'
                }`}
              >
                <div className="font-bold">Naive Client (No Retry)</div>
                <div className="mt-0.5 text-[10px] opacity-80">Fails or Poisons 25P02</div>
              </button>
            </div>

            <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 font-mono text-xs">
              <span className="text-slate-400">Max Retry Budget:</span>
              <div className="flex gap-1.5">
                {[1, 2, 3, 5].map((n) => (
                  <button
                    key={n}
                    onClick={() => {
                      setMaxRetries(n);
                      void executeSim(sqlText, rules, strategy, n);
                    }}
                    className={`rounded px-2 py-0.5 ${
                      maxRetries === n ? 'bg-sky-500 font-bold text-slate-950' : 'bg-slate-800 text-slate-300'
                    }`}
                  >
                    {n}
                  </button>
                ))}
              </div>
            </div>

            {selectedStep && (
              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs">
                <div className="flex items-center justify-between text-sky-300">
                  <span>
                    Frame #{selectedStep.step_index} · Tag &apos;{selectedStep.wire_tag}&apos; ({selectedStep.wire_len} B)
                  </span>
                  <span>Attempt #{selectedStep.attempt}</span>
                </div>
                <div className="mt-1 text-[11px] text-slate-300">{selectedStep.summary}</div>
                {selectedStep.wire_hex && (
                  <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-2 text-[11px] text-emerald-300">
                    {selectedStep.wire_hex}
                  </pre>
                )}
              </div>
            )}
          </div>

          <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-7">
            {report && (
              <>
                <div
                  className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border p-3.5 ${
                    report.succeeded
                      ? 'border-emerald-500/40 bg-emerald-950/25 text-emerald-200'
                      : 'border-rose-500/40 bg-rose-950/30 text-rose-200'
                  }`}
                >
                  <div className="flex items-center gap-2.5 font-mono text-xs font-semibold">
                    {report.succeeded ? (
                      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                    ) : (
                      <AlertOctagon className="h-4 w-4 shrink-0 text-rose-400" />
                    )}
                    <span>{report.outcome}</span>
                  </div>
                  <div className="flex gap-3 font-mono text-xs">
                    <span>Faults: {report.faults_triggered}</span>
                    <span>Retries: {report.retries_performed}</span>
                    <span>Latency: {report.total_latency_ms} ms</span>
                  </div>
                </div>

                <div className="flex items-center justify-between">
                  <h2 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
                    <ArrowRightLeft className="h-4 w-4 text-sky-400" />
                    {lang === 'en'
                      ? 'pgwire v3 Packet Timeline (Click any frame to inspect wire hex)'
                      : 'pgwire v3 Paket Zaman Çizelgesi (Hex için pakete tıklayın)'}
                  </h2>
                  {report.duplicate_commit_risk && (
                    <span className="rounded bg-amber-500/20 px-2 py-0.5 font-mono text-[10px] font-bold text-amber-300">
                      AMBIGUOUS COMMIT (IDEMPOTENCY KEY REQUIRED)
                    </span>
                  )}
                </div>

                <div className="max-h-[430px] space-y-2 overflow-y-auto pr-1">
                  {report.steps.map((st) => {
                    const active = selectedStep?.step_index === st.step_index;
                    return (
                      <button
                        key={st.step_index}
                        onClick={() => setSelectedStep(st)}
                        className={`flex w-full items-start justify-between gap-3 rounded-lg border p-3 text-left font-mono text-xs transition ${
                          st.fault_injected
                            ? active
                              ? 'border-rose-400 bg-rose-950/45'
                              : 'border-rose-500/40 bg-rose-950/25 hover:border-rose-400/70'
                            : active
                              ? 'border-sky-400 bg-sky-950/30'
                              : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                        }`}
                      >
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                              #{st.step_index} · A{st.attempt}
                            </span>
                            <span className="font-bold text-white">{st.actor}</span>
                            {st.sqlstate && (
                              <span className="rounded bg-rose-500/25 px-1.5 py-0.5 text-[10px] font-bold text-rose-300">
                                SQLSTATE {st.sqlstate}
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-300">{st.summary}</div>
                        </div>
                        <div className="shrink-0 text-right text-[10px] text-slate-400">
                          <div className="font-bold text-sky-300">
                            &apos;{st.wire_tag}&apos; · {st.wire_len}B
                          </div>
                          <div>+{st.latency_ms} ms</div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </>
            )}
          </div>
        </section>

        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-4 text-xs text-slate-500">
          <div className="flex items-center gap-2">
            <Sparkles className="h-3.5 w-3.5 text-sky-400" />
            <span>
              PostgreSQL Systems Suite:{' '}
              <a href="https://zaidrain06.github.io/pglockvet/" className="text-sky-400 hover:underline">
                pglockvet (Migration Locks)
              </a>{' '}
              ·{' '}
              <a href="https://zaidrain06.github.io/pgwalvet/" className="text-emerald-400 hover:underline">
                pgwalvet (8KB Heap & WAL Binary)
              </a>{' '}
              · <strong className="text-slate-300">pgwire-fault (L7 Wire Chaos)</strong>
            </span>
          </div>
          <span className="inline-flex items-center gap-1 font-mono">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            Tokio L7 Proxy + WASM Frame Codec
          </span>
        </footer>
      </main>
    </div>
  );
}
