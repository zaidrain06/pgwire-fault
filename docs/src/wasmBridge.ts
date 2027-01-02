export type PoolStrategy = 'naive_no_retry' | 'tx_aware_exponential_retry';

export type FaultAction =
  | {
      type: 'pg_error';
      sqlstate: string;
      severity: string;
      message: string;
      close_after: boolean;
    }
  | { type: 'latency_jitter'; delay_ms: number }
  | { type: 'split_tcp_packet'; chunk_size: number; inter_chunk_delay_ms: number }
  | { type: 'drop_connection_at_commit' }
  | { type: 'pooler_backend_swap' };

export interface FaultRule {
  id: string;
  enabled: boolean;
  sql_contains: string;
  target_verb: string | null;
  every_n: number;
  max_fires: number;
  action: FaultAction;
}

export interface SimulationConfig {
  sql_statements: string[];
  policy: { rules: FaultRule[] };
  strategy: PoolStrategy;
  max_retries: number;
  base_backoff_ms: number;
}

export interface SimStep {
  step_index: number;
  attempt: number;
  direction: string;
  actor: string;
  summary: string;
  wire_tag: string;
  wire_len: number;
  wire_hex: string;
  latency_ms: number;
  fault_injected: boolean;
  sqlstate: string | null;
}

export interface SimulationReport {
  outcome: string;
  succeeded: boolean;
  total_latency_ms: number;
  faults_triggered: number;
  retries_performed: number;
  duplicate_commit_risk: boolean;
  steps: SimStep[];
}

interface WasmExports {
  memory: WebAssembly.Memory;
  wasm_alloc: (len: number) => number;
  wasm_free: (ptr: number, cap: number) => void;
  wasm_simulate: (ptr: number, len: number) => number;
  wasm_last_len: () => number;
  wasm_last_cap: () => number;
}

let cached: WasmExports | null = null;

function resolveAsset(rel: string): string {
  const base = import.meta.env.BASE_URL || './';
  return (base.endsWith('/') ? base : `${base}/`) + rel;
}

export async function bootPgWireFaultWasm(): Promise<WasmExports> {
  if (cached) return cached;
  const resp = await fetch(resolveAsset('pgwire_fault_wasm.wasm'));
  if (!resp.ok) {
    throw new Error(`Failed to load pgwire_fault_wasm.wasm (HTTP ${resp.status})`);
  }
  const bytes = await resp.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, {});
  cached = instance.exports as unknown as WasmExports;
  return cached;
}

export async function runWasmSimulation(cfg: SimulationConfig): Promise<SimulationReport> {
  const wasm = await bootPgWireFaultWasm();
  const encoded = new TextEncoder().encode(JSON.stringify(cfg));
  const inPtr = wasm.wasm_alloc(encoded.byteLength);
  new Uint8Array(wasm.memory.buffer, inPtr, encoded.byteLength).set(encoded);
  const outPtr = wasm.wasm_simulate(inPtr, encoded.byteLength);
  const outLen = wasm.wasm_last_len();
  const outCap = wasm.wasm_last_cap();
  const jsonText = new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, outPtr, outLen));
  wasm.wasm_free(inPtr, encoded.byteLength);
  wasm.wasm_free(outPtr, outCap);
  return JSON.parse(jsonText) as SimulationReport;
}
