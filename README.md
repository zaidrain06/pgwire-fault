# pgwire-fault

[![CI](https://github.com/zaidrain06/pgwire-fault/actions/workflows/ci.yml/badge.svg)](https://github.com/zaidrain06/pgwire-fault/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/zaidrain06/pgwire-fault)](https://github.com/zaidrain06/pgwire-fault/releases)
[![Live WASM Simulator](https://img.shields.io/badge/Live_WASM_Simulator-zaidrain06.github.io%2Fpgwire--fault-2563eb)](https://zaidrain06.github.io/pgwire-fault/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

**Async Rust + Tokio L7 PostgreSQL v3 wire-protocol (`pgwire`) chaos proxy and deterministic connection-pool retry resilience simulator (CLI Proxy + Live WebAssembly Wire-Frame Simulator).**

- **Live WebAssembly `pgwire` v3 Frame & Pool Retry Simulator:** [https://zaidrain06.github.io/pgwire-fault/](https://zaidrain06.github.io/pgwire-fault/)
- **Architecture & Live PG 16.16 Chaos Benchmark (`1,250` Extended-Query TXs):** [https://zaidrain06.github.io/pgwire-fault.html](https://zaidrain06.github.io/pgwire-fault.html)
- **PostgreSQL Systems Engineering Suite:**
  - Migration-Time (`Go`): [pglockvet](https://github.com/zaidrain06/pglockvet) - Catalog-aware DDL lock-queue & `pg_catalog` health auditor (`PG001-PG012`, `CAT001-CAT007`)
  - Storage-Time (`Rust`): [pgwalvet](https://github.com/zaidrain06/pgwalvet) - Binary 8KB heap page, FNV-1a checksum, MVCC/HOT/XID wraparound & WAL CRC-32C inspector (`WV001-WV007`, `WV101-WV105`)
  - Runtime / Wire-Time (`Rust` + `Tokio`): **pgwire-fault** - L7 `pgwire` v3 SQLSTATE fault injection, named prepared-statement interception & pool resilience proxy (`WF001-WF003` SARIF 2.1.0)
  - Query-Time (`Rust`): [pgplanvet](https://github.com/zaidrain06/pgplanvet) - `EXPLAIN (ANALYZE, BUFFERS, WAL, FORMAT JSON)` execution tree & JIT/spill auditor (`PV001-PV010`)

---

## What `pgwire-fault` Solves

Most backend services claim to handle PostgreSQL transient errors (`40001` `serialization_failure`, `40P01` `deadlock_detected`, `57P01` `admin_shutdown`, or mid-`COMMIT` TCP resets), yet fail in production because:
1. Application code retries a single failed statement inside an aborted transaction without issuing `ROLLBACK`, immediately hitting `SQLSTATE 25P02` (`current transaction is aborted`).
2. Naive L4 TCP proxies (`toxiproxy` / `iptables`) can only drop bytes; they cannot inject valid PostgreSQL v3 `ErrorResponse ('E')` + `ReadyForQuery ('Z')` frames onto an existing pooled connection or target specific SQL verbs (`UPDATE`, `SELECT ... FOR UPDATE`, `COMMIT`).

`pgwire-fault` speaks the PostgreSQL v3 Frontend/Backend protocol directly (both Simple Query `'Q'` and Extended Query `'P'`/`'B'`/`'E'`/`'S'` batches), injects deterministic L7 faults while keeping connection framing synchronized, and compiles its core protocol engine (`pgwire-fault-core`) to WebAssembly for interactive browser simulation.

## Fault Modes

| Fault Mode | Wire Behavior | What It Verifies |
| :--- | :--- | :--- |
| **`pg_error` (`40001`, `40P01`, `57P01`, `53300`)** | Emits valid v3 `ErrorResponse ('E')` + `ReadyForQuery ('Z', 'I'\|'E')` without dropping the pooled socket (or closes after if `close_after: true`) | `pgx`, `tokio-postgres`, `SQLAlchemy`, `JDBC`, and `PgBouncer` transaction-retry & `ROLLBACK` hygiene |
| **`drop_connection_at_commit`** | Drops TCP socket right as `COMMIT` arrives (`SQLSTATE 08006` ambiguous outcome) | Idempotency-key safety against duplicate writes/charges on retry |
| **`split_tcp_packet`** | Fragments v3 frames into N-byte TCP chunks with configurable inter-chunk delay | Custom proxy/driver partial-frame reassembly robustness |
| **`latency_jitter`** | Injects targeted L7 millisecond delay on matching SQL statements | Statement timeout (`57014`) & pool acquire starvation handling |
| **`pooler_backend_swap`** | Rotates backend server generation on every `ReadyForQuery ('I')` transaction boundary (`PgBouncer pool_mode = transaction`), emitting `SQLSTATE 26000` / `42P05` on cross-transaction named `PREPARE` / `Bind` (`'B'`) and rejecting non-`SET LOCAL` session leaks (`WF004`) | `pgx` (`QueryExecMode`), `tokio-postgres`, `psycopg3`, `SQLAlchemy`, and `JDBC` (`prepareThreshold=0`) PgBouncer transaction-pooling compatibility |

## Quick Start

```bash
# Run L7 chaos proxy in front of PostgreSQL (:6543 -> :5432)
# Handles SSLRequest + GSSENCRequest ('N' cleartext downgrade), Simple/Extended queries,
# cached named prepared statements ('P'/'B'/'E'/'S'), and live backend ReadyForQuery ('Z') state sync
pgwire-fault proxy \
  --listen 127.0.0.1:6543 \
  --upstream 127.0.0.1:5432 \
  --policy ./examples/chaos_policy_40001.json

# Run deterministic offline pool-retry simulation and emit SARIF 2.1.0
pgwire-fault simulate \
  --config ./examples/sim_tx_retry_40001.json \
  --format text \
  --sarif-out pgwire-fault.sarif
```

### GitHub Action (`SARIF 2.1.0` Pool Retry Resilience Gate)

```yaml
- name: Gate PostgreSQL Connection-Pool Retry Resilience
  uses: zaidrain06/pgwire-fault@v0.3.0
  with:
    config-file: examples/sim_tx_retry_40001.json
    sarif-file: pgwire-fault.sarif
```

## Live PostgreSQL 16 End-to-End Verification

Every CI push boots a real `postgres:16` service container and runs `tokio-postgres` through `pgwire-fault`:
- Injects `SQLSTATE 40001` on the first parameterized Extended-Query `UPDATE` (`max_fires: 1`),
- Verifies `ReadyForQuery ('Z')` synchronization so the retry `UPDATE` succeeds on the **exact same TCP socket**,
- Fragments subsequent `SELECT` queries into 5-byte TCP segments and asserts exact balance consistency.

### Empirical Chaos Matrix (1,250 Extended-Query Transactions vs. Live PostgreSQL 16.16)

| Scenario (`250` `BEGIN -> UPDATE -> COMMIT` TXs) | Committed / Failed | Retries / Reconnects | Latency (`p50 / p99`) | Post-Chaos Socket Sync |
| :--- | :--- | :--- | :--- | :--- |
| 1. Baseline L7 Passthrough (`0` faults) | `250 / 0` (`100%`) | `0 / 0` | `0.28 ms / 1.25 ms` | **`true` (Healthy)** |
| 2. `20%` `SQLSTATE 40001` — Naive Client (`0` retries) | `200 / 50` (`80%`) | `0 / 0` | `0.27 ms / 0.79 ms` | **`true` (Healthy)** |
| 3. `20%` `SQLSTATE 40001` — Same-Socket Bounded Retry (max 3) | **`250 / 0` (`100%`)** | `62` retries / **`0` reconnects** | `0.69 ms / 3.69 ms` | **`true` (Healthy)** |
| 4. `SQLSTATE 57P01` `admin_shutdown` + Socket Close | **`250 / 0` (`100%`)** | `10` retries / `10` reconnects | `0.42 ms / 6.71 ms` | **`true` (Healthy)** |
| 5. Continuous 5-Byte TCP Packet Fragmentation (`250` batches) | **`250 / 0` (`100%`)** | `0 / 0` | `0.47 ms / 1.52 ms` | **`true` (Healthy)** |

## License

MIT
