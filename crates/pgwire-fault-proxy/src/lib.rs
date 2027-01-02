//! Async Tokio L7 PostgreSQL v3 wire proxy capable of intercepting Simple (`'Q'`) and
//! Extended (`'P'`/`'B'`/`'E'`/`'S'`) queries against a live upstream PostgreSQL server,
//! downgrading `SSLRequest` cleanly for local/CI L7 inspection, and injecting real
//! `ErrorResponse` (`40001`, `40P01`, `57P01`), latency jitter, split TCP packets, and mid-COMMIT drops.

use pgwire_fault_core::{
    build_error_response, build_ready_for_query, decode_frontend_frames,
    scan_backend_ready_for_query, FaultAction, FaultPolicy, PgFrameKind, SqlVerb, TxStatus,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Default)]
pub struct ProxyMetrics {
    pub connections_accepted: AtomicU64,
    pub frames_forwarded: AtomicU64,
    pub faults_injected: AtomicU64,
}

pub struct SharedRuleState {
    pub policy: FaultPolicy,
    pub match_counts: Mutex<Vec<u32>>,
    pub fire_counts: Mutex<Vec<u32>>,
    pub metrics: ProxyMetrics,
}

impl SharedRuleState {
    pub fn new(policy: FaultPolicy) -> Arc<Self> {
        let n = policy.rules.len();
        Arc::new(Self {
            policy,
            match_counts: Mutex::new(vec![0; n]),
            fire_counts: Mutex::new(vec![0; n]),
            metrics: ProxyMetrics::default(),
        })
    }

    fn evaluate_sql(&self, sql: &str) -> Option<pgwire_fault_core::MatchDecision> {
        let mut mc = self.match_counts.lock().ok()?;
        let mut fc = self.fire_counts.lock().ok()?;
        self.policy.evaluate(sql, &mut mc, &mut fc)
    }
}

pub async fn serve_proxy(
    listener: TcpListener,
    upstream_addr: String,
    state: Arc<SharedRuleState>,
) -> std::io::Result<()> {
    loop {
        let (client, _) = listener.accept().await?;
        state
            .metrics
            .connections_accepted
            .fetch_add(1, Ordering::Relaxed);
        let up = upstream_addr.clone();
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_connection(client, &up, st).await;
        });
    }
}

pub async fn handle_connection(
    client: TcpStream,
    upstream_addr: &str,
    state: Arc<SharedRuleState>,
) -> std::io::Result<()> {
    let _ = client.set_nodelay(true);
    let upstream = TcpStream::connect(upstream_addr).await?;
    let _ = upstream.set_nodelay(true);

    let (mut c_read, mut c_write) = client.into_split();
    let (mut u_read, mut u_write) = upstream.into_split();

    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);

    // Writer task to client (merges real PostgreSQL backend stream + synthetic injected responses)
    let client_writer = tokio::spawn(async move {
        while let Some(chunk) = reply_rx.recv().await {
            if chunk.is_empty() {
                break; // explicit TCP close signal
            }
            if c_write.write_all(&chunk).await.is_err() {
                break;
            }
        }
    });

    let observed_backend_tx = Arc::new(AtomicU8::new(b'I'));
    let observed_backend_tx_writer = Arc::clone(&observed_backend_tx);

    // Upstream PostgreSQL -> client forwarder (also tracks real backend ReadyForQuery 'Z' state!)
    let reply_tx_up = reply_tx.clone();
    let upstream_reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        let mut scan_buf = Vec::<u8>::with_capacity(16384);
        loop {
            match u_read.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = reply_tx_up.send(Vec::new()).await;
                    break;
                }
                Ok(n) => {
                    scan_buf.extend_from_slice(&buf[..n]);
                    let (maybe_tx, consumed) = scan_backend_ready_for_query(&scan_buf);
                    if let Some(st) = maybe_tx {
                        observed_backend_tx_writer.store(st.as_byte(), Ordering::Relaxed);
                    }
                    if consumed > 0 {
                        scan_buf.drain(..consumed);
                    } else if scan_buf.len() > 65536 {
                        scan_buf.clear();
                    }
                    if reply_tx_up.send(buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let pooler_swap_enabled = state.policy.has_pooler_backend_swap();
    let mut backend_generation: u64 = 1;
    let mut prepared_generations: HashMap<String, u64> = HashMap::new();
    let mut expect_startup = true;
    let mut tx_status = TxStatus::Idle;
    let mut prepared_statements: HashMap<String, String> = HashMap::new();
    let mut pending = Vec::<u8>::with_capacity(8192);
    let mut read_buf = vec![0u8; 8192];
    // For Extended Query protocol ('P' ... 'S'), buffer the batch until Sync ('S') so an injected fault
    // discards the whole extended batch cleanly instead of leaving partial Parse/Bind state on upstream!
    let mut extended_batch_bytes = Vec::<u8>::new();
    let mut extended_batch_sql: Option<String> = None;
    let mut extended_batch_missing_stmt: Option<String> = None;

    loop {
        let n = match c_read.read(&mut read_buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        pending.extend_from_slice(&read_buf[..n]);

        let (frames, consumed, next_startup) =
            match decode_frontend_frames(&pending, expect_startup) {
                Ok(res) => res,
                Err(_) => {
                    // Unknown raw stream: pass through transparently
                    u_write.write_all(&pending).await?;
                    pending.clear();
                    continue;
                }
            };
        expect_startup = next_startup;
        if consumed == 0 {
            continue;
        }

        let mut offset = 0usize;
        let mut close_now = false;

        for frame in frames {
            let raw_frame = &pending[offset..offset + frame.total_wire_len];
            offset += frame.total_wire_len;

            if let Some(real_tx) = TxStatus::from_byte(observed_backend_tx.load(Ordering::Relaxed))
            {
                tx_status = real_tx;
            }

            match &frame.kind {
                PgFrameKind::SslRequest | PgFrameKind::GssEncRequest => {
                    // Reply 'N' (SSL / GSSENC decline) directly so client speaks cleartext v3 to L7 proxy
                    let _ = reply_tx.send(vec![b'N']).await;
                }
                PgFrameKind::SimpleQuery { sql } => {
                    if pooler_swap_enabled && SqlVerb::classify(sql) == SqlVerb::SetSession {
                        state
                            .metrics
                            .faults_injected
                            .fetch_add(1, Ordering::Relaxed);
                        if tx_status == TxStatus::InTransaction {
                            tx_status = TxStatus::FailedTransaction;
                        }
                        observed_backend_tx.store(tx_status.as_byte(), Ordering::Relaxed);
                        let mut pkt = build_error_response(
                            "ERROR",
                            "0A000",
                            "session-level SET leaks across PgBouncer transaction pooling (use SET LOCAL)",
                            Some("Injected by pgwire-fault PoolerBackendSwap (WF004)"),
                        );
                        pkt.extend_from_slice(&build_ready_for_query(tx_status));
                        let _ = reply_tx.send(pkt).await;
                        continue;
                    }
                    if let Some(dec) = state.evaluate_sql(sql) {
                        if matches!(dec.action, FaultAction::PoolerBackendSwap) {
                            update_tx_estimate(sql, &mut tx_status);
                            observed_backend_tx.store(tx_status.as_byte(), Ordering::Relaxed);
                            if tx_status == TxStatus::Idle {
                                backend_generation += 1;
                            }
                            state
                                .metrics
                                .frames_forwarded
                                .fetch_add(1, Ordering::Relaxed);
                            u_write.write_all(raw_frame).await?;
                            continue;
                        }
                        state
                            .metrics
                            .faults_injected
                            .fetch_add(1, Ordering::Relaxed);
                        let should_close = apply_fault_action(
                            &dec.action,
                            raw_frame,
                            &mut tx_status,
                            &mut u_write,
                            &reply_tx,
                        )
                        .await?;
                        observed_backend_tx.store(tx_status.as_byte(), Ordering::Relaxed);
                        if should_close {
                            close_now = true;
                            break;
                        }
                        continue;
                    }
                    update_tx_estimate(sql, &mut tx_status);
                    observed_backend_tx.store(tx_status.as_byte(), Ordering::Relaxed);
                    if pooler_swap_enabled && tx_status == TxStatus::Idle {
                        backend_generation += 1;
                    }
                    state
                        .metrics
                        .frames_forwarded
                        .fetch_add(1, Ordering::Relaxed);
                    u_write.write_all(raw_frame).await?;
                }
                PgFrameKind::Parse { statement, sql } => {
                    if !statement.is_empty() {
                        prepared_generations.insert(statement.clone(), backend_generation);
                    }
                    if !sql.is_empty() {
                        if !statement.is_empty() {
                            prepared_statements.insert(statement.clone(), sql.clone());
                        }
                        extended_batch_sql = Some(sql.clone());
                    }
                    extended_batch_bytes.extend_from_slice(raw_frame);
                }
                PgFrameKind::Bind { statement, .. } => {
                    if pooler_swap_enabled
                        && !statement.is_empty()
                        && prepared_generations.get(statement) != Some(&backend_generation)
                    {
                        extended_batch_missing_stmt = Some(statement.clone());
                    }
                    if extended_batch_sql.is_none() && !statement.is_empty() {
                        if let Some(cached_sql) = prepared_statements.get(statement) {
                            extended_batch_sql = Some(cached_sql.clone());
                        }
                    }
                    extended_batch_bytes.extend_from_slice(raw_frame);
                }
                PgFrameKind::Execute { .. } => {
                    extended_batch_bytes.extend_from_slice(raw_frame);
                }
                PgFrameKind::Other { tag } if !extended_batch_bytes.is_empty() && *tag != 'S' => {
                    extended_batch_bytes.extend_from_slice(raw_frame);
                }
                PgFrameKind::Sync if !extended_batch_bytes.is_empty() => {
                    extended_batch_bytes.extend_from_slice(raw_frame);
                    let batch = std::mem::take(&mut extended_batch_bytes);
                    let sql_candidate = extended_batch_sql.take().unwrap_or_default();
                    if let Some(missing_stmt) = extended_batch_missing_stmt.take() {
                        state
                            .metrics
                            .faults_injected
                            .fetch_add(1, Ordering::Relaxed);
                        if tx_status == TxStatus::InTransaction {
                            tx_status = TxStatus::FailedTransaction;
                        }
                        observed_backend_tx.store(tx_status.as_byte(), Ordering::Relaxed);
                        let msg = format!(
                            "prepared statement \"{}\" does not exist (PgBouncer rotated backend to slot #{})",
                            missing_stmt, backend_generation
                        );
                        let mut pkt = build_error_response(
                            "ERROR",
                            "26000",
                            &msg,
                            Some("Injected by pgwire-fault PoolerBackendSwap (WF004)"),
                        );
                        pkt.extend_from_slice(&build_ready_for_query(tx_status));
                        let _ = reply_tx.send(pkt).await;
                        continue;
                    }
                    if !sql_candidate.is_empty() {
                        if let Some(dec) = state.evaluate_sql(&sql_candidate) {
                            if !matches!(dec.action, FaultAction::PoolerBackendSwap) {
                                state
                                    .metrics
                                    .faults_injected
                                    .fetch_add(1, Ordering::Relaxed);
                                let should_close = apply_fault_action(
                                    &dec.action,
                                    &batch,
                                    &mut tx_status,
                                    &mut u_write,
                                    &reply_tx,
                                )
                                .await?;
                                observed_backend_tx.store(tx_status.as_byte(), Ordering::Relaxed);
                                if should_close {
                                    close_now = true;
                                    break;
                                }
                                continue;
                            }
                        }
                        update_tx_estimate(&sql_candidate, &mut tx_status);
                        observed_backend_tx.store(tx_status.as_byte(), Ordering::Relaxed);
                    }
                    if pooler_swap_enabled && tx_status == TxStatus::Idle {
                        backend_generation += 1;
                    }
                    state
                        .metrics
                        .frames_forwarded
                        .fetch_add(1, Ordering::Relaxed);
                    u_write.write_all(&batch).await?;
                }
                _ => {
                    state
                        .metrics
                        .frames_forwarded
                        .fetch_add(1, Ordering::Relaxed);
                    u_write.write_all(raw_frame).await?;
                }
            }
        }

        pending.drain(..consumed);
        if close_now {
            let _ = reply_tx.send(Vec::new()).await;
            break;
        }
    }

    drop(reply_tx);
    upstream_reader.abort();
    let _ = client_writer.await;
    Ok(())
}

fn update_tx_estimate(sql: &str, tx: &mut TxStatus) {
    match SqlVerb::classify(sql) {
        SqlVerb::Begin => *tx = TxStatus::InTransaction,
        SqlVerb::Commit | SqlVerb::Rollback => *tx = TxStatus::Idle,
        SqlVerb::Savepoint if *tx == TxStatus::FailedTransaction => *tx = TxStatus::InTransaction,
        _ => {}
    }
}

/// Returns `Ok(true)` if the client TCP connection must be closed immediately.
async fn apply_fault_action(
    action: &FaultAction,
    raw_bytes: &[u8],
    tx_status: &mut TxStatus,
    u_write: &mut tokio::net::tcp::OwnedWriteHalf,
    reply_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> std::io::Result<bool> {
    match action {
        FaultAction::PgError {
            sqlstate,
            severity,
            message,
            close_after,
        } => {
            if *tx_status == TxStatus::InTransaction {
                *tx_status = TxStatus::FailedTransaction;
            }
            let mut pkt = build_error_response(
                severity,
                sqlstate,
                message,
                Some("Injected by pgwire-fault L7 proxy"),
            );
            if !*close_after {
                pkt.extend_from_slice(&build_ready_for_query(*tx_status));
            }
            let _ = reply_tx.send(pkt).await;
            Ok(*close_after)
        }
        FaultAction::LatencyJitter { delay_ms } => {
            tokio::time::sleep(Duration::from_millis(*delay_ms)).await;
            u_write.write_all(raw_bytes).await?;
            Ok(false)
        }
        FaultAction::SplitTcpPacket {
            chunk_size,
            inter_chunk_delay_ms,
        } => {
            let step = (*chunk_size).max(1);
            for chunk in raw_bytes.chunks(step) {
                u_write.write_all(chunk).await?;
                u_write.flush().await?;
                if *inter_chunk_delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(*inter_chunk_delay_ms)).await;
                }
            }
            Ok(false)
        }
        FaultAction::DropConnectionAtCommit => Ok(true),
        FaultAction::PoolerBackendSwap => {
            u_write.write_all(raw_bytes).await?;
            Ok(false)
        }
    }
}
