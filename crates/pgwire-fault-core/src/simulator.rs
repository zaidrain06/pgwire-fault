//! Deterministic wire-frame & connection-pool retry resilience simulator
//! shared by both CLI dry-runs and the interactive Rust->WASM Web Simulator.

use crate::codec::{
    build_error_response, build_ready_for_query, build_simple_query, format_wire_hex, TxStatus,
};
use crate::rules::{FaultAction, FaultPolicy, SqlVerb};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolStrategy {
    /// Naive client: no ROLLBACK or retry after SQLSTATE 40001 / 40P01 -> poisons or drops transaction!
    NaiveNoRetry,
    /// Transaction-aware exponential backoff + explicit ROLLBACK + idempotency key on COMMIT drop.
    TxAwareExponentialRetry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationConfig {
    pub sql_statements: Vec<String>,
    pub policy: FaultPolicy,
    pub strategy: PoolStrategy,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimStep {
    pub step_index: usize,
    pub attempt: u32,
    pub direction: String,
    pub actor: String,
    pub summary: String,
    pub wire_tag: String,
    pub wire_len: usize,
    pub wire_hex: String,
    pub latency_ms: u64,
    pub fault_injected: bool,
    pub sqlstate: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationReport {
    pub outcome: String,
    pub succeeded: bool,
    pub total_latency_ms: u64,
    pub faults_triggered: u32,
    pub retries_performed: u32,
    pub duplicate_commit_risk: bool,
    pub steps: Vec<SimStep>,
}

fn extract_ident_after_keyword(sql: &str, kw: &str) -> String {
    let trimmed = sql.trim();
    let rest = if trimmed.len() >= kw.len() && trimmed[..kw.len()].eq_ignore_ascii_case(kw) {
        &trimmed[kw.len()..]
    } else {
        trimmed
    };
    rest.trim_start()
        .split(|c: char| c.is_ascii_whitespace() || c == '(' || c == ';')
        .find(|s| !s.is_empty())
        .unwrap_or("stmt")
        .to_ascii_lowercase()
}

pub fn simulate_workload(cfg: &SimulationConfig) -> SimulationReport {
    let mut steps = Vec::new();
    let mut match_counts = vec![0u32; cfg.policy.rules.len()];
    let mut fire_counts = vec![0u32; cfg.policy.rules.len()];
    let mut total_latency_ms = 0u64;
    let mut faults_triggered = 0u32;
    let mut retries_performed = 0u32;
    let mut duplicate_commit_risk = false;

    let max_attempts = match cfg.strategy {
        PoolStrategy::NaiveNoRetry => 1,
        PoolStrategy::TxAwareExponentialRetry => cfg.max_retries.saturating_add(1).max(1),
    };

    let pooler_swap_active = cfg.policy.has_pooler_backend_swap();

    for attempt in 1..=max_attempts {
        let mut tx_state = TxStatus::Idle;
        let mut backend_slot: u32 = 1;
        let mut active_backend_prepared: HashSet<String> = HashSet::new();
        let mut attempt_failed_retryable = false;
        let mut hard_abort_reason: Option<String> = None;

        for sql in &cfg.sql_statements {
            let trimmed = sql.trim();
            if trimmed.is_empty() {
                continue;
            }
            let q_frame = build_simple_query(trimmed);
            steps.push(SimStep {
                step_index: steps.len() + 1,
                attempt,
                direction: "frontend_to_proxy".to_string(),
                actor: "Client / Pool".to_string(),
                summary: format!("SimpleQuery ('Q'): {}", trimmed),
                wire_tag: "Q".to_string(),
                wire_len: q_frame.len(),
                wire_hex: format_wire_hex(&q_frame, 44),
                latency_ms: 1,
                fault_injected: false,
                sqlstate: None,
            });
            total_latency_ms += 1;

            if tx_state == TxStatus::FailedTransaction
                && !matches!(
                    SqlVerb::classify(trimmed),
                    SqlVerb::Rollback | SqlVerb::Savepoint
                )
            {
                let err_pkt = build_error_response(
                    "ERROR",
                    "25P02",
                    "current transaction is aborted, commands ignored until end of transaction block",
                    None,
                );
                steps.push(SimStep {
                    step_index: steps.len() + 1,
                    attempt,
                    direction: "backend_to_frontend".to_string(),
                    actor: "PostgreSQL".to_string(),
                    summary:
                        "ErrorResponse ('E') SQLSTATE 25P02 (poisoned transaction without ROLLBACK)"
                            .to_string(),
                    wire_tag: "E".to_string(),
                    wire_len: err_pkt.len(),
                    wire_hex: format_wire_hex(&err_pkt, 44),
                    latency_ms: 1,
                    fault_injected: false,
                    sqlstate: Some("25P02".to_string()),
                });
                hard_abort_reason = Some("Poisoned transaction (SQLSTATE 25P02): caller issued statements without ROLLBACK".to_string());
                break;
            }

            if pooler_swap_active {
                let verb = SqlVerb::classify(trimmed);
                let upper_stmt = trimmed.to_ascii_uppercase();
                let leaks_advisory_lock = upper_stmt.contains("PG_ADVISORY_LOCK(")
                    || upper_stmt.contains("PG_TRY_ADVISORY_LOCK(");

                if verb == SqlVerb::Prepare {
                    let stmt_name = extract_ident_after_keyword(trimmed, "PREPARE");
                    if !active_backend_prepared.insert(stmt_name.clone()) {
                        faults_triggered += 1;
                        let msg = format!("prepared statement \"{}\" already exists", stmt_name);
                        let err_pkt = build_error_response(
                            "ERROR",
                            "42P05",
                            &msg,
                            Some("Injected by pgwire-fault PgBouncer transaction-pooler chaos (WF004)"),
                        );
                        steps.push(SimStep {
                            step_index: steps.len() + 1,
                            attempt,
                            direction: "backend_to_frontend".to_string(),
                            actor: "PgBouncer Tx-Pool".to_string(),
                            summary: format!("ErrorResponse ('E') SQLSTATE 42P05: {}", msg),
                            wire_tag: "E".to_string(),
                            wire_len: err_pkt.len(),
                            wire_hex: format_wire_hex(&err_pkt, 44),
                            latency_ms: 1,
                            fault_injected: true,
                            sqlstate: Some("42P05".to_string()),
                        });
                        hard_abort_reason = Some(format!(
                            "Transaction-pooler prepared statement collision (SQLSTATE 42P05): {}",
                            msg
                        ));
                        break;
                    }
                } else if verb == SqlVerb::ExecutePrepared {
                    let stmt_name = extract_ident_after_keyword(trimmed, "EXECUTE");
                    if !active_backend_prepared.contains(&stmt_name) {
                        faults_triggered += 1;
                        if cfg.strategy == PoolStrategy::TxAwareExponentialRetry {
                            // Tx-aware driver transparently re-prepares or falls back to unnamed portal (protocol-level recovery)
                            retries_performed += 1;
                            active_backend_prepared.insert(stmt_name.clone());
                            steps.push(SimStep {
                                step_index: steps.len() + 1,
                                attempt,
                                direction: "frontend_to_proxy".to_string(),
                                actor: "Tx-Aware Pool".to_string(),
                                summary: format!(
                                    "Pooler-safe unnamed portal fallback / re-Parse '{}' on rotated backend #{}",
                                    stmt_name, backend_slot
                                ),
                                wire_tag: "P".to_string(),
                                wire_len: q_frame.len(),
                                wire_hex: format_wire_hex(&q_frame, 24),
                                latency_ms: 1,
                                fault_injected: true,
                                sqlstate: None,
                            });
                        } else {
                            let msg = format!(
                                "prepared statement \"{}\" does not exist on rotated PgBouncer backend #{}",
                                stmt_name, backend_slot
                            );
                            let err_pkt = build_error_response(
                                "ERROR",
                                "26000",
                                &msg,
                                Some("Injected by pgwire-fault PgBouncer transaction-pooler chaos (WF004)"),
                            );
                            steps.push(SimStep {
                                step_index: steps.len() + 1,
                                attempt,
                                direction: "backend_to_frontend".to_string(),
                                actor: "PgBouncer Tx-Pool".to_string(),
                                summary: format!("ErrorResponse ('E') SQLSTATE 26000: {}", msg),
                                wire_tag: "E".to_string(),
                                wire_len: err_pkt.len(),
                                wire_hex: format_wire_hex(&err_pkt, 44),
                                latency_ms: 1,
                                fault_injected: true,
                                sqlstate: Some("26000".to_string()),
                            });
                            hard_abort_reason = Some(format!(
                                "PgBouncer transaction-pooling hazard (SQLSTATE 26000): {}",
                                msg
                            ));
                            break;
                        }
                    }
                } else if verb == SqlVerb::Deallocate {
                    let stmt_name = extract_ident_after_keyword(trimmed, "DEALLOCATE");
                    if stmt_name == "all" {
                        active_backend_prepared.clear();
                    } else {
                        active_backend_prepared.remove(&stmt_name);
                    }
                } else if (verb == SqlVerb::SetSession || leaks_advisory_lock)
                    && cfg.strategy == PoolStrategy::NaiveNoRetry
                {
                    faults_triggered += 1;
                    let leak_detail = if leaks_advisory_lock {
                        "session-level pg_advisory_lock leaks across PgBouncer transaction pooling (use pg_advisory_xact_lock)"
                    } else {
                        "session-level SET leaks across PgBouncer transaction pooling (use SET LOCAL inside BEGIN...COMMIT)"
                    };
                    let err_pkt = build_error_response(
                        "ERROR",
                        "0A000",
                        leak_detail,
                        Some("WF004 PgBouncer transaction-pooler session state guard"),
                    );
                    steps.push(SimStep {
                        step_index: steps.len() + 1,
                        attempt,
                        direction: "backend_to_frontend".to_string(),
                        actor: "PgBouncer Tx-Pool".to_string(),
                        summary: format!("WF004 Session-State Leak Rejected: {}", leak_detail),
                        wire_tag: "E".to_string(),
                        wire_len: err_pkt.len(),
                        wire_hex: format_wire_hex(&err_pkt, 44),
                        latency_ms: 1,
                        fault_injected: true,
                        sqlstate: Some("0A000".to_string()),
                    });
                    hard_abort_reason = Some(format!("WF004: {}", leak_detail));
                    break;
                }
            }

            if let Some(decision) =
                cfg.policy
                    .evaluate(trimmed, &mut match_counts, &mut fire_counts)
            {
                faults_triggered += 1;
                match decision.action {
                    FaultAction::PgError {
                        sqlstate,
                        severity,
                        message,
                        close_after,
                    } => {
                        let err_frame = build_error_response(
                            &severity,
                            &sqlstate,
                            &message,
                            Some("Injected by pgwire-fault L7 chaos rule"),
                        );
                        if tx_state == TxStatus::InTransaction {
                            tx_state = TxStatus::FailedTransaction;
                        }
                        let mut combined = err_frame.clone();
                        if !close_after {
                            combined.extend_from_slice(&build_ready_for_query(tx_state));
                        }
                        steps.push(SimStep {
                            step_index: steps.len() + 1,
                            attempt,
                            direction: "proxy_to_frontend".to_string(),
                            actor: format!("pgwire-fault [{}]", decision.rule_id),
                            summary: format!(
                                "Injected ErrorResponse ('E') SQLSTATE {}: {}{}",
                                sqlstate,
                                message,
                                if close_after {
                                    " + TCP FIN"
                                } else {
                                    " + ReadyForQuery('Z')"
                                }
                            ),
                            wire_tag: "E".to_string(),
                            wire_len: combined.len(),
                            wire_hex: format_wire_hex(&combined, 44),
                            latency_ms: 1,
                            fault_injected: true,
                            sqlstate: Some(sqlstate.clone()),
                        });

                        let retryable = matches!(
                            sqlstate.as_str(),
                            "40001" | "40P01" | "57P01" | "53300" | "08006"
                        );
                        if cfg.strategy == PoolStrategy::TxAwareExponentialRetry
                            && retryable
                            && attempt < max_attempts
                        {
                            let backoff_ms = cfg.base_backoff_ms * (1u64 << (attempt - 1));
                            if !close_after && tx_state == TxStatus::FailedTransaction {
                                let rb = build_simple_query("ROLLBACK");
                                steps.push(SimStep {
                                    step_index: steps.len() + 1,
                                    attempt,
                                    direction: "frontend_to_proxy".to_string(),
                                    actor: "Tx-Aware Pool".to_string(),
                                    summary: "Explicit ROLLBACK + jittered backoff before replaying whole unit-of-work".to_string(),
                                    wire_tag: "Q".to_string(),
                                    wire_len: rb.len(),
                                    wire_hex: format_wire_hex(&rb, 44),
                                    latency_ms: backoff_ms,
                                    fault_injected: false,
                                    sqlstate: None,
                                });
                                total_latency_ms += backoff_ms;
                            } else if close_after {
                                steps.push(SimStep {
                                    step_index: steps.len() + 1,
                                    attempt,
                                    direction: "frontend_to_proxy".to_string(),
                                    actor: "Tx-Aware Pool".to_string(),
                                    summary: "Discard closed socket + exponential backoff before acquiring fresh connection".to_string(),
                                    wire_tag: "RECONN".to_string(),
                                    wire_len: 0,
                                    wire_hex: String::new(),
                                    latency_ms: backoff_ms,
                                    fault_injected: false,
                                    sqlstate: None,
                                });
                                total_latency_ms += backoff_ms;
                            }
                            retries_performed += 1;
                            attempt_failed_retryable = true;
                            break;
                        } else if cfg.strategy == PoolStrategy::NaiveNoRetry
                            && !close_after
                            && tx_state == TxStatus::FailedTransaction
                        {
                            // Naive client sends the next statement in BEGIN...COMMIT without ROLLBACK,
                            // triggering PostgreSQL SQLSTATE 25P02 aborted-transaction poisoning!
                            continue;
                        } else {
                            hard_abort_reason = Some(format!(
                                "Unhandled SQLSTATE {} ({}) after {} attempt(s)",
                                sqlstate, message, attempt
                            ));
                            break;
                        }
                    }
                    FaultAction::LatencyJitter { delay_ms } => {
                        total_latency_ms += delay_ms;
                        steps.push(SimStep {
                            step_index: steps.len() + 1,
                            attempt,
                            direction: "proxy_internal".to_string(),
                            actor: format!("pgwire-fault [{}]", decision.rule_id),
                            summary: format!("Injected +{} ms L7 wire latency jitter", delay_ms),
                            wire_tag: "~".to_string(),
                            wire_len: q_frame.len(),
                            wire_hex: format_wire_hex(&q_frame, 24),
                            latency_ms: delay_ms,
                            fault_injected: true,
                            sqlstate: None,
                        });
                    }
                    FaultAction::SplitTcpPacket {
                        chunk_size,
                        inter_chunk_delay_ms,
                    } => {
                        let chunks = q_frame.len().div_ceil(chunk_size.max(1));
                        let extra_ms = (chunks as u64).saturating_sub(1) * inter_chunk_delay_ms;
                        total_latency_ms += extra_ms;
                        steps.push(SimStep {
                            step_index: steps.len() + 1,
                            attempt,
                            direction: "proxy_to_backend".to_string(),
                            actor: format!("pgwire-fault [{}]", decision.rule_id),
                            summary: format!(
                                "Fragmented {} B pgwire frame into {} TCP segments ({} B/chunk)",
                                q_frame.len(),
                                chunks,
                                chunk_size.max(1)
                            ),
                            wire_tag: "F".to_string(),
                            wire_len: q_frame.len(),
                            wire_hex: format_wire_hex(&q_frame, 32),
                            latency_ms: extra_ms,
                            fault_injected: true,
                            sqlstate: None,
                        });
                    }
                    FaultAction::PoolerBackendSwap => {
                        // Handled continuously at every ReadyForQuery('I') transaction boundary when enabled
                        faults_triggered = faults_triggered.saturating_sub(1);
                    }
                    FaultAction::DropConnectionAtCommit => {
                        duplicate_commit_risk = cfg.strategy == PoolStrategy::NaiveNoRetry;
                        steps.push(SimStep {
                            step_index: steps.len() + 1,
                            attempt,
                            direction: "proxy_to_frontend".to_string(),
                            actor: format!("pgwire-fault [{}]", decision.rule_id),
                            summary: "Dropped TCP socket mid-COMMIT (in-doubt commit outcome / SQLSTATE 08006)".to_string(),
                            wire_tag: "RST".to_string(),
                            wire_len: 0,
                            wire_hex: String::new(),
                            latency_ms: 2,
                            fault_injected: true,
                            sqlstate: Some("08006".to_string()),
                        });
                        if cfg.strategy == PoolStrategy::TxAwareExponentialRetry
                            && attempt < max_attempts
                        {
                            let backoff = cfg.base_backoff_ms * (1u64 << (attempt - 1));
                            total_latency_ms += backoff;
                            retries_performed += 1;
                            attempt_failed_retryable = true;
                            steps.push(SimStep {
                                step_index: steps.len() + 1,
                                attempt,
                                direction: "frontend_to_proxy".to_string(),
                                actor: "Tx-Aware Pool".to_string(),
                                summary: "Reconnect + verify idempotency key before safe transaction replay".to_string(),
                                wire_tag: "SYNC".to_string(),
                                wire_len: 0,
                                wire_hex: String::new(),
                                latency_ms: backoff,
                                fault_injected: false,
                                sqlstate: None,
                            });
                            break;
                        } else {
                            hard_abort_reason = Some(
                                "TCP reset during COMMIT left transaction outcome ambiguous (08006)".to_string(),
                            );
                            break;
                        }
                    }
                }
            }

            // Normal backend execution & state transition
            match SqlVerb::classify(trimmed) {
                SqlVerb::Begin => tx_state = TxStatus::InTransaction,
                SqlVerb::Commit | SqlVerb::Rollback => tx_state = TxStatus::Idle,
                SqlVerb::Savepoint if tx_state == TxStatus::FailedTransaction => {
                    tx_state = TxStatus::InTransaction;
                }
                _ => {}
            }
            let z = build_ready_for_query(tx_state);
            steps.push(SimStep {
                step_index: steps.len() + 1,
                attempt,
                direction: "backend_to_frontend".to_string(),
                actor: "PostgreSQL".to_string(),
                summary: format!(
                    "CommandComplete ('C') + ReadyForQuery ('Z', state='{:?}')",
                    tx_state
                ),
                wire_tag: "Z".to_string(),
                wire_len: z.len(),
                wire_hex: format_wire_hex(&z, 16),
                latency_ms: 2,
                fault_injected: false,
                sqlstate: None,
            });
            total_latency_ms += 2;

            if pooler_swap_active && tx_state == TxStatus::Idle {
                backend_slot += 1;
                active_backend_prepared.clear();
                steps.push(SimStep {
                    step_index: steps.len() + 1,
                    attempt,
                    direction: "backend_to_frontend".to_string(),
                    actor: "PgBouncer Tx-Pool".to_string(),
                    summary: format!(
                        "ReadyForQuery ('I') -> Multiplexer rotated server connection to backend #{} (session prepared statements wiped)",
                        backend_slot
                    ),
                    wire_tag: "SWAP".to_string(),
                    wire_len: 0,
                    wire_hex: String::new(),
                    latency_ms: 0,
                    fault_injected: false,
                    sqlstate: None,
                });
            }
        }

        if attempt_failed_retryable {
            continue;
        }

        if let Some(reason) = hard_abort_reason {
            return SimulationReport {
                outcome: reason,
                succeeded: false,
                total_latency_ms,
                faults_triggered,
                retries_performed,
                duplicate_commit_risk,
                steps,
            };
        }

        return SimulationReport {
            outcome: format!(
                "Transaction committed cleanly on attempt #{} ({} fault(s) survived)",
                attempt, faults_triggered
            ),
            succeeded: true,
            total_latency_ms,
            faults_triggered,
            retries_performed,
            duplicate_commit_risk,
            steps,
        };
    }

    SimulationReport {
        outcome: format!(
            "Retry budget ({}) exhausted under continuous fault injection",
            cfg.max_retries
        ),
        succeeded: false,
        total_latency_ms,
        faults_triggered,
        retries_performed,
        duplicate_commit_risk,
        steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pooler_backend_swap_catches_prepared_statement_26000_and_session_set_leak() {
        use crate::rules::FaultRule;
        let swap_policy = FaultPolicy {
            rules: vec![FaultRule {
                id: "PGBOUNCER-TX-SWAP".to_string(),
                enabled: true,
                sql_contains: String::new(),
                target_verb: None,
                every_n: 1,
                max_fires: 0,
                action: FaultAction::PoolerBackendSwap,
            }],
        };

        // 1. Naive client prepares stmt in tx/autocommit #1, then executes it after ReadyForQuery('I') swap -> SQLSTATE 26000!
        let naive_cfg = SimulationConfig {
            sql_statements: vec![
                "PREPARE fetch_user AS SELECT * FROM users WHERE id = $1".to_string(),
                "EXECUTE fetch_user(42)".to_string(),
            ],
            policy: swap_policy.clone(),
            strategy: PoolStrategy::NaiveNoRetry,
            max_retries: 0,
            base_backoff_ms: 5,
        };
        let rep = simulate_workload(&naive_cfg);
        assert!(!rep.succeeded);
        assert!(
            rep.outcome.contains("26000"),
            "unexpected outcome: {}",
            rep.outcome
        );

        // 2. Tx-aware pool recovers via unnamed portal / re-Parse on rotated backend
        let safe_cfg = SimulationConfig {
            strategy: PoolStrategy::TxAwareExponentialRetry,
            max_retries: 2,
            ..naive_cfg
        };
        let safe_rep = simulate_workload(&safe_cfg);
        assert!(
            safe_rep.succeeded,
            "expected pooler-safe recovery: {}",
            safe_rep.outcome
        );
    }
}
