//! Deterministic wire-frame & connection-pool retry resilience simulator
//! shared by both CLI dry-runs and the interactive Rust->WASM Web Simulator.

use crate::codec::{
    build_error_response, build_ready_for_query, build_simple_query, format_wire_hex, TxStatus,
};
use crate::rules::{FaultAction, FaultPolicy, SqlVerb};
use serde::{Deserialize, Serialize};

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

    for attempt in 1..=max_attempts {
        let mut tx_state = TxStatus::Idle;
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
