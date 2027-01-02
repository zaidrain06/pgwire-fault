//! Deterministic L7 SQL verb classifier and fault-injection policy evaluator.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SqlVerb {
    Begin,
    Commit,
    Rollback,
    Savepoint,
    Select,
    SelectForUpdate,
    Insert,
    Update,
    Delete,
    Prepare,
    ExecutePrepared,
    Deallocate,
    SetSession,
    Other,
}

impl SqlVerb {
    pub fn classify(sql: &str) -> Self {
        let trimmed = sql.trim_start();
        let upper = trimmed.to_ascii_uppercase();
        let first = upper
            .split(|c: char| c.is_ascii_whitespace() || c == ';')
            .find(|s| !s.is_empty())
            .unwrap_or("");
        match first {
            "BEGIN" | "START" => Self::Begin,
            "COMMIT" | "END" => Self::Commit,
            "ROLLBACK" | "ABORT" => {
                if upper.contains("TO SAVEPOINT") || upper.starts_with("ROLLBACK TO ") {
                    Self::Savepoint
                } else {
                    Self::Rollback
                }
            }
            "SAVEPOINT" | "RELEASE" => Self::Savepoint,
            "SELECT" => {
                if upper.contains("FOR UPDATE")
                    || upper.contains("FOR NO KEY UPDATE")
                    || upper.contains("FOR SHARE")
                {
                    Self::SelectForUpdate
                } else {
                    Self::Select
                }
            }
            "INSERT" => Self::Insert,
            "UPDATE" => Self::Update,
            "DELETE" => Self::Delete,
            "PREPARE" => Self::Prepare,
            "EXECUTE" => Self::ExecutePrepared,
            "DEALLOCATE" => Self::Deallocate,
            "SET" => {
                let rest = upper.strip_prefix("SET").unwrap_or("").trim_start();
                if rest.starts_with("LOCAL ") || rest.starts_with("TRANSACTION ") {
                    Self::Other
                } else {
                    Self::SetSession
                }
            }
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FaultAction {
    PgError {
        sqlstate: String,
        severity: String,
        message: String,
        close_after: bool,
    },
    LatencyJitter {
        delay_ms: u64,
    },
    SplitTcpPacket {
        chunk_size: usize,
        inter_chunk_delay_ms: u64,
    },
    DropConnectionAtCommit,
    /// Simulates PgBouncer `pool_mode = transaction` rotating the backend PostgreSQL server connection
    /// whenever a transaction returns to `Idle ('I')`: prepared statements parsed on an earlier backend
    /// fail with `SQLSTATE 26000` (or `42P05`), and non-`SET LOCAL` session GUCs / advisory locks fail protocol lint (`WF004`).
    PoolerBackendSwap,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultRule {
    pub id: String,
    pub enabled: bool,
    /// Optional case-insensitive substring match on the SQL statement (empty = match all).
    pub sql_contains: String,
    /// Optional target verb filter (None = any verb).
    pub target_verb: Option<SqlVerb>,
    /// Fire once every `every_n` matching queries (`1` = every match, `2` = every 2nd match).
    pub every_n: u32,
    /// Maximum times this rule fires before auto-disarming (`0` = unlimited) — crucial for testing retry recovery!
    pub max_fires: u32,
    pub action: FaultAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultPolicy {
    pub rules: Vec<FaultRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchDecision {
    pub rule_id: String,
    pub action: FaultAction,
    pub fire_count: u32,
}

impl FaultPolicy {
    /// Evaluates SQL statement against active rules using per-rule match and fire counters.
    pub fn evaluate(
        &self,
        sql: &str,
        match_counts: &mut [u32],
        fire_counts: &mut [u32],
    ) -> Option<MatchDecision> {
        let verb = SqlVerb::classify(sql);
        let upper_sql = sql.to_ascii_uppercase();

        for (idx, rule) in self.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            if let Some(expected_verb) = rule.target_verb {
                if expected_verb != verb {
                    continue;
                }
            }
            if !rule.sql_contains.is_empty()
                && !upper_sql.contains(&rule.sql_contains.to_ascii_uppercase())
            {
                continue;
            }

            let m_count = match_counts.get_mut(idx)?;
            *m_count = m_count.saturating_add(1);

            let period = rule.every_n.max(1);
            if !(*m_count).is_multiple_of(period) {
                continue;
            }

            let f_count = fire_counts.get_mut(idx)?;
            if rule.max_fires > 0 && *f_count >= rule.max_fires {
                continue;
            }
            *f_count = f_count.saturating_add(1);

            return Some(MatchDecision {
                rule_id: rule.id.clone(),
                action: rule.action.clone(),
                fire_count: *f_count,
            });
        }
        None
    }
}

impl FaultPolicy {
    pub fn has_pooler_backend_swap(&self) -> bool {
        self.rules
            .iter()
            .any(|r| r.enabled && matches!(r.action, FaultAction::PoolerBackendSwap))
    }
}
