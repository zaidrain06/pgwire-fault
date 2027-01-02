//! SARIF 2.1.0 formatter for PostgreSQL connection-pool chaos resilience simulations.

use crate::simulator::SimulationReport;
use serde_json::{json, Value};

pub fn simulation_to_sarif(report: &SimulationReport, artifact_uri: &str) -> Value {
    let rules = json!([
        {"id": "WF001", "name": "AbortedTransactionPoisoning25P02", "shortDescription": {"text": "Client issued statements inside an aborted transaction without ROLLBACK (SQLSTATE 25P02)"}},
        {"id": "WF002", "name": "AmbiguousCommitOutcome08006", "shortDescription": {"text": "Mid-COMMIT TCP reset left transaction commit outcome ambiguous without idempotency replay (SQLSTATE 08006)"}},
        {"id": "WF003", "name": "UnhandledTransientSqlstate", "shortDescription": {"text": "Pool or client failed to recover from transient PostgreSQL SQLSTATE (40001 / 40P01 / 57P01 / 53300)"}},
        {"id": "WF004", "name": "TransactionPoolerPreparedStatementOrSessionLeak", "shortDescription": {"text": "PgBouncer transaction-pooling hazard: named prepared statement collision (SQLSTATE 26000 / 42P05) or session-scoped SET / advisory lock leakage across backend swap"}}
    ]);

    let mut results = Vec::new();
    if !report.succeeded {
        let rule_id = if report.outcome.contains("26000")
            || report.outcome.contains("42P05")
            || report.outcome.contains("WF004")
        {
            "WF004"
        } else if report.outcome.contains("25P02") {
            "WF001"
        } else if report.outcome.contains("08006") || report.duplicate_commit_risk {
            "WF002"
        } else {
            "WF003"
        };
        results.push(json!({
            "ruleId": rule_id,
            "level": "error",
            "message": {
                "text": format!(
                    "{} (faults_triggered={}, retries_performed={}, duplicate_commit_risk={})",
                    report.outcome, report.faults_triggered, report.retries_performed, report.duplicate_commit_risk
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": artifact_uri }
                }
            }]
        }));
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pgwire-fault",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/zaidrain06/pgwire-fault",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}
