use pgwire_fault::{serve_proxy, SharedRuleState};
use pgwire_fault_core::{FaultAction, FaultPolicy, FaultRule};
use std::env;
use std::sync::atomic::Ordering;
use tokio::net::TcpListener;
use tokio_postgres::NoTls;

#[tokio::test]
async fn injects_40001_and_recovers_on_retry_against_real_postgresql() {
    let Ok(pg_port) = env::var("REAL_PG16_PORT") else {
        // Skipped on generic GitHub Actions unit runner unless REAL_PG16_PORT is set
        return;
    };
    let upstream = format!("127.0.0.1:{}", pg_port);

    // Rule 1: First UPDATE on `ledger` fails with SQLSTATE 40001 (max_fires = 1), retry succeeds!
    // Rule 2: Split TCP packets into 5-byte fragments on SELECT to prove pgwire stream framing remains intact!
    let policy = FaultPolicy {
        rules: vec![
            FaultRule {
                id: "CHAOS-40001-ONCE".to_string(),
                enabled: true,
                sql_contains: "UPDATE ledger".to_string(),
                target_verb: None,
                every_n: 1,
                max_fires: 1,
                action: FaultAction::PgError {
                    sqlstate: "40001".to_string(),
                    severity: "ERROR".to_string(),
                    message: "could not serialize access due to concurrent update".to_string(),
                    close_after: false,
                },
            },
            FaultRule {
                id: "CHAOS-SPLIT-5B".to_string(),
                enabled: true,
                sql_contains: "SELECT balance".to_string(),
                target_verb: None,
                every_n: 1,
                max_fires: 0,
                action: FaultAction::SplitTcpPacket {
                    chunk_size: 5,
                    inter_chunk_delay_ms: 1,
                },
            },
        ],
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let state = SharedRuleState::new(policy);
    let state_bg = state.clone();
    tokio::spawn(async move {
        let _ = serve_proxy(listener, upstream, state_bg).await;
    });

    let conn_str = format!(
        "host=127.0.0.1 port={} user=postgres dbname=postgres",
        proxy_port
    );
    let (client, conn) = tokio_postgres::connect(&conn_str, NoTls)
        .await
        .expect("connect via pgwire-fault proxy");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    client
        .batch_execute("CREATE TEMP TABLE ledger (id int PRIMARY KEY, balance bigint NOT NULL); INSERT INTO ledger VALUES (1, 1000);")
        .await
        .expect("DDL & seed via proxy");

    // Attempt 1: Extended Query (`client.execute`) MUST receive exact SQLSTATE 40001!
    let err = client
        .execute(
            "UPDATE ledger SET balance = balance + 250 WHERE id = $1",
            &[&1i32],
        )
        .await
        .expect_err("first UPDATE must trigger injected 40001");
    let db_err = err
        .as_db_error()
        .expect("expected structured PostgreSQL ErrorResponse");
    assert_eq!(db_err.code().code(), "40001");

    // Connection MUST still be synchronized (ReadyForQuery 'Z' preserved) so retry Attempt 2 succeeds on the SAME socket!
    let updated = client
        .execute(
            "UPDATE ledger SET balance = balance + 250 WHERE id = $1",
            &[&1i32],
        )
        .await
        .expect("retry UPDATE on same connection must succeed after max_fires=1");
    assert_eq!(updated, 1);

    // Split-TCP 5-byte fragmented SELECT must return 1250 cleanly
    let row = client
        .query_one("SELECT balance FROM ledger WHERE id = $1", &[&1i32])
        .await
        .expect("5-byte split-frame SELECT must succeed");
    let bal: i64 = row.get(0);
    assert_eq!(bal, 1250);
    assert!(state.metrics.faults_injected.load(Ordering::Relaxed) >= 2);
}
