use pgwire_fault_core::{
    build_error_response, build_ready_for_query, build_simple_query, decode_frontend_frames,
    PgFrameKind, TxStatus,
};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_bytes_never_panic_decoder(data in proptest::collection::vec(any::<u8>(), 0..2048), startup in any::<bool>()) {
        let _ = decode_frontend_frames(&data, startup);
    }

    #[test]
    fn simple_query_roundtrips_cleanly(sql in "[A-Za-z0-9_ ,=*();'-]{1,200}") {
        let pkt = build_simple_query(&sql);
        let (frames, consumed, next_startup) = decode_frontend_frames(&pkt, false).unwrap();
        prop_assert_eq!(consumed, pkt.len());
        prop_assert!(!next_startup);
        prop_assert_eq!(frames.len(), 1);
        prop_assert_eq!(&frames[0].kind, &PgFrameKind::SimpleQuery { sql });
    }
}

#[test]
fn error_and_ready_for_query_have_exact_v3_layout() {
    let err = build_error_response("ERROR", "40001", "could not serialize access", None);
    assert_eq!(err[0], b'E');
    let decl_len = i32::from_be_bytes([err[1], err[2], err[3], err[4]]) as usize;
    assert_eq!(decl_len + 1, err.len());
    assert_eq!(*err.last().unwrap(), 0);

    let rfq = build_ready_for_query(TxStatus::FailedTransaction);
    assert_eq!(rfq, vec![b'Z', 0, 0, 0, 5, b'E']);
}

#[test]
fn decodes_gssenc_request_followed_by_ssl_request_and_v3_startup() {
    use pgwire_fault_core::{
        decode_frontend_frames, PgFrameKind, GSSENC_REQUEST_CODE, SSL_REQUEST_CODE,
        V3_PROTOCOL_NUMBER,
    };

    let mut wire = Vec::new();
    // 8-byte GSSENCRequest
    wire.extend_from_slice(&8i32.to_be_bytes());
    wire.extend_from_slice(&GSSENC_REQUEST_CODE.to_be_bytes());
    // 8-byte SSLRequest
    wire.extend_from_slice(&8i32.to_be_bytes());
    wire.extend_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
    // StartupMessage (user=postgres, database=ledger)
    let mut body = Vec::new();
    body.extend_from_slice(&V3_PROTOCOL_NUMBER.to_be_bytes());
    body.extend_from_slice(b"user\0postgres\0database\0ledger\0\0");
    let st_len = (4 + body.len()) as i32;
    wire.extend_from_slice(&st_len.to_be_bytes());
    wire.extend_from_slice(&body);

    let (frames, consumed, next_startup) = decode_frontend_frames(&wire, true).expect("decode");
    assert_eq!(consumed, wire.len());
    assert!(!next_startup);
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].kind, PgFrameKind::GssEncRequest);
    assert_eq!(frames[1].kind, PgFrameKind::SslRequest);
    assert_eq!(
        frames[2].kind,
        PgFrameKind::Startup {
            user: Some("postgres".to_string()),
            database: Some("ledger".to_string()),
        }
    );
}

#[test]
fn simulator_flags_25p02_on_naive_pool_and_recovers_with_tx_aware_retry_and_sarif() {
    use pgwire_fault_core::{
        simulate_workload, simulation_to_sarif, FaultAction, FaultPolicy, FaultRule, PoolStrategy,
        SimulationConfig, SqlVerb,
    };

    let policy = FaultPolicy {
        rules: vec![FaultRule {
            id: "INJECT-40001".to_string(),
            enabled: true,
            sql_contains: "UPDATE".to_string(),
            target_verb: Some(SqlVerb::Update),
            every_n: 1,
            max_fires: 1,
            action: FaultAction::PgError {
                sqlstate: "40001".to_string(),
                severity: "ERROR".to_string(),
                message: "serialization failure".to_string(),
                close_after: false,
            },
        }],
    };
    let stmts = vec![
        "BEGIN".to_string(),
        "UPDATE ledger SET amount = 500 WHERE id = 1".to_string(),
        "COMMIT".to_string(),
    ];

    let naive = simulate_workload(&SimulationConfig {
        sql_statements: stmts.clone(),
        policy: policy.clone(),
        strategy: PoolStrategy::NaiveNoRetry,
        max_retries: 0,
        base_backoff_ms: 10,
    });
    assert!(!naive.succeeded);
    assert!(naive.outcome.contains("25P02"));
    let sarif_fail = simulation_to_sarif(&naive, "naive.json");
    assert_eq!(sarif_fail["runs"][0]["results"][0]["ruleId"], "WF001");

    let resilient = simulate_workload(&SimulationConfig {
        sql_statements: stmts,
        policy,
        strategy: PoolStrategy::TxAwareExponentialRetry,
        max_retries: 2,
        base_backoff_ms: 10,
    });
    assert!(resilient.succeeded);
    assert_eq!(resilient.retries_performed, 1);
    let sarif_ok = simulation_to_sarif(&resilient, "resilient.json");
    assert_eq!(sarif_ok["runs"][0]["results"].as_array().unwrap().len(), 0);
}
