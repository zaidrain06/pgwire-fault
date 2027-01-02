use pgwire_fault::{serve_proxy, SharedRuleState};
use pgwire_fault_core::{
    build_ready_for_query, FaultAction, FaultPolicy, FaultRule, SqlVerb, TxStatus,
    GSSENC_REQUEST_CODE, SSL_REQUEST_CODE, V3_PROTOCOL_NUMBER,
};
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let len = (4 + payload.len()) as i32;
    let mut out = Vec::with_capacity(1 + len as usize);
    out.push(tag);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[tokio::test]
async fn proxy_declines_gssenc_and_ssl_and_intercepts_reused_named_prepared_bind() {
    // Spawn lightweight mock PostgreSQL v3 backend
    let mock_pg = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pg_addr = mock_pg.local_addr().unwrap().to_string();

    tokio::spawn(async move {
        let (mut sock, _) = mock_pg.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        // Read StartupMessage -> send AuthenticationOk ('R', 0) + ReadyForQuery ('I')
        let _ = sock.read(&mut buf).await.unwrap();
        let mut auth_ok = frame(b'R', &0i32.to_be_bytes());
        auth_ok.extend_from_slice(&build_ready_for_query(TxStatus::Idle));
        sock.write_all(&auth_ok).await.unwrap();

        // Loop: respond to every Sync ('S') batch with CommandComplete + ReadyForQuery('I')
        loop {
            let n = match sock.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if buf[..n].contains(&b'S') {
                let mut reply = frame(b'1', &[]); // ParseComplete
                reply.extend_from_slice(&frame(b'2', &[])); // BindComplete
                reply.extend_from_slice(&frame(b'C', b"UPDATE 1\0"));
                reply.extend_from_slice(&build_ready_for_query(TxStatus::Idle));
                if sock.write_all(&reply).await.is_err() {
                    break;
                }
            }
        }
    });

    // Policy: fire on 2nd matching UPDATE (every_n = 2, max_fires = 1) to prove Bind-only reuse hits cached Parse SQL!
    let state = SharedRuleState::new(FaultPolicy {
        rules: vec![FaultRule {
            id: "PREPARED-REUSE-40001".to_string(),
            enabled: true,
            sql_contains: "UPDATE wallets".to_string(),
            target_verb: Some(SqlVerb::Update),
            every_n: 2,
            max_fires: 1,
            action: FaultAction::PgError {
                sqlstate: "40001".to_string(),
                severity: "ERROR".to_string(),
                message: "serialization failure on reused prepared statement".to_string(),
                close_after: false,
            },
        }],
    });

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let state_clone = state.clone();
    tokio::spawn(async move {
        let _ = serve_proxy(proxy_listener, pg_addr, state_clone).await;
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();

    // 1. Send GSSENCRequest -> expect 'N'
    let mut gss = Vec::new();
    gss.extend_from_slice(&8i32.to_be_bytes());
    gss.extend_from_slice(&GSSENC_REQUEST_CODE.to_be_bytes());
    client.write_all(&gss).await.unwrap();
    let mut one = [0u8; 1];
    client.read_exact(&mut one).await.unwrap();
    assert_eq!(one[0], b'N');

    // 2. Send SSLRequest -> expect 'N'
    let mut ssl = Vec::new();
    ssl.extend_from_slice(&8i32.to_be_bytes());
    ssl.extend_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
    client.write_all(&ssl).await.unwrap();
    client.read_exact(&mut one).await.unwrap();
    assert_eq!(one[0], b'N');

    // 3. Send v3 StartupMessage
    let mut st_body = Vec::new();
    st_body.extend_from_slice(&V3_PROTOCOL_NUMBER.to_be_bytes());
    st_body.extend_from_slice(b"user\0app\0\0");
    let mut st_pkt = Vec::new();
    st_pkt.extend_from_slice(&((4 + st_body.len()) as i32).to_be_bytes());
    st_pkt.extend_from_slice(&st_body);
    client.write_all(&st_pkt).await.unwrap();

    let mut rbuf = vec![0u8; 1024];
    let n = client.read(&mut rbuf).await.unwrap();
    assert!(rbuf[..n].contains(&b'Z'));

    // 4. Batch #1: Parse("stmt_upd", "UPDATE wallets SET bal = 10") + Bind("", "stmt_upd") + Execute + Sync -> passes through (every_n=2)
    let mut b1 = Vec::new();
    b1.extend_from_slice(&frame(b'P', b"stmt_upd\0UPDATE wallets SET bal = 10\0\0\0"));
    b1.extend_from_slice(&frame(b'B', b"\0stmt_upd\0\0\0\0\0\0\0"));
    b1.extend_from_slice(&frame(b'E', b"\0\0\0\0\0"));
    b1.extend_from_slice(&frame(b'S', &[]));
    client.write_all(&b1).await.unwrap();
    let n1 = client.read(&mut rbuf).await.unwrap();
    assert!(rbuf[..n1].contains(&b'C'), "first execution should succeed");

    // 5. Batch #2: Bind-ONLY ("", "stmt_upd") + Execute + Sync (NO Parse frame!) -> must hit cached statement SQL and inject 40001!
    let mut b2 = Vec::new();
    b2.extend_from_slice(&frame(b'B', b"\0stmt_upd\0\0\0\0\0\0\0"));
    b2.extend_from_slice(&frame(b'E', b"\0\0\0\0\0"));
    b2.extend_from_slice(&frame(b'S', &[]));
    client.write_all(&b2).await.unwrap();
    let n2 = client.read(&mut rbuf).await.unwrap();
    let text2 = String::from_utf8_lossy(&rbuf[..n2]);
    assert!(
        text2.contains("40001"),
        "expected injected 40001 on Bind-only prepared execution, got {text2}"
    );
    assert_eq!(state.metrics.faults_injected.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn pgbouncer_transaction_pooler_swap_injects_26000_on_named_bind_across_transactions() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // Mock PostgreSQL backend that replies ParseComplete + BindComplete + CommandComplete + ReadyForQuery('I') on first Sync
    let mock_pg = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pg_addr = mock_pg.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut sock, _) = mock_pg.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        // Startup packet -> AuthOk + ReadyForQuery('I')
        let _ = sock.read(&mut buf).await.unwrap();
        let mut startup_ok = vec![b'R', 0, 0, 0, 8, 0, 0, 0, 0];
        startup_ok.extend_from_slice(&build_ready_for_query(TxStatus::Idle));
        sock.write_all(&startup_ok).await.unwrap();

        // First Extended Query batch (Parse 'stmt_u' + Bind + Execute + Sync) -> ReadyForQuery('I')
        let _ = sock.read(&mut buf).await.unwrap();
        let mut batch1_ok = vec![b'1', 0, 0, 0, 4, b'2', 0, 0, 0, 4];
        batch1_ok.extend_from_slice(&build_ready_for_query(TxStatus::Idle));
        sock.write_all(&batch1_ok).await.unwrap();
        // Keep mock upstream socket alive until client closes (dropping here would send EOF to proxy!)
        let _ = sock.read(&mut buf).await;
    });

    let policy = FaultPolicy {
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
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let state = SharedRuleState::new(policy);
    let state_chk = std::sync::Arc::clone(&state);
    tokio::spawn(async move {
        let _ = serve_proxy(proxy_listener, pg_addr, state).await;
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    // Send StartupMessage (protocol 3.0, user=postgres\0\0)
    let mut startup = Vec::new();
    let body = b"user\0postgres\0\0";
    let total_len = (8 + body.len()) as i32;
    startup.extend_from_slice(&total_len.to_be_bytes());
    startup.extend_from_slice(&196_608_i32.to_be_bytes());
    startup.extend_from_slice(body);
    client.write_all(&startup).await.unwrap();

    let mut rbuf = vec![0u8; 1024];
    let n = client.read(&mut rbuf).await.unwrap();
    assert!(n > 0);

    // Helper to build v3 frame
    let frame = |tag: u8, payload: &[u8]| -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&((payload.len() + 4) as i32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    };

    // Transaction #1 (autocommit): Parse("stmt_u", "SELECT 1") + Bind("", "stmt_u") + Sync
    let mut tx1 = Vec::new();
    tx1.extend_from_slice(&frame(b'P', b"stmt_u\0SELECT 1\0\0\0"));
    tx1.extend_from_slice(&frame(b'B', b"\0stmt_u\0\0\0\0\0\0\0"));
    tx1.extend_from_slice(&frame(b'S', b""));
    client.write_all(&tx1).await.unwrap();
    let n1 = client.read(&mut rbuf).await.unwrap();
    assert!(n1 > 0);

    // Transaction #2 (after ReadyForQuery('I') rotated PgBouncer backend!):
    // Client reuses Bind("", "stmt_u") without Parse -> must immediately receive SQLSTATE 26000!
    let mut tx2 = Vec::new();
    tx2.extend_from_slice(&frame(b'B', b"\0stmt_u\0\0\0\0\0\0\0"));
    tx2.extend_from_slice(&frame(b'E', b"\0\0\0\0\0"));
    tx2.extend_from_slice(&frame(b'S', b""));
    client.write_all(&tx2).await.unwrap();
    let n2 = client.read(&mut rbuf).await.unwrap();
    let wire_text = String::from_utf8_lossy(&rbuf[..n2]);
    assert_eq!(
        rbuf[0],
        b'E',
        "expected ErrorResponse ('E'), got {:?}",
        &rbuf[..n2]
    );
    assert!(
        wire_text.contains("26000"),
        "expected SQLSTATE 26000 in ErrorResponse: {}",
        wire_text
    );
    assert!(
        wire_text.contains("stmt_u"),
        "expected statement name in ErrorResponse: {}",
        wire_text
    );
    assert_eq!(
        state_chk
            .metrics
            .faults_injected
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}
