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
