//! Pure-Rust PostgreSQL Frontend/Backend v3 wire protocol frame codec (`StartupMessage`,
//! `SSLRequest`, Simple `Query 'Q'`, Extended `Parse 'P'` / `Bind 'B'` / `Execute 'E'` / `Sync 'S'`,
//! Backend `ErrorResponse 'E'` / `ReadyForQuery 'Z'`), deterministic L7 fault-injection rule engine,
//! and connection-pool retry resilience simulator.

pub mod codec;
pub mod rules;
pub mod sarif;
pub mod simulator;

pub use codec::{
    build_error_response, build_ready_for_query, build_simple_query, decode_frontend_frames,
    format_wire_hex, scan_backend_ready_for_query, FrontendFrame, PgFrameKind, TxStatus,
    GSSENC_REQUEST_CODE, SSL_REQUEST_CODE, V3_PROTOCOL_NUMBER,
};
pub use rules::{FaultAction, FaultPolicy, FaultRule, MatchDecision, SqlVerb};
pub use sarif::simulation_to_sarif;
pub use simulator::{simulate_workload, PoolStrategy, SimStep, SimulationConfig, SimulationReport};
