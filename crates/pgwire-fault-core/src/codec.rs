//! Exact PostgreSQL v3 wire protocol packet decoder and encoder.

use serde::{Deserialize, Serialize};

pub const SSL_REQUEST_CODE: i32 = 80_877_103;
pub const GSSENC_REQUEST_CODE: i32 = 80_877_104;
pub const CANCEL_REQUEST_CODE: i32 = 80_877_102;
pub const V3_PROTOCOL_NUMBER: i32 = 196_608; // 0x0003_0000

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxStatus {
    Idle,              // 'I'
    InTransaction,     // 'T'
    FailedTransaction, // 'E'
}

impl TxStatus {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            b'I' => Some(Self::Idle),
            b'T' => Some(Self::InTransaction),
            b'E' => Some(Self::FailedTransaction),
            _ => None,
        }
    }

    pub fn as_byte(self) -> u8 {
        match self {
            Self::Idle => b'I',
            Self::InTransaction => b'T',
            Self::FailedTransaction => b'E',
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PgFrameKind {
    SslRequest,
    GssEncRequest,
    CancelRequest {
        pid: i32,
        secret_key: i32,
    },
    Startup {
        user: Option<String>,
        database: Option<String>,
    },
    SimpleQuery {
        sql: String,
    },
    Parse {
        statement: String,
        sql: String,
    },
    Bind {
        portal: String,
        statement: String,
    },
    Execute {
        portal: String,
        max_rows: i32,
    },
    Sync,
    Terminate,
    Other {
        tag: char,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontendFrame {
    pub kind: PgFrameKind,
    pub total_wire_len: usize,
    pub wire_hex: String,
}

pub fn format_wire_hex(bytes: &[u8], limit: usize) -> String {
    let take = bytes.len().min(limit);
    let mut out = String::with_capacity(take * 3);
    for (i, b) in bytes[..take].iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    if bytes.len() > limit {
        out.push_str(" ..");
    }
    out
}

fn read_cstring(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let rel_end = buf.get(start..)?.iter().position(|&b| b == 0)?;
    let s = String::from_utf8_lossy(&buf[start..start + rel_end]).into_owned();
    Some((s, start + rel_end + 1))
}

/// Decodes zero or more complete PostgreSQL frontend frames from `buf`.
/// `expect_startup` is true before the initial `StartupMessage` completes.
/// Returns `(decoded_frames, bytes_consumed, next_expect_startup)`.
pub fn decode_frontend_frames(
    buf: &[u8],
    mut expect_startup: bool,
) -> Result<(Vec<FrontendFrame>, usize, bool), String> {
    let mut frames = Vec::new();
    let mut cursor = 0usize;

    while cursor < buf.len() {
        if expect_startup {
            if buf.len() - cursor < 8 {
                break;
            }
            let len = i32::from_be_bytes([
                buf[cursor],
                buf[cursor + 1],
                buf[cursor + 2],
                buf[cursor + 3],
            ]);
            if !(8..=65536).contains(&len) {
                return Err(format!("Invalid startup packet length: {}", len));
            }
            let total = len as usize;
            if buf.len() - cursor < total {
                break;
            }
            let code = i32::from_be_bytes([
                buf[cursor + 4],
                buf[cursor + 5],
                buf[cursor + 6],
                buf[cursor + 7],
            ]);
            let raw = &buf[cursor..cursor + total];

            let kind = if code == SSL_REQUEST_CODE {
                // After 'N' or TLS handshake, client sends actual StartupMessage next
                PgFrameKind::SslRequest
            } else if code == GSSENC_REQUEST_CODE {
                // PostgreSQL 12+ libpq / psycopg3 / JDBC GSSAPI probe; decline with 'N' so StartupMessage follows
                PgFrameKind::GssEncRequest
            } else if code == CANCEL_REQUEST_CODE && total >= 16 {
                expect_startup = false;
                let pid = i32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
                let key = i32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
                PgFrameKind::CancelRequest {
                    pid,
                    secret_key: key,
                }
            } else if code == V3_PROTOCOL_NUMBER {
                expect_startup = false;
                let mut p = 8usize;
                let mut user = None;
                let mut database = None;
                while p < total && raw[p] != 0 {
                    let Some((k, next_p)) = read_cstring(raw, p) else {
                        break;
                    };
                    let Some((v, next_p2)) = read_cstring(raw, next_p) else {
                        break;
                    };
                    if k == "user" {
                        user = Some(v);
                    } else if k == "database" {
                        database = Some(v);
                    }
                    p = next_p2;
                }
                PgFrameKind::Startup { user, database }
            } else {
                return Err(format!("Unsupported startup protocol code: {}", code));
            };

            frames.push(FrontendFrame {
                kind,
                total_wire_len: total,
                wire_hex: format_wire_hex(raw, 40),
            });
            cursor += total;
        } else {
            if buf.len() - cursor < 5 {
                break;
            }
            let tag = buf[cursor];
            let len = i32::from_be_bytes([
                buf[cursor + 1],
                buf[cursor + 2],
                buf[cursor + 3],
                buf[cursor + 4],
            ]);
            if !(4..=32 * 1024 * 1024).contains(&len) {
                return Err(format!(
                    "Invalid v3 message length {} for tag 0x{:02x}",
                    len, tag
                ));
            }
            let total = 1 + (len as usize);
            if buf.len() - cursor < total {
                break;
            }
            let raw = &buf[cursor..cursor + total];
            let payload = &raw[5..];

            let kind = match tag {
                b'Q' => {
                    let sql = read_cstring(payload, 0)
                        .map(|(s, _)| s)
                        .unwrap_or_else(|| String::from_utf8_lossy(payload).into_owned());
                    PgFrameKind::SimpleQuery { sql }
                }
                b'P' => {
                    let (stmt, next) = read_cstring(payload, 0).unwrap_or_default();
                    let (sql, _) = read_cstring(payload, next).unwrap_or_default();
                    PgFrameKind::Parse {
                        statement: stmt,
                        sql,
                    }
                }
                b'B' => {
                    let (portal, next) = read_cstring(payload, 0).unwrap_or_default();
                    let (stmt, _) = read_cstring(payload, next).unwrap_or_default();
                    PgFrameKind::Bind {
                        portal,
                        statement: stmt,
                    }
                }
                b'E' => {
                    let (portal, next) = read_cstring(payload, 0).unwrap_or_default();
                    let max_rows = if payload.len() >= next + 4 {
                        i32::from_be_bytes([
                            payload[next],
                            payload[next + 1],
                            payload[next + 2],
                            payload[next + 3],
                        ])
                    } else {
                        0
                    };
                    PgFrameKind::Execute { portal, max_rows }
                }
                b'S' => PgFrameKind::Sync,
                b'X' => PgFrameKind::Terminate,
                other => PgFrameKind::Other { tag: other as char },
            };

            frames.push(FrontendFrame {
                kind,
                total_wire_len: total,
                wire_hex: format_wire_hex(raw, 40),
            });
            cursor += total;
        }
    }

    Ok((frames, cursor, expect_startup))
}

/// Encodes a Frontend Simple Query (`'Q'`) message.
pub fn build_simple_query(sql: &str) -> Vec<u8> {
    let sql_bytes = sql.as_bytes();
    let len = (4 + sql_bytes.len() + 1) as i32;
    let mut out = Vec::with_capacity(1 + len as usize);
    out.push(b'Q');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(sql_bytes);
    out.push(0);
    out
}

/// Encodes a PostgreSQL Backend `ErrorResponse` (`'E'`) frame with standard severity,
/// V-severity, SQLSTATE (`'C'`), message (`'M'`), and detail (`'D'`) fields.
pub fn build_error_response(
    severity: &str,
    sqlstate: &str,
    message: &str,
    detail: Option<&str>,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    let push_field = |buf: &mut Vec<u8>, code: u8, val: &str| {
        buf.push(code);
        buf.extend_from_slice(val.as_bytes());
        buf.push(0);
    };
    push_field(&mut body, b'S', severity);
    push_field(&mut body, b'V', severity);
    push_field(&mut body, b'C', sqlstate);
    push_field(&mut body, b'M', message);
    if let Some(d) = detail {
        push_field(&mut body, b'D', d);
    }
    body.push(0); // terminator byte

    let len = (4 + body.len()) as i32;
    let mut frame = Vec::with_capacity(1 + len as usize);
    frame.push(b'E');
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

/// Encodes a PostgreSQL Backend `ReadyForQuery` (`'Z'`) frame (`6` bytes total: `'Z' + i32(5) + status`).
pub fn build_ready_for_query(status: TxStatus) -> Vec<u8> {
    let mut out = Vec::with_capacity(6);
    out.push(b'Z');
    out.extend_from_slice(&5i32.to_be_bytes());
    out.push(status.as_byte());
    out
}

/// Scans a PostgreSQL backend packet buffer (`'R'`, `'S'`, `'C'`, `'D'`, `'E'`, `'Z'`, ...)
/// and extracts the latest `ReadyForQuery ('Z', len=5, status='I'|'T'|'E')` transaction status,
/// plus the leftover unconsumed tail bytes for streaming TCP reassembly.
pub fn scan_backend_ready_for_query(buf: &[u8]) -> (Option<TxStatus>, usize) {
    let mut cursor = 0usize;
    let mut latest = None;
    while cursor + 5 <= buf.len() {
        let tag = buf[cursor];
        let len = i32::from_be_bytes([
            buf[cursor + 1],
            buf[cursor + 2],
            buf[cursor + 3],
            buf[cursor + 4],
        ]);
        if !(4..=64 * 1024 * 1024).contains(&len) {
            // Unaligned stream fallback (e.g. single-byte 'N'/'S' handshake response)
            return (latest, buf.len());
        }
        let total = 1 + (len as usize);
        if cursor + total > buf.len() {
            break;
        }
        if tag == b'Z' && len == 5 {
            if let Some(st) = TxStatus::from_byte(buf[cursor + 5]) {
                latest = Some(st);
            }
        }
        cursor += total;
    }
    (latest, cursor)
}
