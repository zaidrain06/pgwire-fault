use pgwire_fault_core::{simulate_workload, SimulationConfig};
use std::slice;
use std::sync::atomic::{AtomicUsize, Ordering};

static LAST_OUT_LEN: AtomicUsize = AtomicUsize::new(0);
static LAST_OUT_CAP: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// Must only be called with a pointer and capacity previously returned by `wasm_alloc` or `wasm_simulate`.
#[no_mangle]
pub unsafe extern "C" fn wasm_free(ptr: *mut u8, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        drop(Vec::from_raw_parts(ptr, 0, cap));
    }
}

#[no_mangle]
pub extern "C" fn wasm_last_len() -> usize {
    LAST_OUT_LEN.load(Ordering::Relaxed)
}

#[no_mangle]
pub extern "C" fn wasm_last_cap() -> usize {
    LAST_OUT_CAP.load(Ordering::Relaxed)
}

/// # Safety
/// `ptr` must point to `len` valid UTF-8 JSON bytes describing `SimulationConfig`.
#[no_mangle]
pub unsafe extern "C" fn wasm_simulate(ptr: *const u8, len: usize) -> *mut u8 {
    let input = if ptr.is_null() || len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    };
    let out_bytes = match serde_json::from_slice::<SimulationConfig>(input) {
        Ok(cfg) => {
            let rep = simulate_workload(&cfg);
            serde_json::to_vec(&rep).unwrap_or_else(|_| b"{\"error\":\"serialize\"}".to_vec())
        }
        Err(e) => format!("{{\"error\":{:?}}}", e.to_string()).into_bytes(),
    };
    let mut owned = out_bytes;
    LAST_OUT_LEN.store(owned.len(), Ordering::Relaxed);
    LAST_OUT_CAP.store(owned.capacity(), Ordering::Relaxed);
    let out_ptr = owned.as_mut_ptr();
    std::mem::forget(owned);
    out_ptr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_ffi_simulates_retry_workload_roundtrip() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let raw = std::fs::read(root.join("examples/sim_tx_retry_40001.json")).expect("sim json");
        unsafe {
            let in_ptr = wasm_alloc(raw.len());
            std::ptr::copy_nonoverlapping(raw.as_ptr(), in_ptr, raw.len());
            let out_ptr = wasm_simulate(in_ptr, raw.len());
            wasm_free(in_ptr, raw.len());

            let out_len = wasm_last_len();
            let out_cap = wasm_last_cap();
            let bytes = std::slice::from_raw_parts(out_ptr, out_len);
            let parsed: serde_json::Value = serde_json::from_slice(bytes).expect("valid json");
            wasm_free(out_ptr, out_cap);

            assert_eq!(parsed["succeeded"], true);
            assert_eq!(parsed["retries_performed"], 1);
        }
    }
}
