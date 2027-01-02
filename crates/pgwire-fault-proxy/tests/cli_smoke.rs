use std::process::Command;

#[test]
fn cli_simulate_succeeds_on_example_and_emits_sarif() {
    let bin = env!("CARGO_BIN_EXE_pgwire-fault");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cfg = root.join("examples/sim_tx_retry_40001.json");
    let sarif_tmp = std::env::temp_dir().join("pgwire_fault_cli.sarif");

    let out = Command::new(bin)
        .args([
            "simulate",
            "--config",
            cfg.to_str().unwrap(),
            "--format",
            "text",
            "--sarif-out",
            sarif_tmp.to_str().unwrap(),
        ])
        .output()
        .expect("run pgwire-fault simulate");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("succeeded=true"));

    let sarif_raw = std::fs::read_to_string(&sarif_tmp).expect("sarif written");
    let _ = std::fs::remove_file(&sarif_tmp);
    assert!(sarif_raw.contains("\"WF001\""));
}
