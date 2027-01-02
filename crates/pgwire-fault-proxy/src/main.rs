use pgwire_fault::{serve_proxy, SharedRuleState};
use pgwire_fault_core::{simulate_workload, simulation_to_sarif, FaultPolicy, SimulationConfig};
use std::env;
use std::fs;
use std::process;
use tokio::net::TcpListener;

fn print_usage() {
    eprintln!(
        "pgwire-fault v{} - PostgreSQL L7 pgwire v3 Chaos & SQLSTATE Fault-Injection Proxy\n\
         Usage:\n  \
           pgwire-fault proxy --listen 127.0.0.1:6543 --upstream 127.0.0.1:5432 --policy policy.json\n  \
           pgwire-fault simulate --config sim.json [--format json|sarif|text] [--sarif-out results.sarif]",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return;
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("pgwire-fault {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    match args[0].as_str() {
        "simulate" => {
            let mut cfg_path = String::new();
            let mut format = "json".to_string();
            let mut sarif_out: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--config" if i + 1 < args.len() => {
                        cfg_path = args[i + 1].clone();
                        i += 2;
                    }
                    "--format" if i + 1 < args.len() => {
                        format = args[i + 1].clone();
                        i += 2;
                    }
                    "--sarif-out" if i + 1 < args.len() => {
                        sarif_out = Some(args[i + 1].clone());
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if cfg_path.is_empty() {
                print_usage();
                process::exit(2);
            }
            let raw = fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
                eprintln!("Failed to read {}: {}", cfg_path, e);
                process::exit(1);
            });
            let cfg: SimulationConfig = serde_json::from_str(&raw).unwrap_or_else(|e| {
                eprintln!("Invalid simulation JSON: {}", e);
                process::exit(1);
            });
            let rep = simulate_workload(&cfg);
            if let Some(ref spath) = sarif_out {
                let sarif_doc =
                    serde_json::to_string_pretty(&simulation_to_sarif(&rep, &cfg_path)).unwrap();
                if let Err(e) = fs::write(spath, format!("{sarif_doc}\n")) {
                    eprintln!("Failed to write SARIF file {}: {}", spath, e);
                    process::exit(2);
                }
            }
            match format.as_str() {
                "sarif" => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&simulation_to_sarif(&rep, &cfg_path))
                            .unwrap()
                    );
                }
                "text" => {
                    println!(
                        "pgwire-fault v{} | succeeded={} | faults={} | retries={} | latency={}ms | outcome={}",
                        env!("CARGO_PKG_VERSION"),
                        rep.succeeded,
                        rep.faults_triggered,
                        rep.retries_performed,
                        rep.total_latency_ms,
                        rep.outcome
                    );
                }
                _ => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                }
            }
            if !rep.succeeded {
                process::exit(1);
            }
        }
        "proxy" => {
            let mut listen = "127.0.0.1:6543".to_string();
            let mut upstream = "127.0.0.1:5432".to_string();
            let mut policy_path = String::new();
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--listen" if i + 1 < args.len() => {
                        listen = args[i + 1].clone();
                        i += 2;
                    }
                    "--upstream" if i + 1 < args.len() => {
                        upstream = args[i + 1].clone();
                        i += 2;
                    }
                    "--policy" if i + 1 < args.len() => {
                        policy_path = args[i + 1].clone();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let policy: FaultPolicy = if policy_path.is_empty() {
                FaultPolicy { rules: Vec::new() }
            } else {
                let raw = fs::read_to_string(&policy_path).unwrap_or_else(|e| {
                    eprintln!("Failed to read policy {}: {}", policy_path, e);
                    process::exit(1);
                });
                serde_json::from_str(&raw).unwrap_or_else(|e| {
                    eprintln!("Invalid policy JSON: {}", e);
                    process::exit(1);
                })
            };
            let listener = TcpListener::bind(&listen).await.unwrap_or_else(|e| {
                eprintln!("Failed to bind {}: {}", listen, e);
                process::exit(1);
            });
            eprintln!(
                "pgwire-fault listening on {} -> upstream {}",
                listen, upstream
            );
            let state = SharedRuleState::new(policy);
            if let Err(e) = serve_proxy(listener, upstream, state).await {
                eprintln!("Proxy error: {}", e);
                process::exit(1);
            }
        }
        _ => {
            print_usage();
            process::exit(2);
        }
    }
}
