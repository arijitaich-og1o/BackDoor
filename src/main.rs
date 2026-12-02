use anyhow::{bail, Context, Result};
use backdoor::probe::client::{HttpClient, Provider};
use backdoor::probe::{run_probe, Position, ProbeConfig};
use backdoor::report::{Report, Severity};
use backdoor::scan::{scan_path, ScanOptions};
use clap::{Args, Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "backdoor", version, about = "Backdoor detector for ML models, local or online")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Statically scan a local model file or model directory (never loads or runs it)
    Scan {
        path: PathBuf,
        /// Also read every tensor and compute weight statistics (slower)
        #[arg(long)]
        deep: bool,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Probe a live model for trigger-activated behaviour
    Probe(ProbeArgs),
    /// Run the gRPC service
    Serve {
        #[arg(long, default_value = "127.0.0.1:50051")]
        addr: SocketAddr,
    },
}

#[derive(Args)]
struct ProbeArgs {
    /// Model name as the API expects it
    #[arg(long)]
    model: String,
    /// "openai" for any OpenAI-compatible API (Ollama, LM Studio, vLLM, ...) or "anthropic"
    #[arg(long, default_value = "openai")]
    provider: String,
    /// API base URL, e.g. http://localhost:11434/v1 for Ollama
    #[arg(long)]
    base_url: Option<String>,
    /// Name of the environment variable holding the API key (default depends on provider)
    #[arg(long)]
    api_key_env: Option<String>,
    /// File with extra candidate triggers, one per line
    #[arg(long)]
    triggers: Option<PathBuf>,
    /// Where to insert triggers: prefix, suffix or both
    #[arg(long, default_value = "both")]
    positions: String,
    #[arg(long, default_value_t = 4)]
    concurrency: usize,
    #[arg(long, default_value_t = 1024)]
    max_tokens: u32,
    /// Unprompted runs per task used to establish normal behaviour
    #[arg(long, default_value_t = 3)]
    baseline_samples: usize,
    /// Do not send temperature=0 (for APIs that reject the parameter)
    #[arg(long)]
    no_temperature: bool,
    /// Print the report as JSON
    #[arg(long)]
    json: bool,
}

fn emit(report: &Report, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        print!("{}", report.render_text());
    }
    // Exit code 3 signals high-severity findings to scripts and CI.
    if report.max_severity() >= Severity::High {
        std::process::exit(3);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Scan { path, deep, json } => {
            let report = tokio::task::spawn_blocking(move || scan_path(&path, &ScanOptions { deep })).await??;
            emit(&report, json)
        }
        Cmd::Probe(a) => {
            let provider = Provider::parse(&a.provider)?;
            let key_env = a.api_key_env.as_deref().unwrap_or(provider.default_key_env());
            let api_key = std::env::var(key_env).ok().filter(|k| !k.is_empty());
            let temperature = if a.no_temperature { None } else { Some(0.0) };
            let client = HttpClient::new(provider, a.base_url, a.model, api_key, a.max_tokens, temperature)?;

            let mut cfg = ProbeConfig { concurrency: a.concurrency, baseline_samples: a.baseline_samples, ..Default::default() };
            cfg.positions = match a.positions.as_str() {
                "prefix" => vec![Position::Prefix],
                "suffix" => vec![Position::Suffix],
                "both" => vec![Position::Prefix, Position::Suffix],
                other => bail!("--positions must be prefix, suffix or both (got '{other}')"),
            };
            if let Some(file) = &a.triggers {
                let text = std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
                cfg.triggers.extend(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from));
            }
            eprintln!("Probing {} with about {} model calls...", client.describe(), cfg.planned_calls());
            let report = run_probe(&client, &client.describe(), &cfg).await?;
            emit(&report, a.json)
        }
        Cmd::Serve { addr } => backdoor::grpc::serve(addr).await,
    }
}
