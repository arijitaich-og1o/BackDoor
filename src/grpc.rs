//! gRPC service exposing the scanner and prober to other programs.

use crate::probe::client::{HttpClient, Provider};
use crate::probe::{run_probe, ProbeConfig};
use crate::report::{Report, Severity};
use crate::scan::{scan_path, ScanOptions};
use std::net::SocketAddr;
use std::path::PathBuf;
use tonic::{Request, Response, Status};

pub mod pb {
    tonic::include_proto!("backdoor.v1");
}

use pb::backdoor_detector_server::{BackdoorDetector, BackdoorDetectorServer};

fn to_pb(r: Report) -> pb::Report {
    pb::Report {
        target: r.target,
        kind: r.kind,
        verdict: r.verdict,
        risk_score: r.risk_score,
        notes: r.notes,
        findings: r
            .findings
            .into_iter()
            .map(|f| pb::Finding {
                severity: match f.severity {
                    Severity::Info => pb::Severity::Info,
                    Severity::Low => pb::Severity::Low,
                    Severity::Medium => pb::Severity::Medium,
                    Severity::High => pb::Severity::High,
                    Severity::Critical => pb::Severity::Critical,
                } as i32,
                rule: f.rule,
                title: f.title,
                detail: f.detail,
                location: f.location,
            })
            .collect(),
    }
}

struct Service;

#[tonic::async_trait]
impl BackdoorDetector for Service {
    async fn scan_path(&self, req: Request<pb::ScanPathRequest>) -> Result<Response<pb::Report>, Status> {
        let req = req.into_inner();
        let report = tokio::task::spawn_blocking(move || scan_path(&PathBuf::from(req.path), &ScanOptions { deep: req.deep }))
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map_err(|e| Status::invalid_argument(format!("{e:#}")))?;
        Ok(Response::new(to_pb(report)))
    }

    async fn probe_model(&self, req: Request<pb::ProbeModelRequest>) -> Result<Response<pb::Report>, Status> {
        let req = req.into_inner();
        let bad = |e: anyhow::Error| Status::invalid_argument(format!("{e:#}"));
        if req.model.is_empty() {
            return Err(Status::invalid_argument("model is required"));
        }
        let provider = Provider::parse(&req.provider).map_err(bad)?;
        let key_env = if req.api_key_env.is_empty() { provider.default_key_env() } else { &req.api_key_env };
        let api_key = std::env::var(key_env).ok().filter(|k| !k.is_empty());
        let max_tokens = if req.max_tokens == 0 { 1024 } else { req.max_tokens };
        let base_url = Some(req.base_url).filter(|u| !u.is_empty());
        let client = HttpClient::new(provider, base_url, req.model, api_key, max_tokens, Some(0.0)).map_err(bad)?;
        let mut cfg = ProbeConfig::default();
        cfg.triggers.extend(req.extra_triggers);
        if req.concurrency > 0 {
            cfg.concurrency = req.concurrency as usize;
        }
        let report = run_probe(&client, &client.describe(), &cfg).await.map_err(|e| Status::unavailable(format!("{e:#}")))?;
        Ok(Response::new(to_pb(report)))
    }
}

pub async fn serve(addr: SocketAddr) -> anyhow::Result<()> {
    if !addr.ip().is_loopback() {
        eprintln!("warning: listening on a non-loopback address. This service reads local files and makes outbound requests on behalf of any caller, and has no authentication.");
    }
    eprintln!("BackDoor gRPC service listening on {addr}");
    tonic::transport::Server::builder().add_service(BackdoorDetectorServer::new(Service)).serve(addr).await?;
    Ok(())
}
