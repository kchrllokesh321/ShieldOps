//! Backend enrollment, signed policy pull, and signed upload.
//!
//! The backend can refuse a bundle. It cannot make this endpoint accept one.
//! A pulled policy is installed only after the local trust checks pass.
//! Upload sends redacted queue rows and a device-signed chain head. It does
//! not execute anything the backend returns.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use crate::trust;

#[derive(Debug, Serialize, Deserialize)]
struct EnrollRequest {
    token: String,
    device_id: String,
    public_key: String,
    hostname: String,
    os: String,
    sig: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct UploadBatch {
    device_id: String,
    seq: u64,
    events: Vec<serde_json::Value>,
    decisions: Vec<serde_json::Value>,
}

pub fn enroll(url: &str, token: &str, trust_dir: &Path) -> Result<ExitCode> {
    let device_id = trust::device_id(trust_dir)?;
    let public_key = trust::device_public_hex(trust_dir)?;
    let message = format!("{device_id}\n{token}\n{public_key}");
    let request = EnrollRequest {
        token: token.to_string(),
        device_id: device_id.clone(),
        public_key,
        hostname: hostname(),
        os: std::env::consts::OS.to_string(),
        sig: trust::sign_device(trust_dir, message.as_bytes())?,
    };
    let response = ureq::post(&format!("{}/v1/enroll", trim_url(url)))
        .set("content-type", "application/json")
        .send_string(&serde_json::to_string(&request)?)
        .map_err(http_error)?;
    let body = response.into_string()?;
    println!("enrolled {device_id}");
    println!("{body}");
    Ok(ExitCode::SUCCESS)
}

pub fn pull_policy(url: &str, policy_path: &Path, db: &Path, trust_dir: &Path) -> Result<ExitCode> {
    let device_id = trust::device_id(trust_dir)?;
    let seq = next_seq(trust_dir)?;
    let path = "/v1/policy";
    let body = signed_get(url, trust_dir, &device_id, seq, path)?;
    if let Some(parent) = policy_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let staged = policy_path.with_extension("download");
    fs::write(&staged, body.as_bytes())?;
    match trust::install(&staged, trust_dir, db) {
        Ok(code) => {
            fs::rename(&staged, policy_path)?;
            store_seq(trust_dir, seq)?;
            Ok(code)
        }
        Err(err) => {
            let _ = fs::remove_file(&staged);
            Err(err)
        }
    }
}

pub fn upload(url: &str, db: &Path, trust_dir: &Path, limit: u64) -> Result<ExitCode> {
    let device_id = trust::device_id(trust_dir)?;
    let mut queue = queue::Queue::open(db, queue::QueueConfig::default())
        .with_context(|| format!("opening {}", db.display()))?;
    let pending = queue.unuploaded(limit)?;
    if pending.is_empty() {
        println!("no events waiting for upload");
    } else {
        let seq = next_seq(trust_dir)?;
        let mut events = Vec::new();
        let mut decisions = Vec::new();
        let mut ids = Vec::new();
        for item in &pending {
            events.push(serde_json::from_str(&item.event)?);
            if let Some(decision) = &item.decision {
                decisions.push(serde_json::from_str(decision)?);
            }
            ids.push(item.id.clone());
        }
        let batch = UploadBatch {
            device_id: device_id.clone(),
            seq,
            events,
            decisions,
        };
        let body = serde_json::to_string(&batch)?;
        signed_post(url, trust_dir, &device_id, seq, "/v1/events", &body)?;
        queue.mark_uploaded(&ids)?;
        store_seq(trust_dir, seq)?;
        println!("uploaded {} events", ids.len());
    }

    let head_path = trust_dir.join("chain-head.upload.json");
    let exported = trust::export_head(db, trust_dir, &head_path)?;
    if exported != ExitCode::SUCCESS {
        bail!("chain head export failed");
    }
    let head = fs::read_to_string(&head_path)?;
    let seq = next_seq(trust_dir)?;
    signed_post(url, trust_dir, &device_id, seq, "/v1/chain-head", &head)?;
    store_seq(trust_dir, seq)?;
    let _ = fs::remove_file(&head_path);
    println!("uploaded signed chain head");
    Ok(ExitCode::SUCCESS)
}

fn signed_get(
    url: &str,
    trust_dir: &Path,
    device_id: &str,
    seq: u64,
    path: &str,
) -> Result<String> {
    let sig = request_sig(trust_dir, device_id, seq, "GET", path, b"")?;
    let response = ureq::get(&format!("{}{path}", trim_url(url)))
        .set("x-shieldops-device", device_id)
        .set("x-shieldops-seq", &seq.to_string())
        .set("x-shieldops-signature", &sig)
        .call()
        .map_err(http_error)?;
    Ok(response.into_string()?)
}

fn signed_post(
    url: &str,
    trust_dir: &Path,
    device_id: &str,
    seq: u64,
    path: &str,
    body: &str,
) -> Result<String> {
    let sig = request_sig(trust_dir, device_id, seq, "POST", path, body.as_bytes())?;
    let response = ureq::post(&format!("{}{path}", trim_url(url)))
        .set("content-type", "application/json")
        .set("x-shieldops-device", device_id)
        .set("x-shieldops-seq", &seq.to_string())
        .set("x-shieldops-signature", &sig)
        .send_string(body)
        .map_err(http_error)?;
    Ok(response.into_string()?)
}

fn request_sig(
    trust_dir: &Path,
    device_id: &str,
    seq: u64,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<String> {
    let digest = hex::encode(Sha256::digest(body));
    let message = format!("{device_id}\n{seq}\n{method}\n{path}\n{digest}");
    trust::sign_device(trust_dir, message.as_bytes())
}

fn next_seq(trust_dir: &Path) -> Result<u64> {
    let path = trust_dir.join("backend.seq");
    if !path.exists() {
        return Ok(1);
    }
    let text = fs::read_to_string(path)?;
    let current: u64 = text.trim().parse().context("backend sequence")?;
    Ok(current + 1)
}

fn store_seq(trust_dir: &Path, seq: u64) -> Result<()> {
    fs::write(trust_dir.join("backend.seq"), format!("{seq}\n"))?;
    Ok(())
}

fn trim_url(url: &str) -> &str {
    url.trim_end_matches('/')
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".into())
}

fn http_error(err: ureq::Error) -> anyhow::Error {
    match err {
        ureq::Error::Status(code, response) => {
            let body = response.into_string().unwrap_or_default();
            anyhow::anyhow!("backend returned {code}: {body}")
        }
        other => anyhow::anyhow!("backend request failed: {other}"),
    }
}

pub fn refuse_command_url(url: &str) -> Result<()> {
    if url.contains('\n') || url.contains('\r') {
        bail!("backend URL is not a single line");
    }
    Ok(())
}
