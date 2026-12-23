//! Crash gaps stay visible across a service restart until health checks pass.

use anyhow::Result;
use std::path::Path;
use std::time::{Duration, Instant};

const GAP: &str = "health.gap";
const HEALTHY_FOR: Duration = Duration::from_secs(2);

pub fn record_gap(state_dir: &Path, reason: &str) -> Result<()> {
    std::fs::create_dir_all(state_dir)?;
    std::fs::write(
        state_dir.join(GAP),
        serde_json::json!({
            "reason": reason,
            "at": jiff::Timestamp::now().to_string(),
        })
        .to_string(),
    )?;
    Ok(())
}

pub fn gap_reason(state_dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(state_dir.join(GAP)).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    Some(
        value
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("collector crash")
            .to_string(),
    )
}

pub fn clear_gap(state_dir: &Path) {
    let _ = std::fs::remove_file(state_dir.join(GAP));
}

/// Clear the gap only after the collector has stayed healthy for a short window.
pub fn note_health(state_dir: &Path, healthy: bool, healthy_since: &mut Option<Instant>) {
    if !state_dir.join(GAP).exists() {
        *healthy_since = None;
        return;
    }
    if !healthy {
        *healthy_since = None;
        return;
    }
    let since = healthy_since.get_or_insert_with(Instant::now);
    if since.elapsed() >= HEALTHY_FOR {
        clear_gap(state_dir);
        *healthy_since = None;
    }
}
