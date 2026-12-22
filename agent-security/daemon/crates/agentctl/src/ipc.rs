//! Local collector-to-engine channel.
//!
//! Frames are length-prefixed JSON. The channel carries observations and health,
//! never policy text. A malformed, oversized, or unknown frame is rejected and
//! does not stop collection by itself.

use anyhow::{Result, bail};
use events::Event;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub const MAX_FRAME: u32 = 256 * 1024;
pub const SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    pub v: u32,
    pub body: Body,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    Event {
        event: Box<Event>,
    },
    Fork {
        parent_pid: u32,
        parent_start: u64,
        child_pid: u32,
        child_start: u64,
    },
    Health {
        lost: u64,
        healthy: bool,
    },
    Stop,
}

pub fn encode(frame: &Frame) -> Result<Vec<u8>> {
    if frame.v != SCHEMA {
        bail!("unsupported IPC schema {}", frame.v);
    }
    let body = serde_json::to_vec(frame)?;
    if body.len() as u32 > MAX_FRAME {
        bail!("IPC frame exceeds {MAX_FRAME} bytes");
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn write_frame(writer: &mut impl Write, frame: &Frame) -> Result<()> {
    writer.write_all(&encode(frame)?)?;
    writer.flush()?;
    Ok(())
}

pub fn read_frame(reader: &mut impl Read) -> Result<Frame> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf);
    if len == 0 || len > MAX_FRAME {
        bail!("IPC frame length {len} is outside 1..={MAX_FRAME}");
    }
    let mut body = vec![0u8; len as usize];
    reader.read_exact(&mut body)?;
    reject_policy_payload(&body)?;
    let frame: Frame = serde_json::from_slice(&body)?;
    if frame.v != SCHEMA {
        bail!("unsupported IPC schema {}", frame.v);
    }
    Ok(frame)
}

pub fn reject_policy_payload(bytes: &[u8]) -> Result<()> {
    let value: serde_json::Value = serde_json::from_slice(bytes)?;
    if value.get("policy").is_some() || value.get("type").and_then(|v| v.as_str()) == Some("policy")
    {
        bail!("policy text is not accepted on the collector channel");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn bind_unix(path: &std::path::Path) -> Result<std::os::unix::net::UnixListener> {
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &std::os::unix::net::UnixStream) -> Result<u32> {
    platform_linux::peer_uid(stream).map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn round_trip_health() {
        let frame = Frame {
            v: SCHEMA,
            body: Body::Health {
                lost: 2,
                healthy: true,
            },
        };
        let bytes = encode(&frame).expect("encode");
        let decoded = read_frame(&mut Cursor::new(bytes)).expect("decode");
        assert_eq!(decoded, frame);
    }

    #[test]
    fn oversized_and_truncated_frames_are_rejected() {
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&(MAX_FRAME + 1).to_be_bytes());
        assert!(read_frame(&mut Cursor::new(oversized)).is_err());

        let mut truncated = Vec::new();
        truncated.extend_from_slice(&8u32.to_be_bytes());
        truncated.extend_from_slice(b"{}");
        assert!(read_frame(&mut Cursor::new(truncated)).is_err());
    }

    #[test]
    fn unknown_and_policy_messages_are_rejected() {
        let unknown = br#"{"v":1,"type":"launch","command":"id"}"#;
        let mut framed = (unknown.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(unknown);
        assert!(read_frame(&mut Cursor::new(framed)).is_err());
        assert!(
            reject_policy_payload(br#"{"v":1,"type":"policy","policy":"mode: enforce"}"#).is_err()
        );
    }
}
