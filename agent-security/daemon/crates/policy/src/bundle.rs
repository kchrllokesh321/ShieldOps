//! On-disk policy bundle format (YAML or JSON) and its validation.
//!
//! The JSON Schema in `agent-security/policies/schema/policy.schema.json` describes the same
//! format for editors and the backend; `tests/schema.rs` keeps the two in sync.

use events::{EventKind, Severity};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;

pub const POLICY_SCHEMA_VERSION: u16 = 1;
pub const BUILTIN_PREFIX: &str = "builtin:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Record only. Never blocks. The default for every device and every bundle.
    #[default]
    Observe,
    /// Block operations matched by `deny` rules where the platform supports it.
    Enforce,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Observe => "observe",
            Mode::Enforce => "enforce",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Deny,
    Allow,
    Alert,
    Audit,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::Deny => "deny",
            Effect::Allow => "allow",
            Effect::Alert => "alert",
            Effect::Audit => "audit",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum MinConfidence {
    #[default]
    Likely,
    Confirmed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundle {
    pub schema_version: u16,
    pub policy_id: String,
    pub version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub mode: Mode,
    /// RFC 3339 expiry. A live monitor rejects the bundle after this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Device ids this bundle may be installed on. `"*"` matches any device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<PolicySignature>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySignature {
    pub key_id: String,
    pub alg: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub subjects: Subjects,
    pub actions: Vec<EventKind>,
    #[serde(default, skip_serializing_if = "Objects::is_empty")]
    pub objects: Objects,
    #[serde(default, skip_serializing_if = "Objects::is_empty")]
    pub except: Objects,
    pub effect: Effect,
    #[serde(default)]
    pub severity: Severity,
    /// Dry-run a rule on enforcing devices: a matching `deny` is recorded as `would_deny`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub observe_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subjects {
    /// Agent ids from the catalog, or `"*"` for any attributed agent.
    pub agents: Vec<String>,
    #[serde(default)]
    pub min_confidence: MinConfidence,
    /// Also apply to processes whose attribution is `unknown` (ancestry gap). Never applies
    /// to `none` (fully observed, non-agent) processes.
    /// Not allowed on `allow` rules: unknown processes can never gain an exception.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub applies_to_unknown: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Objects {
    /// Path globs. `~/` expands to every user home directory; `**` crosses directories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Hostnames; `*.example.com` matches subdomains of example.com.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortRange>,
    /// Globs on the executable started by `process.exec`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executables: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exe_sha256: Vec<String>,
}

impl Objects {
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
            && self.hosts.is_empty()
            && self.cidrs.is_empty()
            && self.ports.is_empty()
            && self.executables.is_empty()
            && self.exe_sha256.is_empty()
    }

    fn has_file(&self) -> bool {
        !self.paths.is_empty()
    }

    fn has_network(&self) -> bool {
        !(self.hosts.is_empty() && self.cidrs.is_empty() && self.ports.is_empty())
    }

    fn has_process(&self) -> bool {
        !(self.executables.is_empty() && self.exe_sha256.is_empty())
    }
}

/// A single port (`443`) or an inclusive range (`"8000-8999"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.start == self.end {
            s.serialize_u16(self.start)
        } else {
            s.serialize_str(&format!("{}-{}", self.start, self.end))
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Num(u16),
            Str(String),
        }
        let parse = |s: &str| s.trim().parse::<u16>().map_err(serde::de::Error::custom);
        match Raw::deserialize(d)? {
            Raw::Num(p) => Ok(PortRange { start: p, end: p }),
            Raw::Str(s) => {
                let (a, b) = match s.split_once('-') {
                    Some((a, b)) => (parse(a)?, parse(b)?),
                    None => {
                        let p = parse(&s)?;
                        (p, p)
                    }
                };
                if a > b {
                    return Err(serde::de::Error::custom(format!(
                        "port range {s} is reversed"
                    )));
                }
                Ok(PortRange { start: a, end: b })
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("invalid policy YAML/JSON: {0}")]
    Parse(#[from] serde_norway::Error),
    #[error("unsupported policy schema_version {0} (supported: {POLICY_SCHEMA_VERSION})")]
    Schema(u16),
    #[error("policy_id must be 1-128 characters of [A-Za-z0-9._-]")]
    PolicyId,
    #[error("rule {rule:?}: {msg}")]
    Rule { rule: String, msg: String },
}

fn rule_err(rule: &Rule, msg: impl Into<String>) -> PolicyError {
    PolicyError::Rule {
        rule: rule.id.clone(),
        msg: msg.into(),
    }
}

fn valid_ident(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl PolicyBundle {
    /// Parse YAML or JSON (JSON is valid YAML) and validate.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        let bundle: PolicyBundle = serde_norway::from_str(text)?;
        bundle.validate()?;
        Ok(bundle)
    }

    /// The bundle used before any policy has been received: observe-only, no user rules.
    /// Built-in self-protection rules are always added by the engine.
    pub fn default_observe() -> Self {
        PolicyBundle {
            schema_version: POLICY_SCHEMA_VERSION,
            policy_id: "builtin-default".into(),
            version: 0,
            description: Some("Observation only; no policy received yet".into()),
            mode: Mode::Observe,
            expires_at: None,
            targets: Vec::new(),
            signature: None,
            rules: Vec::new(),
        }
    }

    /// Bytes covered by the policy signature. The signature field itself is excluded.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut copy = self.clone();
        copy.signature = None;
        serde_json::to_vec(&copy).expect("policy bundle always serializes")
    }

    /// SHA-256 of the canonical JSON encoding. Identifies exactly which policy made a decision.
    pub fn sha256(&self) -> String {
        let canonical = serde_json::to_vec(self).expect("policy bundle always serializes");
        hex::encode(Sha256::digest(&canonical))
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::Schema(self.schema_version));
        }
        if !valid_ident(&self.policy_id, 128) {
            return Err(PolicyError::PolicyId);
        }
        if let Some(sig) = &self.signature {
            if !valid_ident(&sig.key_id, 128) {
                return Err(PolicyError::PolicyId);
            }
            if sig.alg != "ed25519" {
                return Err(PolicyError::Rule {
                    rule: self.policy_id.clone(),
                    msg: "signature alg must be ed25519".into(),
                });
            }
            if sig.sig.len() != 128 || !sig.sig.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(PolicyError::Rule {
                    rule: self.policy_id.clone(),
                    msg: "signature must be 128 hex characters".into(),
                });
            }
        }
        for target in &self.targets {
            if target != "*" && !valid_ident(target, 128) {
                return Err(PolicyError::Rule {
                    rule: self.policy_id.clone(),
                    msg: format!("invalid target {target:?}"),
                });
            }
        }
        let mut ids = HashSet::new();
        for rule in &self.rules {
            if !valid_ident(&rule.id, 128) {
                return Err(rule_err(
                    rule,
                    "id must be 1-128 characters of [A-Za-z0-9._-]",
                ));
            }
            if !ids.insert(rule.id.as_str()) {
                return Err(rule_err(rule, "duplicate rule id"));
            }
            validate_rule(rule)?;
        }
        Ok(())
    }
}

fn validate_rule(rule: &Rule) -> Result<(), PolicyError> {
    if rule.actions.is_empty() {
        return Err(rule_err(rule, "actions must not be empty"));
    }
    if rule.subjects.agents.is_empty() && !rule.subjects.applies_to_unknown {
        return Err(rule_err(
            rule,
            "subjects.agents is empty and applies_to_unknown is false; the rule can never match",
        ));
    }
    for a in &rule.subjects.agents {
        if a != "*" && !valid_ident(a, 128) {
            return Err(rule_err(rule, format!("invalid agent id {a:?}")));
        }
    }
    if rule.effect == Effect::Allow && rule.subjects.applies_to_unknown {
        return Err(rule_err(
            rule,
            "allow rules cannot apply to unknown attribution",
        ));
    }
    if rule.observe_only && rule.effect != Effect::Deny {
        return Err(rule_err(
            rule,
            "observe_only only makes sense on deny rules",
        ));
    }
    let any_file = rule.actions.iter().any(|k| k.is_file());
    let any_net = rule.actions.iter().any(|k| k.is_network());
    let any_proc = rule.actions.contains(&EventKind::ProcessExec);
    for (label, o) in [("objects", &rule.objects), ("except", &rule.except)] {
        if o.has_file() && !any_file {
            return Err(rule_err(
                rule,
                format!("{label}.paths given but no file.* action"),
            ));
        }
        if o.has_network() && !any_net {
            return Err(rule_err(
                rule,
                format!("{label}.hosts/cidrs/ports given but no net.* action"),
            ));
        }
        if o.has_process() && !any_proc {
            return Err(rule_err(
                rule,
                format!("{label}.executables/exe_sha256 given but no process.exec action"),
            ));
        }
        for p in o.paths.iter().chain(&o.executables) {
            crate::paths::validate_pattern(p)
                .map_err(|m| rule_err(rule, format!("{label}: {m}")))?;
        }
        for h in &o.hosts {
            let bare = h.strip_prefix("*.").unwrap_or(h);
            if bare.is_empty()
                || bare.contains('*')
                || bare.contains('/')
                || bare.contains(char::is_whitespace)
            {
                return Err(rule_err(
                    rule,
                    format!("{label}: invalid host pattern {h:?}"),
                ));
            }
        }
        for s in &o.exe_sha256 {
            if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(rule_err(
                    rule,
                    format!("{label}: exe_sha256 must be 64 hex characters"),
                ));
            }
        }
    }
    Ok(())
}
