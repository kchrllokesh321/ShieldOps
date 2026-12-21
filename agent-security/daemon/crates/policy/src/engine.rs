//! Compiled rules and the evaluation algorithm.
//!
//! Evaluation is a pure function of (compiled policy, event, attribution): no I/O, no clock,
//! no randomness, no model inference. The same inputs always give the same [`Decision`].

use crate::builtin;
use crate::bundle::{
    BUILTIN_PREFIX, Effect, MinConfidence, Mode, Objects, PolicyBundle, PolicyError, PortRange,
    Rule,
};
use crate::paths::{TargetOs, build_globset, normalize};
use events::{Attribution, Confidence, Event, Object, Severity};
use globset::GlobSet;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// No rule matched, or an `allow` rule matched.
    Allowed,
    Audited,
    Alerted,
    /// A `deny` rule matched but was not enforced (observation mode or `observe_only`).
    WouldDeny,
    /// A `deny` rule matched and the platform hook must block the operation.
    Denied,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Allowed => "allowed",
            Outcome::Audited => "audited",
            Outcome::Alerted => "alerted",
            Outcome::WouldDeny => "would_deny",
            Outcome::Denied => "denied",
        }
    }
}

/// What a synchronous OS hook returns to the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub event_id: String,
    pub outcome: Outcome,
    pub verdict: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effect: Option<Effect>,
    pub severity: Severity,
    pub mode: Mode,
    pub policy_id: String,
    pub policy_version: u64,
    pub policy_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub confidence: Confidence,
    pub reason: String,
}

impl Decision {
    /// Whether the decision is worth persisting. Unattributed, unmatched activity is not
    /// recorded, which keeps collection scoped to AI agents and protected resources.
    pub fn should_record(&self) -> bool {
        self.outcome != Outcome::Allowed
            || self.rule_id.is_some()
            || self.confidence.is_attributed()
    }
}

struct CompiledObjects {
    paths: Option<GlobSet>,
    hosts: Vec<HostPattern>,
    cidrs: Vec<IpNet>,
    ports: Vec<PortRange>,
    executables: Option<GlobSet>,
    exe_sha256: Vec<String>,
    empty: bool,
}

enum HostPattern {
    Exact(String),
    Subdomain(String),
}

struct CompiledRule {
    rule: Rule,
    builtin: bool,
    objects: CompiledObjects,
    except: CompiledObjects,
}

pub struct Engine {
    policy_id: String,
    version: u64,
    sha256: String,
    mode: Mode,
    os: TargetOs,
    rules: Vec<CompiledRule>,
}

impl Engine {
    pub fn new(bundle: &PolicyBundle, os: TargetOs) -> Result<Self, PolicyError> {
        bundle.validate()?;
        let mut rules = Vec::with_capacity(bundle.rules.len() + 2);
        for r in builtin::rules(os) {
            rules.push(compile(r, true, os)?);
        }
        for r in &bundle.rules {
            rules.push(compile(r.clone(), false, os)?);
        }
        Ok(Engine {
            policy_id: bundle.policy_id.clone(),
            version: bundle.version,
            sha256: bundle.sha256(),
            mode: bundle.mode,
            os,
            rules,
        })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn rule_count(&self) -> usize {
        self.rules.iter().filter(|r| !r.builtin).count()
    }

    pub fn builtin_rule_ids(&self) -> Vec<&str> {
        self.rules
            .iter()
            .filter(|r| r.builtin)
            .map(|r| r.rule.id.as_str())
            .collect()
    }

    /// Evaluate one event.
    ///
    /// Precedence: built-in deny → deny → allow → alert → audit → default allow. Within one
    /// level the first rule in bundle order wins. `allow` never overrides `deny`.
    ///
    /// Rules never apply to processes whose full ancestry was observed and contains no agent
    /// (`none`). Processes whose attribution is `unknown` are handled conservatively: they
    /// never receive `allow` exceptions, `applies_to_unknown` rules apply to them, and when a
    /// `deny` rule would have matched had the process been an agent, the outcome is at least
    /// `alerted` so the activity is reviewed.
    pub fn evaluate(&self, event: &Event, attribution: &Attribution) -> Decision {
        let unknown = attribution.confidence == Confidence::Unknown;
        let mut best: Option<(u8, &CompiledRule)> = None;
        let mut shadow_deny: Option<&CompiledRule> = None;

        for cr in &self.rules {
            if !cr.rule.actions.contains(&event.kind) || !self.object_matches(cr, event) {
                continue;
            }
            if !subject_matches(&cr.rule, attribution) {
                if unknown && cr.rule.effect == Effect::Deny && shadow_deny.is_none() {
                    shadow_deny = Some(cr);
                }
                continue;
            }
            let rank = rank(cr);
            if best.is_none_or(|(r, _)| rank < r) {
                best = Some((rank, cr));
            }
        }

        let mut d = self.base_decision(event, attribution);
        match best.map(|(_, cr)| cr) {
            Some(cr) if cr.rule.effect == Effect::Deny => {
                let enforce = self.mode == Mode::Enforce && !cr.rule.observe_only;
                d.outcome = if enforce {
                    Outcome::Denied
                } else {
                    Outcome::WouldDeny
                };
                d.verdict = if enforce {
                    Verdict::Deny
                } else {
                    Verdict::Allow
                };
                self.apply_rule(&mut d, cr);
                d.reason = if enforce {
                    format!("denied by rule {}", cr.rule.id)
                } else if cr.rule.observe_only {
                    format!("rule {} is observe_only; would deny", cr.rule.id)
                } else {
                    format!("observation mode; rule {} would deny", cr.rule.id)
                };
            }
            Some(cr) => {
                d.outcome = match cr.rule.effect {
                    Effect::Allow => Outcome::Allowed,
                    Effect::Alert => Outcome::Alerted,
                    _ => Outcome::Audited,
                };
                self.apply_rule(&mut d, cr);
                d.reason = format!("{} by rule {}", cr.rule.effect.as_str(), cr.rule.id);
            }
            None => {
                d.reason = "no rule matched".into();
            }
        }

        if let Some(shadow) = shadow_deny
            && matches!(d.outcome, Outcome::Allowed | Outcome::Audited)
        {
            d.outcome = Outcome::Alerted;
            d.rule_id = Some(shadow.rule.id.clone());
            d.effect = Some(Effect::Alert);
            d.severity = shadow.rule.severity.max(Severity::Medium);
            d.reason = format!(
                "{} attribution matched deny rule {} for agents; not enforced, flagged for review",
                attribution.confidence, shadow.rule.id
            );
        }
        d
    }

    fn base_decision(&self, event: &Event, attribution: &Attribution) -> Decision {
        Decision {
            event_id: event.id.to_string(),
            outcome: Outcome::Allowed,
            verdict: Verdict::Allow,
            rule_id: None,
            effect: None,
            severity: Severity::Low,
            mode: self.mode,
            policy_id: self.policy_id.clone(),
            policy_version: self.version,
            policy_sha256: self.sha256.clone(),
            agent_id: attribution.agent_id.clone(),
            confidence: attribution.confidence,
            reason: String::new(),
        }
    }

    fn apply_rule(&self, d: &mut Decision, cr: &CompiledRule) {
        d.rule_id = Some(cr.rule.id.clone());
        d.effect = Some(cr.rule.effect);
        d.severity = cr.rule.severity;
    }

    fn object_matches(&self, cr: &CompiledRule, event: &Event) -> bool {
        self.objects_match(&cr.objects, event, true)
            && !self.objects_match(&cr.except, event, false)
    }

    /// `when_empty` is what an empty object set means: "any object" for `objects`,
    /// "no exception" for `except`.
    fn objects_match(&self, o: &CompiledObjects, event: &Event, when_empty: bool) -> bool {
        if o.empty {
            return when_empty;
        }
        match &event.object {
            Object::File { path, target_path } => match &o.paths {
                None => when_empty,
                Some(set) => {
                    set.is_match(normalize(path, self.os))
                        || target_path
                            .as_deref()
                            .is_some_and(|t| set.is_match(normalize(t, self.os)))
                }
            },
            Object::Network {
                ip, port, hostname, ..
            } => {
                let has_dest = !o.hosts.is_empty() || !o.cidrs.is_empty();
                if !has_dest && o.ports.is_empty() {
                    return when_empty;
                }
                let dest_ok = !has_dest
                    || hostname
                        .as_deref()
                        .is_some_and(|h| o.hosts.iter().any(|p| p.matches(h)))
                    || ip.is_some_and(|ip| o.cidrs.iter().any(|c| c.contains(&ip)));
                let port_ok = o.ports.is_empty() || o.ports.iter().any(|r| r.contains(*port));
                dest_ok && port_ok
            }
            Object::Process {
                exe, exe_sha256, ..
            } => {
                if o.executables.is_none() && o.exe_sha256.is_empty() {
                    return when_empty;
                }
                o.executables
                    .as_ref()
                    .is_some_and(|s| s.is_match(normalize(exe, self.os)))
                    || exe_sha256
                        .as_deref()
                        .is_some_and(|h| o.exe_sha256.iter().any(|k| k.eq_ignore_ascii_case(h)))
            }
        }
    }
}

fn rank(cr: &CompiledRule) -> u8 {
    match (cr.builtin, cr.rule.effect) {
        (true, _) => 0,
        (false, Effect::Deny) => 1,
        (false, Effect::Allow) => 2,
        (false, Effect::Alert) => 3,
        (false, Effect::Audit) => 4,
    }
}

fn subject_matches(rule: &Rule, a: &Attribution) -> bool {
    match a.confidence {
        Confidence::NoAgent => return false,
        Confidence::Unknown => return rule.subjects.applies_to_unknown,
        Confidence::Likely | Confidence::Confirmed => {}
    }
    let confident = match rule.subjects.min_confidence {
        MinConfidence::Likely => true,
        MinConfidence::Confirmed => a.confidence == Confidence::Confirmed,
    };
    confident
        && a.agent_id
            .as_deref()
            .is_some_and(|id| rule.subjects.agents.iter().any(|s| s == "*" || s == id))
}

impl HostPattern {
    fn parse(p: &str) -> Self {
        let p = p.trim_end_matches('.').to_ascii_lowercase();
        match p.strip_prefix("*.") {
            Some(base) => HostPattern::Subdomain(format!(".{base}")),
            None => HostPattern::Exact(p),
        }
    }

    fn matches(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        match self {
            HostPattern::Exact(e) => h == *e,
            HostPattern::Subdomain(suffix) => h.ends_with(suffix.as_str()),
        }
    }
}

fn compile(rule: Rule, is_builtin: bool, os: TargetOs) -> Result<CompiledRule, PolicyError> {
    if !is_builtin && rule.id.starts_with(BUILTIN_PREFIX) {
        return Err(PolicyError::Rule {
            rule: rule.id,
            msg: format!("ids starting with {BUILTIN_PREFIX:?} are reserved"),
        });
    }
    let objects = compile_objects(&rule, &rule.objects, os)?;
    let except = compile_objects(&rule, &rule.except, os)?;
    Ok(CompiledRule {
        rule,
        builtin: is_builtin,
        objects,
        except,
    })
}

fn compile_objects(rule: &Rule, o: &Objects, os: TargetOs) -> Result<CompiledObjects, PolicyError> {
    let glob_err = |e: globset::Error| PolicyError::Rule {
        rule: rule.id.clone(),
        msg: e.to_string(),
    };
    Ok(CompiledObjects {
        paths: build_globset(&o.paths, os).map_err(glob_err)?,
        hosts: o.hosts.iter().map(|h| HostPattern::parse(h)).collect(),
        cidrs: o.cidrs.clone(),
        ports: o.ports.clone(),
        executables: build_globset(&o.executables, os).map_err(glob_err)?,
        exe_sha256: o.exe_sha256.clone(),
        empty: o.is_empty(),
    })
}
