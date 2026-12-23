//! Self-protection rules compiled into every engine. They cannot be removed, renamed or
//! overridden by an `allow` rule, because `deny` always outranks `allow` and these rules are
//! evaluated first.

use crate::bundle::{BUILTIN_PREFIX, Effect, MinConfidence, Objects, Rule, Subjects};
use crate::paths::TargetOs;
use events::{EventKind, Severity};

/// Locations owned by the daemon on each OS. Kept in one place so packaging and the daemon
/// agree on them.
pub fn protected_paths(os: TargetOs) -> (Vec<String>, Vec<String>) {
    let s = |v: &[&str]| v.iter().map(|p| p.to_string()).collect::<Vec<_>>();
    match os {
        TargetOs::Linux => (
            s(&[
                "/etc/shieldops-agent/**",
                "/var/lib/shieldops-agent/**",
                "/usr/bin/shieldops-agent*",
                "/usr/sbin/shieldops-agent*",
                "/usr/lib/shieldops-agent/**",
                "/usr/lib/systemd/system/shieldops-agent*",
                "/etc/systemd/system/shieldops-agent*",
                "/etc/systemd/system/shieldops-agent*/**",
            ]),
            s(&["/var/lib/shieldops-agent/identity/**"]),
        ),
        TargetOs::Macos => (
            s(&[
                "/Library/Application Support/ShieldOps/Agent/**",
                "/Library/LaunchDaemons/com.shieldops.agentd.plist",
                "/Applications/ShieldOps Agent.app/**",
            ]),
            s(&["/Library/Application Support/ShieldOps/Agent/identity/**"]),
        ),
        TargetOs::Windows => (
            s(&[
                "?:/ProgramData/ShieldOps/Agent/**",
                "?:/Program Files/ShieldOps/Agent/**",
            ]),
            s(&["?:/ProgramData/ShieldOps/Agent/identity/**"]),
        ),
    }
}

pub fn rules(os: TargetOs) -> Vec<Rule> {
    let (state, identity) = protected_paths(os);
    let any_agent = || Subjects {
        agents: vec!["*".into()],
        min_confidence: MinConfidence::Likely,
        applies_to_unknown: false,
    };
    vec![
        Rule {
            id: format!("{BUILTIN_PREFIX}protect-daemon-files"),
            description: Some(
                "AI agents may not modify the security daemon, its policy or its database".into(),
            ),
            subjects: any_agent(),
            actions: vec![
                EventKind::FileWrite,
                EventKind::FileCreate,
                EventKind::FileRename,
                EventKind::FileDelete,
            ],
            objects: Objects {
                paths: state,
                ..Default::default()
            },
            except: Objects::default(),
            effect: Effect::Deny,
            severity: Severity::Critical,
            observe_only: false,
        },
        Rule {
            id: format!("{BUILTIN_PREFIX}protect-device-identity"),
            description: Some("AI agents may not read the device private key".into()),
            subjects: any_agent(),
            actions: vec![EventKind::FileRead],
            objects: Objects {
                paths: identity,
                ..Default::default()
            },
            except: Objects::default(),
            effect: Effect::Deny,
            severity: Severity::Critical,
            observe_only: false,
        },
    ]
}
