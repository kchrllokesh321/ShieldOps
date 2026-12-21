//! Secret and credential redaction.
//!
//! Applied by the normalizer to every event *before* it is written to the local queue,
//! evaluated for display, or uploaded. Redacted values are replaced with
//! `«redacted:<kind>:<4 hex chars of SHA-256>»` so repeated use of the same secret can be
//! correlated without the secret being recoverable.

use events::{Event, Object};
use regex::{Captures, Regex};
use sha2::{Digest, Sha256};
use std::borrow::Cow;

const MARKER_PREFIX: &str = "«redacted:";

/// Command-line flags whose *value* is always a secret.
const SECRET_FLAGS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "token",
    "api-key",
    "api_key",
    "apikey",
    "secret",
    "client-secret",
    "client_secret",
    "access-token",
    "auth-token",
    "refresh-token",
    "private-key",
    "otp",
];

/// Flags whose value is `user:password`; only the part after the colon is redacted.
const USERPASS_FLAGS: &[&str] = &["user", "u", "proxy-user"];

struct Rule {
    kind: &'static str,
    re: Regex,
    /// Capture group holding the secret. 0 = whole match.
    group: usize,
}

pub struct Redactor {
    rules: Vec<Rule>,
    entropy_token: Regex,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

fn rule(kind: &'static str, pattern: &str, group: usize) -> Rule {
    Rule {
        kind,
        // Patterns are compile-time constants covered by tests.
        re: Regex::new(pattern).unwrap_or_else(|e| panic!("bad redaction pattern {kind}: {e}")),
        group,
    }
}

impl Redactor {
    pub fn new() -> Self {
        let rules = vec![
            rule(
                "private_key",
                r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
                0,
            ),
            rule("anthropic_key", r"sk-ant-[A-Za-z0-9_\-]{20,}", 0),
            rule(
                "openai_key",
                r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}",
                0,
            ),
            rule("groq_key", r"\bgsk_[A-Za-z0-9]{20,}", 0),
            rule(
                "github_token",
                r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})",
                0,
            ),
            rule("slack_token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}", 0),
            rule("aws_access_key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", 0),
            rule("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}", 0),
            rule(
                "jwt",
                r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
                0,
            ),
            rule(
                "http_auth",
                r"(?i)(?:\bauthorization\s*[:=]\s*(?:bearer|basic|token)?|\bbearer)\s+([A-Za-z0-9._~+/=\-]{8,})",
                1,
            ),
            rule(
                "url_password",
                r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:([^/\s@]+)@",
                1,
            ),
            rule(
                "assignment",
                concat!(
                    r#"(?i)\b[A-Z0-9_\-]*(?:secret|token|passw(?:or)?d?|api[_\-]?key|"#,
                    r#"credential|private[_\-]?key|access[_\-]?key)[A-Z0-9_\-]*"#,
                    r#"\s*[=:]\s*("[^"]*"|'[^']*'|[^\s&;,]+)"#
                ),
                1,
            ),
        ];
        Redactor {
            rules,
            entropy_token: Regex::new(r"[A-Za-z0-9+/=_\-]{32,}").expect("static regex"),
        }
    }

    /// Redact secrets inside free text (paths, URLs, single arguments).
    pub fn redact_str<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let mut out: Cow<'a, str> = Cow::Borrowed(input);
        for rule in &self.rules {
            if !rule.re.is_match(&out) {
                continue;
            }
            let replaced = rule
                .re
                .replace_all(&out, |caps: &Captures<'_>| replace_group(caps, rule))
                .into_owned();
            out = Cow::Owned(replaced);
        }
        if self.entropy_token.is_match(&out) {
            let replaced = self
                .entropy_token
                .replace_all(&out, |caps: &Captures<'_>| {
                    let tok = &caps[0];
                    if looks_random(tok) {
                        marker("high_entropy", tok)
                    } else {
                        tok.to_string()
                    }
                })
                .into_owned();
            out = Cow::Owned(replaced);
        }
        out
    }

    /// Redact an argument vector, including values that follow secret-bearing flags.
    pub fn redact_argv(&self, argv: &mut [String]) {
        let mut redact_next: Option<FlagKind> = None;
        for arg in argv.iter_mut() {
            if let Some(kind) = redact_next.take() {
                if !is_marker(arg) {
                    *arg = kind.redact_value(arg);
                }
                continue;
            }
            if let Some((name, value)) = split_flag(arg) {
                match (flag_kind(name), value) {
                    (Some(kind), Some(value)) => {
                        if !is_marker(value) {
                            let prefix_len = arg.len() - value.len();
                            let redacted = kind.redact_value(value);
                            *arg = format!("{}{}", &arg[..prefix_len], redacted);
                        }
                        continue;
                    }
                    (Some(kind), None) => {
                        redact_next = Some(kind);
                        continue;
                    }
                    (None, _) => {}
                }
            }
            if let Cow::Owned(s) = self.redact_str(arg) {
                *arg = s;
            }
        }
    }

    /// Redact every free-text field of an event in place.
    pub fn redact_event(&self, event: &mut Event) {
        self.redact_argv(&mut event.actor.argv);
        redact_in_place(self, &mut event.actor.exe);
        match &mut event.object {
            Object::File { path, target_path } => {
                redact_in_place(self, path);
                if let Some(t) = target_path {
                    redact_in_place(self, t);
                }
            }
            Object::Process { exe, argv, .. } => {
                redact_in_place(self, exe);
                self.redact_argv(argv);
            }
            Object::Network { hostname, .. } => {
                if let Some(h) = hostname {
                    redact_in_place(self, h);
                }
            }
        }
    }
}

fn redact_in_place(r: &Redactor, s: &mut String) {
    if let Cow::Owned(new) = r.redact_str(s) {
        *s = new;
    }
}

fn replace_group(caps: &Captures<'_>, rule: &Rule) -> String {
    let whole = caps.get(0).expect("group 0 always exists");
    let Some(secret) = caps.get(rule.group) else {
        return whole.as_str().to_string();
    };
    if is_marker(secret.as_str()) {
        return whole.as_str().to_string();
    }
    let start = secret.start() - whole.start();
    let end = secret.end() - whole.start();
    let w = whole.as_str();
    format!(
        "{}{}{}",
        &w[..start],
        marker(rule.kind, secret.as_str()),
        &w[end..]
    )
}

fn marker(kind: &str, secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    format!("{MARKER_PREFIX}{kind}:{}»", &hex::encode(digest)[..4])
}

fn is_marker(s: &str) -> bool {
    s.trim_matches(|c| c == '"' || c == '\'')
        .starts_with(MARKER_PREFIX)
}

#[derive(Clone, Copy)]
enum FlagKind {
    Secret,
    UserPass,
}

impl FlagKind {
    fn redact_value(self, value: &str) -> String {
        match self {
            FlagKind::Secret => marker("flag_value", value),
            FlagKind::UserPass => match value.split_once(':') {
                Some((user, pass)) if !pass.is_empty() => {
                    format!("{user}:{}", marker("flag_value", pass))
                }
                _ => value.to_string(),
            },
        }
    }
}

/// `--name=value` → (name, Some(value)); `--name` / `-n` → (name, None).
fn split_flag(arg: &str) -> Option<(&str, Option<&str>)> {
    let body = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    if body.is_empty() {
        return None;
    }
    match body.split_once('=') {
        Some((name, value)) => Some((name, Some(value))),
        None => Some((body, None)),
    }
}

fn flag_kind(name: &str) -> Option<FlagKind> {
    let lower = name.to_ascii_lowercase();
    if SECRET_FLAGS.contains(&lower.as_str()) {
        Some(FlagKind::Secret)
    } else if USERPASS_FLAGS.contains(&lower.as_str()) {
        Some(FlagKind::UserPass)
    } else {
        None
    }
}

/// Heuristic for API keys and tokens that match no known format.
fn looks_random(tok: &str) -> bool {
    if tok.starts_with(MARKER_PREFIX) || tok.matches('/').count() >= 2 {
        return false;
    }
    let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    has_upper && has_lower && has_digit && shannon_entropy(tok) >= 4.0
}

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    // Synthetic values shaped like real credentials. None of them are live keys.
    const GROQ: &str = "gsk_Fake0Example1Key2Value3Abc4Def5Ghi6Jkl7";
    const OPENAI: &str = "sk-proj-FakeExampleKey0123456789abcdef";
    const ANTHROPIC: &str = "sk-ant-api03-FakeExampleKey0123456789";
    const GITHUB: &str = "ghp_FakeExample0123456789abcdefABCDEF12";
    const AWS: &str = "AKIAFAKEEXAMPLE12345";
    const NVD_UUID: &str = "11111111-2222-4333-8444-555555555555";

    fn r() -> Redactor {
        Redactor::new()
    }

    #[test]
    fn known_formats_are_redacted() {
        for (secret, kind) in [
            (GROQ, "groq_key"),
            (OPENAI, "openai_key"),
            (ANTHROPIC, "anthropic_key"),
            (GITHUB, "github_token"),
            (AWS, "aws_access_key"),
        ] {
            let out = r()
                .redact_str(&format!("prefix {secret} suffix"))
                .into_owned();
            assert!(!out.contains(secret), "{kind} leaked: {out}");
            assert!(out.contains(&format!("«redacted:{kind}:")), "{kind}: {out}");
            assert!(out.starts_with("prefix ") && out.ends_with(" suffix"));
        }
    }

    #[test]
    fn dockerfile_style_env_assignments_are_redacted() {
        let line = format!("ENV GROQ_API_KEY=\"{GROQ}\" NVD_API_KEY={NVD_UUID}");
        let out = r().redact_str(&line).into_owned();
        assert!(!out.contains(GROQ), "{out}");
        assert!(!out.contains(NVD_UUID), "{out}");
        assert!(out.starts_with("ENV GROQ_API_KEY="));
    }

    #[test]
    fn gitignore_style_colon_assignment_is_redacted() {
        let out = r()
            .redact_str(&format!("groq-api-key:{GROQ}."))
            .into_owned();
        assert!(!out.contains(GROQ), "{out}");
    }

    #[test]
    fn bearer_header_and_url_password() {
        let out = r()
            .redact_str("curl -H 'Authorization: Bearer abcdefgh12345678' https://bob:hunter2pass@example.com/x")
            .into_owned();
        assert!(!out.contains("abcdefgh12345678"), "{out}");
        assert!(!out.contains("hunter2pass"), "{out}");
        assert!(out.contains("https://bob:«redacted:url_password:"), "{out}");
    }

    #[test]
    fn private_key_block() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----";
        let out = r().redact_str(pem).into_owned();
        assert!(!out.contains("b3BlbnNzaC1rZXk"), "{out}");
    }

    #[test]
    fn argv_flags() {
        let mut argv: Vec<String> = [
            "mysql",
            "--password",
            "s3cr3t-value",
            "--token=abc.def",
            "-u",
            "admin:pw123",
            "--verbose",
            "plain.txt",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        r().redact_argv(&mut argv);
        let joined = argv.join(" ");
        assert!(!joined.contains("s3cr3t-value"), "{joined}");
        assert!(!joined.contains("abc.def"), "{joined}");
        assert!(!joined.contains("pw123"), "{joined}");
        assert!(joined.contains("admin:«redacted:flag_value:"), "{joined}");
        assert_eq!(argv[0], "mysql");
        assert_eq!(argv[6], "--verbose");
        assert_eq!(argv[7], "plain.txt");
    }

    #[test]
    fn ordinary_text_is_untouched() {
        for s in [
            "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            "git commit -m 'Add redaction for tokens'",
            "/home/alice/Projects/ShieldOps2026/agent-security/daemon/target/debug/build",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "author=alice",
            "basic configuration for the token generator",
        ] {
            assert_eq!(r().redact_str(s), s);
        }
    }

    #[test]
    fn high_entropy_fallback() {
        let token = "Zq8Lr2Vx7Nw4Kp1Ys6Ht3Bm9Cd5Fg0Jh2Qa";
        let out = r()
            .redact_str(&format!("--header X-Custom {token}"))
            .into_owned();
        assert!(!out.contains(token), "{out}");
    }

    #[test]
    fn same_secret_same_marker() {
        let a = r().redact_str(GROQ).into_owned();
        let b = r().redact_str(GROQ).into_owned();
        assert_eq!(a, b);
    }

    proptest! {
        #[test]
        fn never_panics(s in ".{0,300}") {
            let _ = r().redact_str(&s);
            let mut argv: Vec<String> = s.split(' ').map(String::from).collect();
            r().redact_argv(&mut argv);
        }

        #[test]
        fn idempotent(s in ".{0,200}") {
            let once = r().redact_str(&s).into_owned();
            let twice = r().redact_str(&once).into_owned();
            prop_assert_eq!(once, twice);
        }

        #[test]
        fn embedded_groq_key_never_survives(pre in "[a-z ]{0,20}", body in "[A-Za-z0-9]{24,40}", post in "[a-z ]{0,20}") {
            let secret = format!("gsk_{body}");
            let out = r().redact_str(&format!("{pre} {secret} {post}")).into_owned();
            prop_assert!(!out.contains(&secret));
        }
    }
}
