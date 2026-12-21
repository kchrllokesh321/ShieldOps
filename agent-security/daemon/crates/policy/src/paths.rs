//! Path normalization and glob expansion, per target operating system.

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    Linux,
    Macos,
    Windows,
}

impl TargetOs {
    pub fn current() -> Self {
        match std::env::consts::OS {
            "windows" => TargetOs::Windows,
            "macos" => TargetOs::Macos,
            _ => TargetOs::Linux,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "linux" => Some(TargetOs::Linux),
            "macos" | "darwin" => Some(TargetOs::Macos),
            "windows" => Some(TargetOs::Windows),
            _ => None,
        }
    }

    /// Default file systems on Windows (NTFS) and macOS (APFS) are case-insensitive.
    pub fn case_insensitive(self) -> bool {
        matches!(self, TargetOs::Windows | TargetOs::Macos)
    }

    pub fn home_prefixes(self) -> &'static [&'static str] {
        match self {
            TargetOs::Linux => &["/home/*", "/root"],
            TargetOs::Macos => &["/Users/*", "/var/root"],
            TargetOs::Windows => &["?:/Users/*"],
        }
    }
}

pub(crate) fn validate_pattern(p: &str) -> Result<(), String> {
    let p = p.replace('\\', "/");
    let rooted =
        p.starts_with('/') || p.starts_with("~/") || p.starts_with("**/") || is_drive_pattern(&p);
    if !rooted {
        return Err(format!(
            "path pattern {p:?} must start with /, ~/, **/ or a drive letter"
        ));
    }
    if p.split('/').any(|seg| seg == "..") {
        return Err(format!("path pattern {p:?} must not contain .."));
    }
    Glob::new(&p).map_err(|e| format!("invalid glob {p:?}: {e}"))?;
    Ok(())
}

fn is_drive_pattern(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 3
        && (b[0].is_ascii_alphabetic() || b[0] == b'?' || b[0] == b'*')
        && b[1] == b':'
        && b[2] == b'/'
}

/// Expand `~/` into one pattern per home-directory prefix.
fn expand(pattern: &str, os: TargetOs) -> Vec<String> {
    let p = pattern.replace('\\', "/");
    match p.strip_prefix("~/") {
        Some(rest) => os
            .home_prefixes()
            .iter()
            .map(|h| format!("{h}/{rest}"))
            .collect(),
        None => vec![p],
    }
}

pub(crate) fn build_globset(
    patterns: &[String],
    os: TargetOs,
) -> Result<Option<GlobSet>, globset::Error> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        for expanded in expand(p, os) {
            b.add(
                GlobBuilder::new(&expanded)
                    .literal_separator(true)
                    .case_insensitive(os.case_insensitive())
                    .build()?,
            );
        }
    }
    Ok(Some(b.build()?))
}

/// Lexically normalize an observed path: unify separators and resolve `.` / `..`, so
/// `/home/a/x/../.ssh/id_rsa` cannot slip past a `~/.ssh/**` rule.
pub fn normalize(path: &str, os: TargetOs) -> String {
    let p = if os == TargetOs::Windows {
        path.replace('\\', "/")
    } else {
        path.to_string()
    };
    let (prefix, rest) = if os == TargetOs::Windows && is_drive_pattern(&p) {
        p.split_at(2)
    } else {
        ("", p.as_str())
    };
    let absolute = rest.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let joined = out.join("/");
    if absolute {
        format!("{prefix}/{joined}")
    } else {
        format!("{prefix}{joined}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_traversal() {
        assert_eq!(
            normalize("/home/a/x/../.ssh/./id_rsa", TargetOs::Linux),
            "/home/a/.ssh/id_rsa"
        );
        assert_eq!(
            normalize("/../../etc/passwd", TargetOs::Linux),
            "/etc/passwd"
        );
        assert_eq!(
            normalize(
                "C:\\Users\\bob\\..\\alice\\.aws\\credentials",
                TargetOs::Windows
            ),
            "C:/Users/alice/.aws/credentials"
        );
    }

    #[test]
    fn home_expansion_matches_every_user() {
        let set = build_globset(&["~/.ssh/**".into()], TargetOs::Linux)
            .expect("ok")
            .expect("some");
        assert!(set.is_match("/home/alice/.ssh/id_ed25519"));
        assert!(set.is_match("/root/.ssh/authorized_keys"));
        assert!(!set.is_match("/home/alice/project/.ssh_notes"));
        assert!(!set.is_match("/home/alice/nested/dir/.ssh/id_rsa"));
    }

    #[test]
    fn windows_is_case_insensitive() {
        let set = build_globset(&["~/.aws/**".into()], TargetOs::Windows)
            .expect("ok")
            .expect("some");
        assert!(set.is_match("C:/Users/Bob/.AWS/credentials"));
    }

    #[test]
    fn rejects_relative_and_traversal_patterns() {
        assert!(validate_pattern("relative/*.txt").is_err());
        assert!(validate_pattern("/etc/../root/**").is_err());
        assert!(validate_pattern("C:\\Windows\\System32\\**").is_ok());
        assert!(validate_pattern("**/.env").is_ok());
    }
}
