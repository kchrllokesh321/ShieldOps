//! Path helpers shared by the Windows collector and by tests on any host.

/// Markers that decide whether a file operation is collected. A path that
/// contains none of these strings is dropped. The list is incomplete on purpose.
pub const WATCHED_MARKERS: &[&str] = &[
    ".ssh",
    ".aws",
    ".env",
    ".gnupg",
    ".kube",
    ".docker",
    ".netrc",
    "git-credentials",
    "gcloud",
    ".azure",
    ".bashrc",
    ".zshrc",
    ".profile",
    "autostart",
    "shieldops-agent",
    "LaunchAgents",
];

/// Case-insensitive watched-path check. Both `\` and `/` are accepted.
pub fn path_is_watched(path: &str) -> bool {
    let folded = path.replace('\\', "/").to_ascii_lowercase();
    WATCHED_MARKERS
        .iter()
        .any(|marker| folded.contains(&marker.to_ascii_lowercase()))
}

/// Strip the `\\?\` prefix and convert separators to `\`.
pub fn display_path(path: &str) -> String {
    let trimmed = path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix(r"\??\"))
        .unwrap_or(path);
    trimmed.replace('/', "\\")
}

/// Turn an NT device path into a DOS path when `volumes` maps a device prefix
/// such as `\Device\HarddiskVolume3` to a drive such as `C:`.
pub fn nt_to_dos(path: &str, volumes: &[(String, String)]) -> String {
    let path = display_path(path);
    if path.len() >= 2 && path.as_bytes()[1] == b':' {
        return path;
    }
    let mut best: Option<(&str, &str)> = None;
    for (device, drive) in volumes {
        if path.len() >= device.len()
            && path[..device.len()].eq_ignore_ascii_case(device)
            && (path.len() == device.len() || path.as_bytes()[device.len()] == b'\\')
            && best.is_none_or(|(current, _)| device.len() > current.len())
        {
            best = Some((device.as_str(), drive.as_str()));
        }
    }
    match best {
        Some((device, drive)) => format!("{drive}{}", &path[device.len()..]),
        None => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watched_markers_are_case_insensitive() {
        assert!(path_is_watched(r"C:\Users\Ada\.SSH\id_ed25519"));
        assert!(path_is_watched("C:/Users/Ada/.aws/credentials"));
        assert!(!path_is_watched(r"C:\Users\Ada\notes.txt"));
    }

    #[test]
    fn nt_paths_become_drive_paths() {
        let volumes = vec![(r"\Device\HarddiskVolume3".to_string(), "C:".to_string())];
        assert_eq!(
            nt_to_dos(r"\Device\HarddiskVolume3\Users\Ada\.ssh\id_rsa", &volumes),
            r"C:\Users\Ada\.ssh\id_rsa"
        );
        assert_eq!(nt_to_dos(r"\\?\C:\Temp\a.txt", &volumes), r"C:\Temp\a.txt");
    }
}
