//! Signed release bundles and rollback.
//!
//! An update is accepted only when the manifest signature verifies against the
//! pinned release key, the payload hash matches, and the version is newer than
//! the installed version. A failed self-check restores the previous binary.

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    version: u64,
    binary: String,
    sha256: String,
    created_at: String,
}

pub fn init_key(trust_dir: &Path) -> Result<ExitCode> {
    fs::create_dir_all(trust_dir)?;
    if trust_dir.join("release.pub").exists() {
        bail!("release key already exists in {}", trust_dir.display());
    }
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let key = SigningKey::from_bytes(&secret);
    write_mode(
        &trust_dir.join("release.key"),
        &format!("{}\n", hex::encode(key.to_bytes())),
        0o600,
    )?;
    write_mode(
        &trust_dir.join("release.pub"),
        &format!("{}\n", hex::encode(key.verifying_key().to_bytes())),
        0o644,
    )?;
    println!("release key initialized in {}", trust_dir.display());
    Ok(ExitCode::SUCCESS)
}

pub fn pack(binary: &Path, version: u64, out: &Path, trust_dir: &Path) -> Result<ExitCode> {
    let key = load_signing_key(&trust_dir.join("release.key"))?;
    fs::create_dir_all(out)?;
    let name = binary
        .file_name()
        .and_then(|n| n.to_str())
        .context("binary name")?;
    let dest = out.join(name);
    fs::copy(binary, &dest).with_context(|| format!("copying {}", binary.display()))?;
    let manifest = Manifest {
        version,
        binary: name.to_string(),
        sha256: file_sha256(&dest)?,
        created_at: jiff::Timestamp::now().to_string(),
    };
    let bytes = serde_json::to_vec(&manifest)?;
    fs::write(out.join("manifest.json"), &bytes)?;
    let sig = key.sign(&bytes);
    fs::write(
        out.join("manifest.sig"),
        format!("{}\n", hex::encode(sig.to_bytes())),
    )?;
    println!("packed version {version} in {}", out.display());
    Ok(ExitCode::SUCCESS)
}

pub fn verify(package: &Path, trust_dir: &Path) -> Result<ExitCode> {
    let manifest = verify_package(package, trust_dir)?;
    println!(
        "package OK: version {} sha256 {}",
        manifest.version, manifest.sha256
    );
    Ok(ExitCode::SUCCESS)
}

pub fn apply(
    package: &Path,
    install_dir: &Path,
    trust_dir: &Path,
    db: Option<&Path>,
    recover: bool,
) -> Result<ExitCode> {
    let manifest = match verify_package(package, trust_dir) {
        Ok(manifest) => manifest,
        Err(err) => {
            audit(db, "update.rejected", &err.to_string())?;
            return Err(err);
        }
    };
    let installed = read_version(install_dir);
    if manifest.version <= installed {
        let reason = format!(
            "version {} is not newer than installed version {installed}",
            manifest.version
        );
        if !recover {
            audit(db, "update.rejected", &reason)?;
            bail!("{reason}");
        }
        require_admin()?;
        audit(db, "update.recovery", &reason)?;
    }
    fs::create_dir_all(install_dir)?;
    protect_install_dir(install_dir)?;
    let target = install_dir.join(&manifest.binary);
    let previous = install_dir.join(format!("{}.prev", manifest.binary));
    let staged = install_dir.join(format!("{}.new", manifest.binary));
    fs::copy(package.join(&manifest.binary), &staged)?;
    if target.exists() {
        fs::copy(&target, &previous)?;
    }
    fs::rename(&staged, &target).or_else(|_| {
        fs::copy(&staged, &target)?;
        fs::remove_file(&staged)
    })?;
    protect_binary(&target)?;
    if let Err(err) = self_check(&target) {
        if previous.exists() {
            fs::copy(&previous, &target)?;
            protect_binary(&target)?;
        } else {
            let _ = fs::remove_file(&target);
        }
        audit(db, "update.rollback", &err.to_string())?;
        bail!("update failed self-check and the previous binary was restored: {err:#}");
    }
    fs::write(
        install_dir.join("installed.version"),
        format!("{}\n", manifest.version),
    )?;
    fs::copy(
        package.join("manifest.json"),
        install_dir.join("release.manifest.json"),
    )?;
    fs::copy(
        package.join("manifest.sig"),
        install_dir.join("release.manifest.sig"),
    )?;
    audit(
        db,
        "update.applied",
        &format!("version {}", manifest.version),
    )?;
    println!("installed version {}", manifest.version);
    Ok(ExitCode::SUCCESS)
}

/// A debug binary with no release manifest can start. An installed binary must
/// match the signed manifest beside it.
pub fn refuse_tampered_binary(trust_dir: &Path) -> Result<()> {
    let exe = std::env::current_exe()?;
    let Some(dir) = exe.parent() else {
        return Ok(());
    };
    let manifest_path = dir.join("release.manifest.json");
    if !manifest_path.is_file() {
        return Ok(());
    }
    install_dir_protected(dir)?;
    let sig_path = dir.join("release.manifest.sig");
    if !sig_path.is_file() {
        bail!("installed release manifest is unsigned");
    }
    let bytes = fs::read(&manifest_path)?;
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    let key = verifying_key(&read_trim(&trust_dir.join("release.pub"))?)?;
    let sig = signature_from_hex(&read_trim(&sig_path)?)?;
    key.verify(&bytes, &sig).map_err(|_| {
        anyhow::anyhow!("installed release signature does not match the pinned release key")
    })?;
    let digest = file_sha256(&exe)?;
    if digest != manifest.sha256 {
        bail!("installed binary does not match the signed release manifest");
    }
    Ok(())
}

pub fn install_dir_protected(install_dir: &Path) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    crate::integrity::refuse_temp_path(install_dir, "install directory")?;
    if !install_dir.is_dir() {
        bail!("install directory {} does not exist", install_dir.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(install_dir)?;
        if meta.uid() != 0 {
            bail!(
                "install directory {} is not owned by root",
                install_dir.display()
            );
        }
        if meta.mode() & 0o022 != 0 {
            bail!(
                "install directory {} is writable by group or others",
                install_dir.display()
            );
        }
    }
    #[cfg(windows)]
    {
        platform_windows::admin_path_ok(install_dir).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    Ok(())
}

fn verify_package(package: &Path, trust_dir: &Path) -> Result<Manifest> {
    let manifest_path = package.join("manifest.json");
    let sig_path = package.join("manifest.sig");
    if !manifest_path.is_file() || !sig_path.is_file() {
        bail!("package is unsigned");
    }
    let bytes = fs::read(&manifest_path)?;
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    let key = verifying_key(&read_trim(&trust_dir.join("release.pub"))?)?;
    let sig = signature_from_hex(&read_trim(&sig_path)?)?;
    key.verify(&bytes, &sig)
        .map_err(|_| anyhow::anyhow!("package signature does not match the pinned release key"))?;
    let binary = package.join(&manifest.binary);
    let digest = file_sha256(&binary)?;
    if digest != manifest.sha256 {
        bail!("package payload hash does not match the signed manifest");
    }
    Ok(manifest)
}

fn self_check(binary: &Path) -> Result<()> {
    let output = Command::new(binary)
        .arg("--version")
        .output()
        .with_context(|| format!("running {}", binary.display()))?;
    if !output.status.success() {
        bail!("updated binary failed --version");
    }
    Ok(())
}

fn read_version(install_dir: &Path) -> u64 {
    fs::read_to_string(install_dir.join("installed.version"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

fn require_admin() -> Result<()> {
    #[cfg(unix)]
    {
        if current_uid() != 0 {
            bail!("downgrade recovery needs root");
        }
    }
    #[cfg(windows)]
    {
        if !platform_windows::probe().elevated {
            bail!("downgrade recovery needs an elevated administrator token");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn current_uid() -> u32 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|uid| uid.parse().ok())
            })
        })
        .unwrap_or(u32::MAX)
}

fn audit(db: Option<&Path>, kind: &str, reason: &str) -> Result<()> {
    let Some(db) = db else {
        return Ok(());
    };
    if let Some(parent) = db.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut queue = queue::Queue::open(db, queue::QueueConfig::default())?;
    queue.audit(kind, &serde_json::json!({ "reason": reason }).to_string())?;
    Ok(())
}

fn protect_install_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        if current_uid() == 0 {
            let status = Command::new("chown").args(["0:0"]).arg(path).status()?;
            if !status.success() {
                bail!("cannot set install directory owner");
            }
        }
    }
    #[cfg(windows)]
    {
        if platform_windows::probe().elevated {
            platform_windows::protect_admin_path(path).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }
    Ok(())
}

fn protect_binary(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        if current_uid() == 0 {
            let _ = Command::new("chown").args(["0:0"]).arg(path).status()?;
        }
    }
    #[cfg(windows)]
    {
        if platform_windows::probe().elevated {
            platform_windows::protect_admin_path(path).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }
    let _ = path;
    Ok(())
}

fn file_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let bytes = hex::decode(read_trim(path)?)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("release private key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&array))
}

fn verifying_key(hex_key: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(hex_key.trim())?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("release public key must be 32 bytes"))?;
    Ok(VerifyingKey::from_bytes(&array)?)
}

fn signature_from_hex(text: &str) -> Result<Signature> {
    let bytes = hex::decode(text.trim())?;
    let array: [u8; 64] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature must be 64 bytes"))?;
    Ok(Signature::from_bytes(&array))
}

fn read_trim(path: &Path) -> Result<String> {
    Ok(fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))?
        .trim()
        .to_string())
}

fn write_mode(path: &Path, contents: &str, mode: u32) -> Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(())
}

pub fn default_install_dir() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\Program Files\ShieldOps\Agent")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/usr/lib/shieldops-agent")
    }
}
