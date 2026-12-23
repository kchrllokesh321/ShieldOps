//! Signed policy, device identity, and signed audit heads.
//!
//! Live monitoring and `policy install` accept a bundle only when its Ed25519
//! signature verifies against the pinned policy key, the bundle has not expired,
//! it targets this device, and its version is not older than the last accepted
//! signed version. Offline `policy validate` and `policy evaluate` still parse
//! drafts and do not require a signature.

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use jiff::{Span, Timestamp};
use policy::PolicyBundle;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const PUBLIC_FILES: &[&str] = &[
    "root.pub",
    "policy.pub",
    "policy.key-id",
    "delegation.json",
    "revocation.json",
    "device.id",
    "device.pub",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Delegation {
    key_id: String,
    public_key: String,
    alg: String,
    sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RevocationList {
    issued_at: String,
    revoked: Vec<String>,
    sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainHead {
    pub device_id: String,
    pub records: u64,
    pub head: String,
    pub signed_at: String,
    pub public_key: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TrustStatus {
    trusted: bool,
    reason: String,
    key_id: Option<String>,
    version: Option<u64>,
}

pub fn init(trust_dir: &Path) -> Result<ExitCode> {
    if trust_dir.join("root.pub").exists() {
        bail!(
            "trust directory {} is already initialized",
            trust_dir.display()
        );
    }
    fs::create_dir_all(trust_dir)?;
    protect_trust_dir(trust_dir)?;

    let root = generate_key();
    let policy_key = generate_key();
    let device = generate_key();
    let key_id = key_id(&policy_key.verifying_key());
    let device_id = format!("dev-{}", random_hex(16));

    write_secret(trust_dir, "root.key", &hex::encode(root.to_bytes()))?;
    write_public(
        trust_dir,
        "root.pub",
        &hex::encode(root.verifying_key().to_bytes()),
    )?;
    write_secret(trust_dir, "policy.key", &hex::encode(policy_key.to_bytes()))?;
    write_public(
        trust_dir,
        "policy.pub",
        &hex::encode(policy_key.verifying_key().to_bytes()),
    )?;
    write_public(trust_dir, "policy.key-id", &key_id)?;
    write_device_key(trust_dir, &device.to_bytes())?;
    write_public(
        trust_dir,
        "device.pub",
        &hex::encode(device.verifying_key().to_bytes()),
    )?;
    write_public(trust_dir, "device.id", &device_id)?;
    write_delegation(trust_dir, &root, &key_id, &policy_key.verifying_key())?;
    write_revocation(trust_dir, &root, &[])?;
    write_trust_status(
        trust_dir,
        &TrustStatus {
            trusted: true,
            reason: "trust initialized".into(),
            key_id: Some(key_id.clone()),
            version: None,
        },
    )?;
    println!("trust initialized in {}", trust_dir.display());
    println!("device id     {device_id}");
    println!("policy key    {key_id}");
    println!("root private key is root.key; move it offline before production use");
    Ok(ExitCode::SUCCESS)
}

pub fn sign_policy(
    policy_path: &Path,
    trust_dir: &Path,
    expires_at: Option<&str>,
    target: Option<&str>,
) -> Result<ExitCode> {
    let text = fs::read_to_string(policy_path)
        .with_context(|| format!("reading {}", policy_path.display()))?;
    let mut bundle = PolicyBundle::parse(&text)?;
    if bundle.expires_at.is_none() {
        bundle.expires_at = Some(match expires_at {
            Some(value) => value.to_string(),
            None => Timestamp::now()
                .checked_add(Span::new().hours(24 * 365))
                .context("expiry")?
                .to_string(),
        });
    } else if let Some(value) = expires_at {
        bundle.expires_at = Some(value.to_string());
    }
    if let Some(target) = target {
        bundle.targets = vec![target.to_string()];
    } else if bundle.targets.is_empty() {
        bundle.targets = vec!["*".into()];
    }
    let key = load_signing_key(&trust_dir.join("policy.key"))?;
    let key_id = read_trim(&trust_dir.join("policy.key-id"))?;
    let sig = key.sign(&bundle.signing_bytes());
    bundle.signature = Some(policy::PolicySignature {
        key_id,
        alg: "ed25519".into(),
        sig: hex::encode(sig.to_bytes()),
    });
    bundle.validate()?;
    let yaml = serde_norway::to_string(&bundle)?;
    fs::write(policy_path, yaml)?;
    println!(
        "signed {} version {} with {}",
        bundle.policy_id,
        bundle.version,
        bundle
            .signature
            .as_ref()
            .map(|s| s.key_id.as_str())
            .unwrap_or("-")
    );
    Ok(ExitCode::SUCCESS)
}

pub fn verify_policy_cmd(policy_path: &Path, trust_dir: &Path) -> Result<ExitCode> {
    let bundle = read_bundle(policy_path)?;
    match verify_bundle(&bundle, trust_dir, None) {
        Ok(()) => {
            println!(
                "policy signature OK: {} v{}",
                bundle.policy_id, bundle.version
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            mark_untrusted(trust_dir, &err.to_string())?;
            bail!("{err:#}");
        }
    }
}

pub fn install(policy_path: &Path, trust_dir: &Path, db: &Path) -> Result<ExitCode> {
    let bundle = read_bundle(policy_path)?;
    if let Err(err) = verify_bundle(&bundle, trust_dir, accepted_version(db).as_ref()) {
        mark_untrusted(trust_dir, &err.to_string())?;
        bail!("policy rejected: {err:#}");
    }
    if let Some(parent) = db.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut queue = queue::Queue::open(db, queue::QueueConfig::default())
        .with_context(|| format!("opening {}", db.display()))?;
    queue
        .accept_policy(&bundle)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    record_accepted(db, &bundle)?;
    write_trust_status(
        trust_dir,
        &TrustStatus {
            trusted: true,
            reason: "signed policy accepted".into(),
            key_id: bundle.signature.as_ref().map(|s| s.key_id.clone()),
            version: Some(bundle.version),
        },
    )?;
    println!("installed {} version {}", bundle.policy_id, bundle.version);
    Ok(ExitCode::SUCCESS)
}

pub fn rotate(trust_dir: &Path) -> Result<ExitCode> {
    let root = load_signing_key(&trust_dir.join("root.key"))
        .context("rotation needs the offline root private key")?;
    let old_id = read_trim(&trust_dir.join("policy.key-id"))?;
    let policy_key = generate_key();
    let key_id = key_id(&policy_key.verifying_key());
    write_secret(trust_dir, "policy.key", &hex::encode(policy_key.to_bytes()))?;
    write_public(
        trust_dir,
        "policy.pub",
        &hex::encode(policy_key.verifying_key().to_bytes()),
    )?;
    write_public(trust_dir, "policy.key-id", &key_id)?;
    write_delegation(trust_dir, &root, &key_id, &policy_key.verifying_key())?;
    let mut revoked = current_revoked(trust_dir)?;
    if !revoked.iter().any(|id| id == &old_id) {
        revoked.push(old_id.clone());
    }
    write_revocation(trust_dir, &root, &revoked)?;
    mark_untrusted(
        trust_dir,
        &format!("policy key {old_id} was rotated; install a policy signed by {key_id}"),
    )?;
    println!("rotated policy key {old_id} -> {key_id}");
    Ok(ExitCode::SUCCESS)
}

pub fn revoke(trust_dir: &Path, key_id: &str) -> Result<ExitCode> {
    let root = load_signing_key(&trust_dir.join("root.key"))
        .context("revocation needs the offline root private key")?;
    let mut revoked = current_revoked(trust_dir)?;
    if !revoked.iter().any(|id| id == key_id) {
        revoked.push(key_id.to_string());
    }
    write_revocation(trust_dir, &root, &revoked)?;
    let active = read_trim(&trust_dir.join("policy.key-id")).unwrap_or_default();
    if active == key_id || revoked.iter().any(|id| id == &active) {
        mark_untrusted(trust_dir, &format!("policy key {key_id} is revoked"))?;
    }
    println!("revoked {key_id}");
    Ok(ExitCode::SUCCESS)
}

pub fn status(trust_dir: &Path) -> Result<ExitCode> {
    let report = trust_report(trust_dir)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(if report.trusted {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

/// Check a policy signature against a public key. The backend uses this and
/// does not hold the policy private key. Device target and rollback stay on
/// the endpoint.
pub fn verify_signature_only(
    policy_path: &Path,
    policy_pub: &str,
    key_id: &str,
) -> Result<ExitCode> {
    let bundle = read_bundle(policy_path)?;
    let Some(signature) = &bundle.signature else {
        bail!("policy is unsigned");
    };
    if signature.alg != "ed25519" {
        bail!("policy signature algorithm is not ed25519");
    }
    if signature.key_id != key_id {
        bail!(
            "policy key {} is not the pinned key {}",
            signature.key_id,
            key_id
        );
    }
    let verifying = verifying_key(policy_pub)?;
    let sig = signature_from_hex(&signature.sig)?;
    verifying
        .verify(&bundle.signing_bytes(), &sig)
        .map_err(|_| anyhow::anyhow!("policy signature does not match the pinned key"))?;
    let expires = bundle
        .expires_at
        .as_deref()
        .context("signed policy has no expiry")?;
    let expires_at: Timestamp = expires
        .parse()
        .with_context(|| format!("expiry {expires} is not RFC 3339"))?;
    if expires_at <= Timestamp::now() {
        bail!("policy expired at {expires}");
    }
    println!(
        "policy signature OK: {} v{}",
        bundle.policy_id, bundle.version
    );
    Ok(ExitCode::SUCCESS)
}

pub fn device_id(trust_dir: &Path) -> Result<String> {
    read_trim(&trust_dir.join("device.id"))
}

pub fn device_public_hex(trust_dir: &Path) -> Result<String> {
    read_trim(&trust_dir.join("device.pub"))
}

pub fn sign_device(trust_dir: &Path, message: &[u8]) -> Result<String> {
    let device = load_device_key(trust_dir)?;
    Ok(hex::encode(device.sign(message).to_bytes()))
}

pub fn verify_head_public(path: &Path, device_id: &str, public_key: &str) -> Result<ExitCode> {
    let text = fs::read_to_string(path)?;
    let head: ChainHead = serde_json::from_str(&text)?;
    if head.public_key != public_key {
        bail!("chain head public key does not match the enrolled device key");
    }
    if head.device_id != device_id {
        bail!("chain head is for a different device");
    }
    let verifying = verifying_key(public_key)?;
    let sig = signature_from_hex(&head.sig)?;
    verifying
        .verify(&head_bytes(&head)?, &sig)
        .map_err(|_| anyhow::anyhow!("chain head signature is invalid"))?;
    println!("chain head signature OK");
    Ok(ExitCode::SUCCESS)
}

pub fn identity(trust_dir: &Path) -> Result<ExitCode> {
    println!("device id  {}", read_trim(&trust_dir.join("device.id"))?);
    println!("device pub {}", read_trim(&trust_dir.join("device.pub"))?);
    println!(
        "policy key {}",
        read_trim(&trust_dir.join("policy.key-id"))?
    );
    Ok(ExitCode::SUCCESS)
}

pub fn export_head(db: &Path, trust_dir: &Path, out: &Path) -> Result<ExitCode> {
    let queue = queue::Queue::open(db, queue::QueueConfig::default())
        .with_context(|| format!("opening {}", db.display()))?;
    let report = queue.verify_chain()?;
    if !report.ok {
        bail!("audit chain verification failed; refusing to sign the head");
    }
    let device = load_device_key(trust_dir)?;
    let mut head = ChainHead {
        device_id: read_trim(&trust_dir.join("device.id"))?,
        records: report.records,
        head: report.head,
        signed_at: Timestamp::now().to_string(),
        public_key: hex::encode(device.verifying_key().to_bytes()),
        sig: String::new(),
    };
    let sig = device.sign(&head_bytes(&head)?);
    head.sig = hex::encode(sig.to_bytes());
    fs::write(out, serde_json::to_vec_pretty(&head)?)?;
    println!("wrote signed chain head to {}", out.display());
    Ok(ExitCode::SUCCESS)
}

pub fn verify_head(path: &Path, trust_dir: &Path) -> Result<ExitCode> {
    let text = fs::read_to_string(path)?;
    let head: ChainHead = serde_json::from_str(&text)?;
    verify_head_value(&head, trust_dir)?;
    println!("chain head signature OK");
    Ok(ExitCode::SUCCESS)
}

/// Verify a policy for live use. `accepted` is the last signed version stored
/// outside the policy file.
pub fn verify_bundle(
    bundle: &PolicyBundle,
    trust_dir: &Path,
    accepted: Option<&Accepted>,
) -> Result<()> {
    let Some(signature) = &bundle.signature else {
        bail!("policy is unsigned");
    };
    if signature.alg != "ed25519" {
        bail!("policy signature algorithm is not ed25519");
    }
    check_trust_material(trust_dir)?;
    let delegation = read_delegation(trust_dir)?;
    if delegation.key_id != signature.key_id {
        bail!(
            "policy key {} is not the pinned key {}",
            signature.key_id,
            delegation.key_id
        );
    }
    let revoked = current_revoked(trust_dir)?;
    if revoked.iter().any(|id| id == &signature.key_id) {
        bail!("policy key {} is revoked", signature.key_id);
    }
    let verifying = verifying_key(&delegation.public_key)?;
    let sig = signature_from_hex(&signature.sig)?;
    verifying
        .verify(&bundle.signing_bytes(), &sig)
        .map_err(|_| anyhow::anyhow!("policy signature does not match the pinned key"))?;

    let expires = bundle
        .expires_at
        .as_deref()
        .context("signed policy has no expiry")?;
    let expires_at: Timestamp = expires
        .parse()
        .with_context(|| format!("expiry {expires} is not RFC 3339"))?;
    if expires_at <= Timestamp::now() {
        bail!("policy expired at {expires}");
    }
    if bundle.targets.is_empty() {
        bail!("signed policy has no device target");
    }
    let device_id = read_trim(&trust_dir.join("device.id"))?;
    if !bundle
        .targets
        .iter()
        .any(|target| target == "*" || target == &device_id)
    {
        bail!("policy does not target device {device_id}");
    }
    if let Some(accepted) = accepted {
        if bundle.version < accepted.version {
            bail!(
                "signed version {} is lower than accepted version {}",
                bundle.version,
                accepted.version
            );
        }
        if bundle.version == accepted.version && bundle.sha256() != accepted.sha256 {
            bail!(
                "signed version {} does not match the accepted policy bytes",
                bundle.version
            );
        }
    }
    Ok(())
}

/// A policy the live engine may evaluate.
pub struct LivePolicy {
    pub bundle: PolicyBundle,
    /// False when the file on disk failed verification and the last verified
    /// policy was kept.
    pub verified: bool,
}

pub fn load_live_policy(path: &Path, trust_dir: &Path, db: &Path) -> Result<LivePolicy> {
    let bundle = read_bundle(path)?;
    let accepted = accepted_version(db);
    match verify_bundle(&bundle, trust_dir, accepted.as_ref()) {
        Ok(()) => Ok(LivePolicy {
            bundle,
            verified: true,
        }),
        Err(err) => {
            write_sidecar_status(db, false, &err.to_string())?;
            if let Some(kept) = last_verified(db)? {
                eprintln!("warning: kept last verified policy ({err:#})");
                Ok(LivePolicy {
                    bundle: kept,
                    verified: false,
                })
            } else {
                bail!("policy rejected and no verified policy is stored: {err:#}");
            }
        }
    }
}

/// Refuse a live start when the policy cannot be verified and nothing verified
/// is already stored. Privilege checks run before this.
pub fn preflight(policy: &Path, trust_dir: &Path, db: &Path) -> Result<()> {
    crate::integrity::refuse_temp_path(trust_dir, "trust directory")?;
    if !trust_dir.is_dir() {
        bail!(
            "trust directory {} does not exist; run shieldops-agent trust init",
            trust_dir.display()
        );
    }
    let bundle = read_bundle(policy)?;
    let accepted = accepted_version(db);
    match verify_bundle(&bundle, trust_dir, accepted.as_ref()) {
        Ok(()) => Ok(()),
        Err(err) => {
            if last_verified(db)?.is_some() {
                eprintln!("warning: policy was not verified ({err:#})");
                Ok(())
            } else {
                bail!("{err:#}");
            }
        }
    }
}

pub fn note_accepted(db: &Path, bundle: &PolicyBundle, verified: bool) -> Result<()> {
    if !verified {
        return Ok(());
    }
    record_accepted(db, bundle)?;
    write_sidecar_status(db, true, "signed policy accepted")?;
    Ok(())
}

pub fn sidecar_untrusted(db: &Path) -> Option<String> {
    let text = fs::read_to_string(sidecar(db, "trust.status.json")).ok()?;
    let status: TrustStatus = serde_json::from_str(&text).ok()?;
    if status.trusted {
        None
    } else {
        Some(status.reason)
    }
}

pub(crate) fn trust_report(trust_dir: &Path) -> Result<TrustStatus> {
    check_trust_material(trust_dir)?;
    let active = read_trim(&trust_dir.join("policy.key-id"))?;
    let revoked = current_revoked(trust_dir)?;
    if revoked.iter().any(|id| id == &active) {
        return Ok(TrustStatus {
            trusted: false,
            reason: format!("policy key {active} is revoked"),
            key_id: Some(active),
            version: None,
        });
    }
    let path = trust_dir.join("trust.status.json");
    if path.exists() {
        let stored: TrustStatus = serde_json::from_str(&fs::read_to_string(path)?)?;
        if !stored.trusted {
            return Ok(stored);
        }
    }
    Ok(TrustStatus {
        trusted: true,
        reason: "pinned policy key is active".into(),
        key_id: Some(active),
        version: None,
    })
}

pub fn public_files() -> &'static [&'static str] {
    PUBLIC_FILES
}

#[derive(Debug, Clone)]
pub struct Accepted {
    pub version: u64,
    pub sha256: String,
}

fn last_verified(db: &Path) -> Result<Option<PolicyBundle>> {
    if !db.exists() {
        return Ok(None);
    }
    let queue = queue::Queue::open(db, queue::QueueConfig::default())?;
    Ok(queue.active_policy()?)
}

fn accepted_version(db: &Path) -> Option<Accepted> {
    let version = fs::read_to_string(accepted_path(db)).ok()?;
    let sha = fs::read_to_string(accepted_sha_path(db)).ok()?;
    Some(Accepted {
        version: version.trim().parse().ok()?,
        sha256: sha.trim().to_string(),
    })
}

fn record_accepted(db: &Path, bundle: &PolicyBundle) -> Result<()> {
    if let Some(parent) = db.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(accepted_path(db), format!("{}\n", bundle.version))?;
    fs::write(accepted_sha_path(db), format!("{}\n", bundle.sha256()))?;
    Ok(())
}

fn accepted_path(db: &Path) -> PathBuf {
    sidecar(db, "accepted.version")
}

fn accepted_sha_path(db: &Path) -> PathBuf {
    sidecar(db, "accepted.sha256")
}

fn sidecar(db: &Path, name: &str) -> PathBuf {
    db.parent().unwrap_or(Path::new(".")).join(name)
}

fn read_bundle(path: &Path) -> Result<PolicyBundle> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    PolicyBundle::parse(&text).with_context(|| format!("in {}", path.display()))
}

fn check_trust_material(trust_dir: &Path) -> Result<()> {
    let delegation = read_delegation(trust_dir)?;
    let root = verifying_key(&read_trim(&trust_dir.join("root.pub"))?)?;
    let mut unsigned = delegation.clone();
    unsigned.sig.clear();
    let sig = signature_from_hex(&delegation.sig)?;
    root.verify(&canonical(&unsigned)?, &sig)
        .map_err(|_| anyhow::anyhow!("policy key delegation is not signed by the pinned root"))?;
    let pinned = read_trim(&trust_dir.join("policy.pub"))?;
    if pinned != delegation.public_key {
        bail!("pinned policy public key does not match the root delegation");
    }
    let list = read_revocation(trust_dir)?;
    let mut unsigned_list = list.clone();
    unsigned_list.sig.clear();
    let list_sig = signature_from_hex(&list.sig)?;
    root.verify(&canonical(&unsigned_list)?, &list_sig)
        .map_err(|_| anyhow::anyhow!("revocation list is not signed by the pinned root"))?;
    Ok(())
}

fn current_revoked(trust_dir: &Path) -> Result<Vec<String>> {
    Ok(read_revocation(trust_dir)?.revoked)
}

fn read_delegation(trust_dir: &Path) -> Result<Delegation> {
    let text = fs::read_to_string(trust_dir.join("delegation.json"))
        .with_context(|| format!("reading delegation in {}", trust_dir.display()))?;
    Ok(serde_json::from_str(&text)?)
}

fn read_revocation(trust_dir: &Path) -> Result<RevocationList> {
    let text = fs::read_to_string(trust_dir.join("revocation.json"))
        .with_context(|| format!("reading revocation list in {}", trust_dir.display()))?;
    Ok(serde_json::from_str(&text)?)
}

fn write_delegation(
    trust_dir: &Path,
    root: &SigningKey,
    key_id: &str,
    public: &VerifyingKey,
) -> Result<()> {
    let mut delegation = Delegation {
        key_id: key_id.to_string(),
        public_key: hex::encode(public.to_bytes()),
        alg: "ed25519".into(),
        sig: String::new(),
    };
    delegation.sig = hex::encode(root.sign(&canonical(&delegation)?).to_bytes());
    write_public(
        trust_dir,
        "delegation.json",
        &serde_json::to_string_pretty(&delegation)?,
    )
}

fn write_revocation(trust_dir: &Path, root: &SigningKey, revoked: &[String]) -> Result<()> {
    let mut list = RevocationList {
        issued_at: Timestamp::now().to_string(),
        revoked: revoked.to_vec(),
        sig: String::new(),
    };
    list.sig = hex::encode(root.sign(&canonical(&list)?).to_bytes());
    write_public(
        trust_dir,
        "revocation.json",
        &serde_json::to_string_pretty(&list)?,
    )
}

fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(value)?)
}

fn head_bytes(head: &ChainHead) -> Result<Vec<u8>> {
    let mut copy = head.clone();
    copy.sig.clear();
    canonical(&copy)
}

fn verify_head_value(head: &ChainHead, trust_dir: &Path) -> Result<()> {
    let pinned = read_trim(&trust_dir.join("device.pub"))?;
    if head.public_key != pinned {
        bail!("chain head public key does not match the pinned device key");
    }
    let device_id = read_trim(&trust_dir.join("device.id"))?;
    if head.device_id != device_id {
        bail!("chain head is for a different device");
    }
    let verifying = verifying_key(&pinned)?;
    let sig = signature_from_hex(&head.sig)?;
    verifying
        .verify(&head_bytes(head)?, &sig)
        .map_err(|_| anyhow::anyhow!("chain head signature is invalid"))?;
    Ok(())
}

fn mark_untrusted(trust_dir: &Path, reason: &str) -> Result<()> {
    write_trust_status(
        trust_dir,
        &TrustStatus {
            trusted: false,
            reason: reason.to_string(),
            key_id: read_trim(&trust_dir.join("policy.key-id")).ok(),
            version: None,
        },
    )
}

fn write_trust_status(trust_dir: &Path, status: &TrustStatus) -> Result<()> {
    fs::write(
        trust_dir.join("trust.status.json"),
        serde_json::to_vec_pretty(status)?,
    )?;
    Ok(())
}

fn write_sidecar_status(db: &Path, trusted: bool, reason: &str) -> Result<()> {
    if let Some(parent) = db.parent() {
        fs::create_dir_all(parent)?;
    }
    let status = TrustStatus {
        trusted,
        reason: reason.to_string(),
        key_id: None,
        version: None,
    };
    fs::write(
        sidecar(db, "trust.status.json"),
        serde_json::to_vec_pretty(&status)?,
    )?;
    Ok(())
}

fn generate_key() -> SigningKey {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    SigningKey::from_bytes(&bytes)
}

fn key_id(public: &VerifyingKey) -> String {
    let digest = Sha256::digest(public.to_bytes());
    format!("policy-{}", hex::encode(&digest[..8]))
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let text = read_trim(path).with_context(|| format!("reading {}", path.display()))?;
    let bytes = hex::decode(text.trim()).context("private key is not hex")?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("private key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&array))
}

fn load_device_key(trust_dir: &Path) -> Result<SigningKey> {
    #[cfg(windows)]
    {
        let blob = fs::read(trust_dir.join("device.key.dpapi"))
            .context("device private key is not available")?;
        let plain =
            platform_windows::unprotect_machine(&blob).map_err(|e| anyhow::anyhow!("{e}"))?;
        let array: [u8; 32] = plain
            .try_into()
            .map_err(|_| anyhow::anyhow!("device private key must be 32 bytes"))?;
        Ok(SigningKey::from_bytes(&array))
    }
    #[cfg(not(windows))]
    {
        load_signing_key(&trust_dir.join("device.key"))
            .context("device private key is not available")
    }
}

fn write_device_key(trust_dir: &Path, secret: &[u8; 32]) -> Result<()> {
    #[cfg(windows)]
    {
        let blob = platform_windows::protect_machine(secret).map_err(|e| anyhow::anyhow!("{e}"))?;
        let path = trust_dir.join("device.key.dpapi");
        fs::write(&path, blob)?;
        restrict_secret(&path)?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        write_secret(trust_dir, "device.key", &hex::encode(secret))
    }
}

fn verifying_key(hex_key: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(hex_key.trim()).context("public key is not hex")?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&array).context("public key is not a valid Ed25519 key")
}

fn signature_from_hex(text: &str) -> Result<Signature> {
    let bytes = hex::decode(text.trim()).context("signature is not hex")?;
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

fn write_public(trust_dir: &Path, name: &str, contents: &str) -> Result<()> {
    let path = trust_dir.join(name);
    fs::write(&path, format!("{contents}\n"))?;
    set_mode(&path, 0o644)?;
    Ok(())
}

fn write_secret(trust_dir: &Path, name: &str, contents: &str) -> Result<()> {
    let path = trust_dir.join(name);
    fs::write(&path, format!("{contents}\n"))?;
    restrict_secret(&path)?;
    Ok(())
}

fn restrict_secret(path: &Path) -> Result<()> {
    set_mode(path, 0o600)?;
    #[cfg(windows)]
    {
        if platform_windows::probe().elevated {
            platform_windows::protect_admin_path(path).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }
    Ok(())
}

fn protect_trust_dir(trust_dir: &Path) -> Result<()> {
    set_mode(trust_dir, 0o755)?;
    #[cfg(windows)]
    {
        if platform_windows::probe().elevated {
            platform_windows::protect_admin_path(trust_dir).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}
