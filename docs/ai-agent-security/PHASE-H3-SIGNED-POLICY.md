# Phase H3 — Signed policy, identity, and audit export

Status: implemented on the Linux host. Linux checks passed. The Windows GNU
build linked. The elevated Windows retest has not been run yet. Monitoring
remains observation only. This phase does not add blocking, WFP, a backend, or
a dashboard. Phase H4 has not started.

## What changed

- Live monitoring and `policy install` accept a policy only when its Ed25519
  signature verifies against the pinned policy key. The signature covers the
  canonical policy bytes, including policy id, version, expiry, and target.
- The pinned policy key is delegated by a root key. Rotation writes a new
  delegation signed by that root and revokes the previous policy key.
- A revocation list signed by the root marks the device untrusted when the
  active policy key is revoked. A revoked key cannot install a new policy.
- The last accepted signed version and its hash are stored beside the queue,
  outside the replaceable policy file. A lower signed version is rejected.
- A policy that fails verification is not evaluated. If a verified policy is
  already stored, that policy stays in use and status is untrusted. If none is
  stored, start and install fail closed.
- `trust init` creates the root key, the policy key, and a device key. On Linux
  the device private key is a root-readable `0600` file. On Windows it is
  protected with DPAPI machine scope. The engine can read the public trust
  files and cannot read the private keys.
- `audit export-head` signs the current chain head with the device key.
  `audit verify-head` checks that signature against the pinned device public
  key. Upload stays deferred because this phase does not add a backend.
- Offline `policy validate` and `policy evaluate` still parse unsigned drafts.
- `should_record()` is unchanged. A missing parent stays unknown. An exited
  ancestor is not treated as `no_agent`.

Privilege checks still run before signature checks. An unprivileged
`monitor start` still fails for the existing privilege reason.

## Commands

```bash
sudo shieldops-agent trust init
sudo shieldops-agent trust sign-policy --policy /etc/shieldops-agent/policy.yaml
sudo shieldops-agent monitor start --policy /etc/shieldops-agent/policy.yaml
```

On Windows the default trust directory is
`C:\ProgramData\ShieldOps\Agent\trust`. An unsigned `policy.yaml` is refused
until it is signed.

`trust init` writes `root.key`. Move that file offline before production use.
Rotation and revocation need it.

## Execution record

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | executed on the Linux host: passed |
| `cargo clippy --workspace --all-targets -- -D warnings` | executed on the Linux host: passed |
| `cargo deny check` | executed on the Linux host: passed |
| `cargo test --workspace --locked` | executed on the Linux host as uid 1000: passed. Live eBPF cases skip unless the test process is root |
| H3 trust tests | executed: 4 passed. Unsigned policy, wrong key, expired bundle, wrong device target, modified body with a copied signature, lower signed version, unsigned deny-all, unsigned allow-all, stolen device public metadata, and a revoked policy key |
| Linux `monitor_linux` as root | executed: 10 passed in 9.01s, including live collection, signed-policy rollback, and the privilege-split checks |
| Windows GNU clippy for `platform-windows`, `agentctl`, and `queue` | executed on the Linux host: passed |
| Windows GNU `monitor_windows` and `h3_trust` test binaries | executed on the Linux host: linked |
| Elevated Windows retest | not executed in this run |

## What this run does not show

- The elevated Windows `monitor_windows` tests and a detached Windows start
  after the policy is signed.
- DPAPI unprotect of the device key on a real Windows host.
- A backend upload of the signed chain head. No backend exists yet.
- Enforcement. Observation mode still does not block.
