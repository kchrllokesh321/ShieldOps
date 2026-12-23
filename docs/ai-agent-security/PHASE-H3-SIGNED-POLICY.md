# Phase H3 — Signed policy, identity, and audit export

Status: implemented in `7b49bd1`. Linux checks passed. The elevated Windows
retest of `b19888d` passed the H3 trust tests, the `monitor_windows` tests,
and a detached start, status, and stop after the installed policy was signed.
Monitoring remains observation only. This phase does not add blocking, WFP, a
backend, or a dashboard. Phase H4 is recorded separately.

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
| Elevated Windows pull of `b19888d` | executed: fast-forward from `2caf816` to `b19888d`. `cargo build -p agentctl` succeeded |
| Windows `trust init` and `trust sign-policy` | executed: trust directory `C:\ProgramData\ShieldOps\Agent\trust`, device id `dev-a1f6b5978c93d11dd8d08db73cdd1cf5`, policy key `policy-8ccd7724dd187ca8`. `protect-secrets` version 1 was signed |
| Windows `h3_trust` tests on `b19888d` | executed: 4 passed in 1.55s. The chain-head export in that test unprotects the DPAPI device key |
| Windows `monitor_windows` tests on `b19888d` | executed: 8 passed in 39.80s, including live collection, restart, audit, the engine administrator check, and clean stop |
| Live Windows restart inside `monitor_windows` | executed: the test passed, and the restart printed `policy was not verified (signed version 1 does not match the accepted policy bytes)`. The test helper rewrites `policy.yaml` and signs version 1 again, which changes `expires_at`. The monitor kept the previously accepted policy |
| Detached Windows start on `b19888d` | executed: `monitor started pid 20524` |
| Detached Windows status on `b19888d` | executed: `running` true, `trusted` true, collector pid 7944, engine pid 27896, `ShieldOpsEngine`, sources healthy, lost 0, enforcement unavailable. `events_seen` was 0 on this immediate status read |
| Detached Windows stop on `b19888d` | executed: `monitor stopped` |
| Unprivileged Windows start | not recorded separately. The test reported ok, and an elevated process returns from that case before starting the monitor |

## What this run does not show

- A non-zero `events_seen` count on the immediate default-path status read. The live test is the collection check.
- The unprivileged start case. That case needs a process that is not elevated.
- A clean live-test restart that accepts the same signed bytes. The restart kept the earlier accepted policy after the helper re-signed version 1.
- A backend upload of the signed chain head. No backend exists yet.
- Enforcement. Observation mode still does not block.
