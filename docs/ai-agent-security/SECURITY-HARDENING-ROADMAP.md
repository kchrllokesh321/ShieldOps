# ShieldOps AI Agent Security — hardening roadmap

Status: plan only. This document does not change Linux or Windows monitoring behavior. Implementation starts only after approval.

The findings and source evidence are in [`SECURITY-THREAT-MODEL.md`](SECURITY-THREAT-MODEL.md). This roadmap turns those findings into a least-privilege design, a cryptographic control list, operating-system hardening, recovery behavior, and a phased implementation order.

## 1. Design requirements

These constraints apply to every phase:

- The policy engine is the only authority for allow, deny, audit, and alert decisions. A language model may explain a recorded decision. It must not produce the decision, change policy, or emit a command that ShieldOps executes.
- The dashboard talks to the backend only. It has no host shell, no remote command API, and no ability to start processes on the endpoint.
- A compromised backend must not install policy. The endpoint accepts a policy only when the signature verifies against a pinned policy-signing key, the signed version is strictly newer than the last accepted version, and the bundle targets this device or group.
- An AI agent running as a normal user must not stop the monitor, replace its binary, edit its policy, or rewrite its audit store.
- Privileged components do the minimum: collect telemetry, enforce a verdict the unprivileged engine already computed, and protect their own files. Parsing of policy, catalog, and operator input stays out of the most privileged process where the operating system allows that split.
- Updates are installed only after signature verification. A failed verification leaves the previous binary in place and reports the device untrusted.
- If integrity, collector health, or audit verification cannot be confirmed, the device state is `degraded` or `untrusted`. It is never reported as fully protected.
- Root, Administrator, SYSTEM, and kernel compromise are outside the protection claim. After such a compromise, local status and the local hash chain are untrusted until an off-host record says otherwise.

## 2. Target architecture

```mermaid
flowchart TB
  subgraph userSpace [User session]
    Agent[AI agent]
    Ctl[shieldops-agent admin CLI]
  end

  subgraph unpriv [Unprivileged service account]
    Engine[Policy engine, attribution, redaction]
    Store[Audit writer]
    Sync[Backend client]
  end

  subgraph priv [Minimal privileged collector]
    Hook[eBPF, ETW, or Endpoint Security collector]
    Guard[Self-protection of service files]
  end

  subgraph offline [Offline trust]
    PolicyKey[Pinned policy verification key]
    UpdateKey[Pinned update verification key]
    DeviceKey[Device key in OS or hardware store]
  end

  subgraph cloud [Optional backend]
    API[Backend API]
    Dash[Dashboard]
  end

  Agent -->|telemetry| Hook
  Hook -->|authenticated local channel, events only| Engine
  Engine --> Store
  Ctl -->|admin IPC, peer credentials, not an agent descendant| Engine
  Engine --> PolicyKey
  Sync --> DeviceKey
  Sync -->|mTLS, signed policy in, signed batches out| API
  Dash --> API
  UpdateKey -->|verify before replace| Hook
```

Process split:

| Process | Linux identity | Windows identity | macOS identity | Allowed functions |
|---|---|---|---|---|
| Collector | Dedicated account with `CAP_BPF` and `CAP_PERFMON`, or a small root helper that drops every other capability | Service account with the rights required for the ETW session, not a general Administrator shell | System extension with the Endpoint Security entitlement | Attach telemetry, copy bounded event records, report source health |
| Engine and audit writer | `shieldops-agent` account, no capabilities | Service SID, no debug or load-driver rights | Unprivileged daemon | Verify policy, evaluate, redact, append audit records |
| Admin CLI | Invoked by a local administrator | Invoked elevated | Invoked by an administrator | Status, start, stop, policy install. Authenticated to the engine |
| Dashboard and backend | Separate hosts or containers | Same | Same | Policy authoring and display. No endpoint execution |

The collector sends normalized events. It does not accept policy text from the agent. The engine returns a verdict only on platforms where enforcement exists. Until enforcement exists, the verdict is recorded and the operation is allowed, and status says enforcement is unavailable.

IPC authentication:

- Linux: Unix socket under `/run/shieldops-agent/`, mode `0660`, group limited to the service and administrators. Check `SO_PEERCRED`. Reject a peer whose process is attributed to an agent or is a descendant of one.
- Windows: named pipe with an ACL that grants the service SID and Administrators. Impersonate the client and reject non-admin callers.
- macOS: XPC with the audit token, same admin and non-agent checks.
- Every message has a length cap, a schema version, and a reject-unknown-fields parser. Unknown message types close the connection and are audited.

State directories move out of `/tmp` and `%TEMP%`:

| Platform | Runtime state | Audit database | Policy |
|---|---|---|---|
| Linux | `/run/shieldops-agent/` | `/var/lib/shieldops-agent/` | `/etc/shieldops-agent/` |
| Windows | `C:\ProgramData\ShieldOps\Agent\` | Same, ACL limited to SYSTEM and the service | Same |
| macOS | `/Library/Application Support/ShieldOps/Agent/` | Same, root-owned | Same |

The monitor refuses to start if the state directory, database, policy, or binary is writable by a non-administrator, or if the database file was not created by the service account.

## 3. Cryptographic controls

| Control | Current state | Required state |
|---|---|---|
| Binary integrity | Missing. No signature check. | Linux packages signed. Windows Authenticode. macOS Developer ID and notarization. The service refuses to start an unsigned or mismatched binary. |
| Signed policy distribution | Missing. Local YAML is trusted after parse. | Ed25519 or equivalent signature over canonical policy bytes, policy id, version, expiry, and target. Verification key pinned on the endpoint. |
| Release signing | Missing. No release artifacts. | Offline signing key, separate from CI job tokens. Published checksums and signatures. |
| Device identity | Missing. `device_id` is null. | Per-device key generated at enrollment. Private key never written to a world-readable file. |
| Private-key storage | Missing. | Linux: kernel keyring or TPM where present, otherwise a root-only file with mode `0600`. Windows: DPAPI or TPM, ACL on the service. macOS: Keychain, preferably Secure Enclave where the deployment allows it. |
| Policy rollback protection | Partial. Local version check exists. Live monitor still evaluates a rejected bundle. Unsigned version can be chosen by whoever writes the file. | Signed monotonic version. Endpoint stores the last accepted version outside the replaceable policy file. Rejected policy is not evaluated. |
| Key rotation | Missing. | Signed rotation statement: old key signs the new public key, or an offline root key signs both. Endpoint accepts rotation only from the pinned root. |
| Key revocation | Missing. | Revocation list signed by the offline root. Revoked policy or update keys stop new installs. Already-running policy stays until an admin replaces it, and status becomes untrusted if the active policy key is revoked. |
| Audit-chain integrity | Partial. Unkeyed SHA-256 detects edits only until the attacker rewrites the chain. Event rows are outside the chain. | Include event hashes in the chain. Sign periodic chain heads with the device key. Upload heads to the backend. Local verify failure sets status to untrusted. |
| Update verification | Missing for this module. Scanner install clones unsigned `main`. | Download over TLS, verify signature and version, then replace. No `curl \| bash` for the agent. |
| Recovery and trust re-establishment | Missing. | If verification fails, keep the last verified policy, mark the device untrusted, and require an administrator to reinstall from a signed package and re-enroll. Do not fall back to an unsigned policy. |

Signing does not make a root attacker honest. A root attacker can replace the verification key. The status report must say integrity is locally asserted, and the backend must compare the uploaded chain head with its own record.

## 4. Operating-system hardening

### 4.1 Linux

Apply these only to the installed service, not by changing the current observation semantics in place.

- systemd unit running the engine as `shieldops-agent`, with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ProtectKernelTunables=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, and a dedicated state directory.
- Collector helper keeps only `CAP_BPF` and `CAP_PERFMON`. Drop `CAP_SYS_ADMIN` after attach if the loader does not need it. Phase 2.5 showed tracefs mode `0700`, so the helper also needs a deliberate tracefs access decision. Do not solve that by leaving the whole engine as root.
- seccomp filter on the engine process: no `execve` of operator-controlled paths, no raw sockets. The engine does not need to spawn shells.
- AppArmor or SELinux profile: engine may write only its state and database directories. Collector may read tracefs and use bpf. Admin CLI may connect to the socket.
- Files: `/etc/shieldops-agent` and `/var/lib/shieldops-agent` owned by root, not group-writable, not under `/tmp`.
- eBPF boundary: observation programs stay unable to deny until a separate, reviewed enforcement program exists. Enforcement programs, when added, accept verdicts only from the local engine channel.

### 4.2 Windows

- Run as a Windows service under a dedicated service account. Do not document `%TEMP%` as the state or database directory.
- Service security descriptor: Administrators can start and stop. Interactive users and the agent user cannot stop the service or change its configuration.
- ETW session `ShieldOpsAgentObs` is started only by the service. Another process that stops that session causes health to become degraded.
- Protect `C:\ProgramData\ShieldOps\Agent` with an ACL for SYSTEM and the service SID. Remove inherited user write access.
- Authenticode-sign `shieldops-agent.exe` and the service binary. Refuse to start if the signature check fails.
- Store the device key with DPAPI-NG or the TPM, not in the audit database.
- Updates replace binaries only after signature and version checks. The service account does not have permission to install arbitrary MSIs.

### 4.3 macOS

macOS live monitoring is not implemented. When it is added:

- Ship a notarized, Developer ID-signed app with Hardened Runtime.
- Endpoint Security requires the Apple-granted entitlement and a system extension approved by the user or MDM.
- The system extension collects events. The policy engine stays in a separate unprivileged process.
- Enable the App Sandbox only for components that do not need Endpoint Security. The extension's privilege is the entitlement, narrowed by the extension boundary.
- Store the device key in the Keychain.
- Do not claim macOS protection from the current repository. CI unit tests on macOS are not a collector.

## 5. Attack surface and recovery behavior

Current exposed surface:

| Surface | Present? | Notes |
|---|---|---|
| Listening TCP port in `shieldops-agent` | No | |
| Local IPC socket | No | Files in the state directory are the control channel |
| Policy and catalog parsers | Yes | Used by unprivileged CLI and by the privileged monitor at start |
| Replay event parser | Yes | Unprivileged `policy evaluate` |
| eBPF and ETW decoders | Yes | Inside the privileged process |
| SQLite database | Yes | Integrity depends on file permissions |
| Scanner Docker socket | Yes, separate component | Root-equivalent host access |
| Backend API | No | |
| Dashboard | No | |

Required behavior when integrity cannot be verified:

| Condition | Reported state | Behavior |
|---|---|---|
| Status file missing, invalid, or stale | `untrusted` | `monitor status` exits non-zero. Do not print a healthy running state. |
| Pid is alive but is not the ShieldOps binary | `untrusted` | Same. |
| Required collector source is down | `degraded` | Monitoring is not healthy. |
| Optional source failed, or events were lost | `degraded` | Include loss counters. A zero exit is not allowed while loss is unacknowledged if the product is reporting protection. Observation can continue, labeled incomplete. |
| Audit chain verification failed | `untrusted` | Stop appending as if the previous history were intact. Preserve the database for investigation. |
| Policy signature missing or invalid | `untrusted` | Keep the last verified policy. Do not evaluate the new file. |
| Binary signature missing or invalid | `untrusted` | Refuse to start. |
| No collector on this OS | `unsupported` | macOS today. |
| Backend unreachable | `degraded` if local checks pass | Local observation may continue on the last verified policy. The device is not fully protected, because remote evidence and revocation are unavailable. |

Recovery:

1. Leave the failed database in place. Do not delete evidence to regain a green status.
2. Reinstall from a signed package.
3. Re-enroll the device and rotate the device key if identity may have been exposed.
4. Accept a newly signed policy with a version higher than the last verified version.
5. Report `untrusted` until chain verification, collector health, and policy verification all succeed.

Collector termination: the service manager restarts the collector, records a gap, and leaves status degraded for the gap. A restart does not erase `events.lost`.

## 6. Prioritized implementation plan

Each phase is a separate approval. None of these phases enables enforcement.

### Phase H1 — Local integrity and honest status

Goal: an unprivileged agent cannot stop the monitor or rewrite its files on a correctly installed host, and status cannot look healthy when monitoring is not.

Changes, after approval:

- Default state and database directories move to administrator-owned locations. Refuse user-writable paths.
- Create the state directory with owner-only permissions before writing status, pid, or stop files.
- `monitor status` checks that the pid is the ShieldOps process, and exits non-zero when `lost > 0`, when a required or previously attached source is down, or when the status file is not trustworthy.
- Detached start removes or ignores a previous status file and waits for the new process.
- `monitor stop` signals a pid only after confirming that pid is the monitor.
- Live monitoring refuses to evaluate a policy that `accept_policy` rejected, and loads the last accepted policy or fails closed.
- Include event hashes in chain verification.
- Document that the current hash chain is not tamper-proof against a database writer.

Security tests:

- Unprivileged process cannot write the installed state directory, database, or policy path.
- Creating `monitor.stop` as the agent user does not stop a service-owned monitor.
- Stale status, forged status with an unrelated pid, and `lost > 0` each produce a non-zero status and a non-healthy state.
- Start with a leftover healthy status file does not report the new process ready.
- Stop does not signal an unrelated pid placed in `monitor.pid`.
- Restart with an older policy version keeps the previous policy and audits the rejection.
- Editing `events.body` fails `queue verify`.
- Existing Linux and Windows observation tests still pass, and observation mode still does not block.

### Phase H2 — Privilege separation

Goal: compromise of the policy parser or audit writer does not automatically equal collector privilege, and the collector cannot be instructed by an agent.

Changes:

- Split collector and engine processes.
- Authenticated local IPC with peer credentials, length limits, and schema checks.
- Engine runs without root or Administrator.
- Collector retains only the privilege required to attach telemetry.
- Linux capabilities, seccomp, and an AppArmor or SELinux profile. Windows service account and ACLs.

Security tests:

- Engine process has no `CAP_BPF` and is not Administrator.
- Agent-attributed process cannot connect to the admin IPC endpoint.
- Oversized, truncated, and unknown IPC messages are rejected and do not stop collection.
- Killing the engine marks status degraded and does not leave a healthy collector claim.
- Malformed policy cannot be delivered over the collector channel.

### Phase H3 — Signed policy, identity, and audit export

Goal: backend compromise cannot install unsigned policy, and local audit history can be checked against an off-host head.

Changes:

- Policy signature verification with a pinned key.
- Monotonic signed versions and expiry.
- Device key generation and OS-protected storage.
- Signed chain heads uploaded when a backend exists.
- Key rotation and revocation lists signed by an offline root.

Security tests:

- Unsigned policy, wrong key, expired bundle, wrong device target, and lower signed version are rejected.
- A backend response with a modified body and a copied old signature is rejected.
- Stolen device public metadata without the private key cannot upload a valid batch.
- Revoked policy key marks the device untrusted.
- Backend compromise test: the test backend serves an unsigned deny-all and an unsigned allow-all policy. The endpoint installs neither.

### Phase H4 — Service packaging and signed updates

Goal: replacing or updating ShieldOps requires a verified release, and the service restarts after failure without reporting a false healthy state.

Changes:

- systemd unit, Windows service, and later a macOS launch daemon.
- Signed packages: deb or rpm, MSI, and notarized pkg.
- Update verifier with rollback to the previous signed version on failure.
- Remove unsigned `main` clone as the update path for this module.

Security tests:

- Unsigned package is refused.
- Package signed by the wrong key is refused.
- Downgrade to an older signed version is refused unless an administrator uses a documented recovery procedure, and the attempt is audited.
- After a forced collector crash, the service returns in degraded state until health checks pass.
- Agent user cannot replace files under the install directory.

### Phase H5 — Dashboard, explanation, and enforcement review

Goal: new surfaces cannot become a host-control path. Enforcement is not part of this audit's implementation approval.

Rules before those components are built:

- Dashboard APIs cannot execute endpoint commands.
- Explanation text is stored as display text and is never evaluated as policy.
- Enforcement hooks are a later, separate review. They must fail closed only where the operating system can do so without making an unverified allow look like a deny. Until then, status continues to say enforcement is unavailable.

Security tests:

- Dashboard request with a command payload is rejected by the backend.
- Model output containing a shell command is displayed or discarded and is not executed.
- Prompt-injection text in an event field does not change the policy decision for that event.

## 7. Cross-platform notes

| Topic | Linux | Windows | macOS |
|---|---|---|---|
| Current collector | eBPF tracepoints, observation only | ETW, observation only, live run not yet recorded | Not implemented |
| Privilege today | Root in practice | Elevated Administrator token | None |
| Default path risk | `/tmp` if the operator follows current examples | `%TEMP%` is user-writable | Not applicable |
| Stop protection | Directory ownership and a service | Service ACL and ProgramData ACL | launchd and system extension approval |
| Signing | Package signature | Authenticode | Developer ID and notarization |
| Key storage | TPM or root-only file | DPAPI or TPM | Keychain |
| Health signal | Required tracepoints plus loss | ETW source health plus loss | Endpoint Security client health, once built |
| Known gap that hardening must not hide | File coverage misses `mmap` and `io_uring`; paths are truncated at 192 bytes in the BPF record | File events depend on path resolution; command lines are not collected | No collection at all |

Hardening must not change which events the current collectors record, except where a security fix requires refusing an unsafe path or reporting degraded health. Coverage limits stay documented as incomplete.

## 8. Scanner items that affect the product threat model

These are outside the agent-security crates. They still matter because they run on the same machines under the ShieldOps name.

- `install.sh` executes remote `main` without a signature. Do not use that path to install the agent monitor.
- The scanner mounts `/var/run/docker.sock`. Compromise of that container is host-level compromise. The agent dashboard must not reuse that socket.
- `~/.shieldops/config` is sourced as shell. Store scanner configuration as data, not as shell.
- Groq output is display text today. Keep it that way.

## 9. Approval gate

No code change in this audit. The next implementation step, if approved, is Phase H1 only: protected local paths, honest degraded status, rollback rejection that actually keeps the previous policy, and audit verification that covers stored events. Monitoring remains observation only.
