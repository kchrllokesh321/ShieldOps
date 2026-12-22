# ShieldOps AI Agent Security — threat model

Status: audit only. No monitoring behavior, policy, or code was changed for this review.

This document records what the repository implements at commit `4ba1abd`. A control is listed as implemented only when the source does it. Phase 0 design notes in [`PHASE-0-AUDIT.md`](PHASE-0-AUDIT.md) describe a planned daemon, backend, dashboard, signing, and IPC. Those components are not in the tree.

The security goal of this audit: compromising one ShieldOps component must not automatically give an attacker unrestricted control of the host. The current module does not meet that goal. Live collection runs inside one privileged process, local control is a set of files, and several documented protections are either evaluation-only or absent.

ShieldOps must never be described as fully protected when integrity, collector health, or event completeness is unknown. Root, Administrator, and kernel compromise are outside the protection claim.

## 1. What exists

| Component | Implemented | Evidence |
|---|---|---|
| `shieldops-agent` CLI | Yes. Subcommands: `policy`, `catalog`, `redact`, `queue`, `monitor`. | `agent-security/daemon/crates/agentctl/src/main.rs` |
| Policy engine | Yes. Deterministic evaluation. No network, no model call. | `agent-security/daemon/crates/policy/src/engine.rs` |
| Redaction | Yes, before storage on the live path. | `agent-security/daemon/crates/agentctl/src/monitor.rs` `finish_event`; `monitor_windows.rs` `finish_event` |
| SQLite queue and hash chain | Yes. Unkeyed SHA-256 chain. | `agent-security/daemon/crates/queue/src/lib.rs` |
| Linux eBPF observation | Yes. Tracepoints only. | `agent-security/daemon/crates/platform-linux/bpf/monitor.bpf.c`; `linux.rs` |
| Windows ETW observation | Yes. No WFP, minifilter, or driver. | `agent-security/daemon/crates/platform-windows/src/etw.rs` |
| macOS live collector | No. | No `platform-macos` crate. CI runs unit tests on `macos-latest` only. |
| Long-running service (`shieldops-agentd`) | No. Monitoring is a CLI process started by an operator. | Workspace members in `agent-security/daemon/Cargo.toml` |
| Local IPC | No socket, named pipe, or XPC. Control uses files in `--state-dir`. | `monitor.rs`, `monitor_windows.rs` |
| Device identity and key storage | No. Events set `device_id: None`. | `monitor.rs`, `platform-windows/src/normalize.rs` |
| Backend, sync client, dashboard | No. | No `agent-security/backend` or `dashboard` directory |
| Signed policy distribution | No. Policies are read from a local path. | `main.rs` `load_policy` |
| Installer, service unit, updater, release signing | No for this module. | No `.service`, `.plist`, MSI, or release workflow |
| Container scanner | Yes, separate from this module. | `scanner.py`, `install.sh`, `Dockerfile` |

Live monitoring forces observation mode even when the policy file says `enforce`. A matching deny is stored as `would_deny`. Nothing is blocked.

## 2. Architecture and trust boundaries

```mermaid
flowchart LR
  subgraph untrusted [Untrusted]
    Agent[AI agent process]
    User[Local user account]
  end

  subgraph privileged [Privileged monitor process]
    Collector[Linux eBPF or Windows ETW collector]
    Engine[Policy engine, attribution, redaction]
    QueueWriter[SQLite writer]
  end

  subgraph files [Local files chosen on the command line]
    PolicyFile[Policy YAML path]
    CatalogFile[Optional catalog path]
    StateDir[state-dir: pid, stop, status, log]
    Db[SQLite database]
  end

  subgraph absent [Not implemented]
    Backend[Backend]
    Dashboard[Dashboard]
    Identity[Device identity]
    Updater[Signed updater]
  end

  Agent -->|syscalls and ETW events| Collector
  User -->|can write files if the path is user-writable| PolicyFile
  User -->|can write files if the path is user-writable| StateDir
  User -->|can modify DB if ACL allows| Db
  PolicyFile --> Engine
  CatalogFile --> Engine
  Collector --> Engine
  Engine --> QueueWriter
  QueueWriter --> Db
  StateDir -->|stop file polled by the privileged loop| Collector
  Backend -.->|no channel| QueueWriter
  Dashboard -.->|no host command channel| Collector
```

Trust boundaries that exist today:

1. Kernel telemetry to the collector. The collector trusts tracepoint and ETW payloads after local decoding. Malformed short records are counted and dropped on Windows (`platform-windows`). Linux records use a fixed layout (`platform-linux/src/raw.rs`).
2. Operator-supplied paths to the privileged process. The process reads the policy, catalog, database, and state directory named on the command line. It does not check that those paths are owned by root or Administrator.
3. State-directory files to the privileged loop. `monitor.stop` is a request the loop honors. There is no caller authentication.
4. SQLite file to anyone who can open it. `queue verify` recomputes hashes. It does not prove who wrote them.

Trust boundaries that do not exist:

- No separation between collector and policy engine. Both run in `shieldops-agent`.
- No backend trust boundary, because there is no backend client.
- No dashboard trust boundary, because there is no dashboard.
- No update trust boundary, because this module has no updater.

## 3. Assets

| Asset | Why it matters | Where it lives today |
|---|---|---|
| Host integrity | The monitor runs as root or Administrator. | The `shieldops-agent` process |
| User secrets | Agents may read credential files. Collection is partial. | User home directories. Not stored as file contents. |
| Policy decision integrity | A replaced policy changes what is recorded as `would_deny`. | The YAML path passed to `monitor start`, held in memory after load |
| Audit evidence | Later review depends on events and the hash chain. | The SQLite file passed as `--db` |
| Security status | Operators may treat `monitor status` as health. | `monitor.status.json` in `--state-dir` |
| Collector availability | A stopped or blinded collector sees nothing. | The privileged process and, on Windows, the ETW session `ShieldOpsAgentObs` |
| Device identity | Future enrollment depends on a key that does not exist yet. | Built-in rules name identity paths that packaging does not create |
| Scanner host access | The separate scanner mounts the Docker socket. | `install.sh` generated wrapper |

## 4. Attacker capabilities

| Attacker | Assumed capability | Not assumed |
|---|---|---|
| Malicious AI agent | Runs as the logged-in user. Can start processes, write user-writable files, and generate file and network activity. | Root or Administrator, unless the user grants it |
| Local unprivileged attacker | Same as the agent, plus the ability to run the unprivileged CLI | Loading eBPF or starting the ETW session |
| Root or Administrator | Can stop the process, replace binaries, rewrite the database, and unload kernel hooks | Nothing on that host |
| Backend attacker | Not applicable today. A future backend must be treated as able to send any policy it can sign, and unable to sign if the signing key is separate | Current code has no backend |
| Supply-chain attacker | Can change source that an operator builds locally. CI does not publish signed binaries | A signed release channel, which does not exist |

## 5. Component privilege matrix

| Component | Privilege required | Runs elevated? | Can it execute a host command? | Notes |
|---|---|---|---|---|
| `policy validate` / `policy evaluate` | None | No | No | Engine is a library call. `evaluate --mode enforce` changes recorded outcomes only. |
| `catalog check`, `redact` | None | No | No | |
| `queue stats` / `queue verify` | Read access to the database | No | No | `Queue::open` sets Unix mode `0600` on the database file. |
| Linux `monitor start` | Root, or `CAP_BPF` plus readable tracefs | Yes, in practice root. Phase 2.5 found tracefs mode `0700`. | Only its own detach and, on stop fallback, `kill -TERM` of the pid file | `platform-linux/src/linux.rs` `probe` |
| Windows `monitor start` | Administrator token | Yes | Stop fallback runs `taskkill /PID` on the pid file | `platform-windows/src/host.rs` `elevated` |
| Policy engine during live monitoring | Same process as the collector | Yes | The engine itself performs no I/O. The process can. | `Engine::evaluate` is documented as a pure function |
| `monitor stop` | Write access to `state-dir` is enough to request stop | The stop command need not be elevated if the directory is writable | After 30 seconds, signals the pid in `monitor.pid` | `monitor.rs` `stop`; `monitor_windows.rs` `stop` |
| `monitor status` | Read access to the status file | No | No | Trusts the file if the pid looks alive |
| Backend | Not implemented | — | — | |
| Dashboard | Not implemented | — | — | |
| Scanner wrapper | Docker access | Docker socket is root-equivalent on the host | Yes: `docker run`, `docker pull`, `trivy` | Outside the agent-security module |

The entire live monitor runs with the privilege needed to load the collector. The policy engine can run without that privilege for offline commands. During live monitoring it cannot, because it is linked into the collector process.

A compromised policy engine, as shipped, cannot by itself call an enforcement API: `PlatformAdapter::install_enforcement` returns unsupported, and both collectors only observe. A memory-safety bug in the privileged process is different. That process holds collector privileges, so a successful exploit is a privileged code-execution bug. The workspace forbids `unsafe` except in `platform-windows`, which uses Win32 FFI. The Linux loader depends on `aya`, which uses `unsafe` inside that crate.

## 6. Current controls, verified

| Control | Status | What the code actually does |
|---|---|---|
| Deterministic policy decisions | Implemented | `Engine::evaluate` uses the compiled bundle, event, and attribution. No model input. |
| Deny outranks allow, including built-in rules | Implemented for evaluation | Built-in rules are compiled first. Tests in `policy/tests/engine.rs` show an allow rule cannot override `builtin:protect-daemon-files`. |
| Observation-only live monitoring | Implemented | Both monitor loops set `bundle.mode = Mode::Observe` before building the engine. BPF programs return 0. ETW code states it installs no blocking hook. |
| Unprivileged monitor start refused | Implemented | Linux and Windows tests expect exit 2 and a non-running status. |
| Redaction before storage | Implemented on the live and evaluate paths | `finish_event` calls `redactor.redact_event` before `queue.record`. |
| Argv length bounds | Partial | `Event::truncate` caps argv count and argument length. It runs after `linux_argv` has already read the whole `/proc/<pid>/cmdline`. File paths are not truncated. |
| Policy parse restrictions | Implemented | `PolicyBundle` and catalog types use `deny_unknown_fields`. Schema version, ids, and rule shape are validated. |
| Event parse | Partial | Replay rejects a bad JSON line. `Event` does not set `deny_unknown_fields`. `read_line` has no maximum line length. |
| Hash chain detects in-place edits | Implemented, with limits | `verify_chain` checks sequence, previous hash, record hash, and that each decision row matches its chain record. Tests cover edited decisions and a deleted middle record. |
| Event-table integrity | Missing | `verify_chain` does not hash `events.body`. Changing a stored event does not fail verification. |
| Policy rollback check | Partial | `Queue::accept_policy` rejects a version less than or equal to the cached version and audits the rejection. |
| Live monitor obeys that rejection | Missing | If `accept_policy` returns `PolicyRejected`, both monitors print a warning and continue evaluating the rejected bundle. |
| Signed policies | Missing | `load_policy` reads a file and parses it. No signature, signer identity, or expiry. |
| Database file mode | Partial | Unix: database file mode `0600`. The mode is set on the file the process opens. WAL and SHM files are not given an explicit mode. Windows: `restrict_permissions` is a no-op. |
| Built-in self-protection | Evaluation only, and path-limited | Rules cover planned install paths such as `/var/lib/shieldops-agent/**` and `ProgramData\ShieldOps\Agent`. They do not cover `/tmp/shieldops-agent` or `%TEMP%\shieldops-agent`. Live mode records `would_deny` and does not block. |
| Device key protection | Not operational | The rule names `identity/` directories. No key is created or stored. |
| Stale status detection | Partial | If the status file says running and the pid is not alive, status exits 2. Tests cover a dead pid. A live unrelated pid is not rejected. |
| Loss accounting | Partial | Linux and Windows add loss to the counter and append `events.lost` to the audit chain. Status can still exit 0 while `lost` is greater than zero. |
| Windows source health | Partial | Windows status exits 2 when `sources.healthy` is false. Loss, malformed records, and unresolved files do not by themselves make status unhealthy. |
| Linux attach health | Partial | Fork, exec, and exit attaches are required. File and connect attaches are optional. Status still writes `"running": true` and does not exit 2 when an optional attach failed. |
| Bounded collector queues | Partial | Windows ETW handoff drops at 8192 events. Linux ring-buffer reserve failure increments loss. The SQLite cap evicts low-priority events only. Denied, `would_deny`, and alerted events are never evicted. |
| Dependency policy | Partial | `Cargo.lock` is used with `--locked`. `cargo-deny` checks advisories, licenses, and sources. CI fuzzes parsers for 60 seconds. |
| Release signing | Missing | No release workflow publishes binaries. |
| LLM outside the decision path | Implemented for this module | The agent-security crates contain no model client. The separate scanner prints Groq text and does not execute it. |

## 7. Attack scenarios

### 7.1 Malicious AI agent attempts to disable ShieldOps

Severity: Critical on the documented default paths. High even on a root-owned state directory, because no service manager protects the process.

Attack path:

1. The operator starts monitoring with the documented state directory: `/tmp/shieldops-agent` on Linux, `%TEMP%\shieldops-agent` on Windows (`agent-security/README.md`, `windows-observation.md`).
2. On Windows, `%TEMP%` is writable by the same user the agent runs as. The agent creates `monitor.stop`.
3. The elevated loop sees the file and exits (`monitor_windows.rs`). The agent does not need Administrator rights to write that file.
4. On Linux, `/tmp/shieldops-agent` is safe only if root created it and the directory is not writable by the agent. If the agent creates the directory first, later root writes leave the directory owned by the agent. The agent can then write `monitor.stop`.
5. There is no systemd, Windows service, or launchd job to restart the collector. There is no backend heartbeat to notice the gap.

`kill` against a root or elevated collector fails for an unprivileged agent. The stop file does not.

Built-in rules do not close this path. They name install directories the running monitor does not use, and observation mode does not block the write.

### 7.2 Local unprivileged attacker exploits the daemon

Severity: High.

There is no network daemon and no IPC listener, so there is no remote parser to attack. The local attack surface is:

- Policy and catalog YAML parsed by `serde_norway` when an operator starts monitoring or runs `policy evaluate`.
- Replay event JSON in `policy evaluate`.
- eBPF and ETW decoding inside the privileged process.
- State-directory files, if the attacker can write them.

A crash in the privileged process stops monitoring. The failure path writes `"running": false` when the process can still write status. A hard kill can leave a stale status file; status then exits 2 if the pid is gone.

Fuzz targets cover policy parse, catalog parse, event evaluation, and redaction. They do not cover ETW or eBPF decoding, state-file handling, or SQLite opening.

No exploit was demonstrated in this audit. The finding is the concentration of parsing and privileged collection in one process, plus unauthenticated local files.

### 7.3 Attacker obtains root or Administrator privileges

Severity: accepted limitation. Do not rate this as a product bug that a later patch can fully close.

A root or Administrator attacker can:

- Stop or kill `shieldops-agent`.
- Replace the binary, policy, catalog, status file, and database.
- Recompute the unkeyed hash chain so `queue verify` succeeds.
- Detach eBPF programs or stop the ETW session.
- Disable auditing in the kernel.

Current documentation already says observation is incomplete. It must also say that a privileged attacker can disable ShieldOps and rewrite local evidence. Local hash verification is not proof against that attacker. Only an off-host copy of the chain head, collected before the compromise, can show later that local records changed.

### 7.4 Attacker compromises the ShieldOps backend

Severity: High as a design requirement. Current exposure: the backend is absent, and the local loader would accept an unsigned policy from any future sender that can write the policy file.

Required property: backend compromise must not permit unsigned policy installation. Today:

- No signature is checked.
- `monitor start --policy` loads whatever file the operator names.
- A higher `version` is enough for `accept_policy` to replace the cached bundle. The version is not signed.

A future backend that can place a file on disk, or that the daemon trusts without a signature, can install any parseable policy. Because live monitoring does not enforce, the immediate effect is a change in what is recorded. The same loader must not be reused when enforcement is added.

The scanner is a separate trust problem. `install.sh` clones `main` and builds it with no signature check. That path can change scanner code. It does not install the agent-security module.

### 7.5 Attacker steals or modifies a device identity

Severity: Medium today, because no identity exists. High before any backend enrollment ships.

Events set `device_id` to `None`. There is no key generation, no TPM or DPAPI storage, and no enrollment. The built-in rule `builtin:protect-device-identity` refers to identity directories that the monitor never creates.

Until a device key exists, there is nothing to steal. Shipping enrollment without protected key storage would create a stealable identity. A copied device key must be treated as device impersonation. Revocation is not implemented.

### 7.6 Attacker modifies local policy files or audit records

Severity: Critical when the database or policy path is writable by the agent. High when those paths are privileged-only, because the chain is unkeyed and incomplete.

Policy:

- The running monitor loads the policy once at start. Editing the file later does not change the in-memory engine.
- The next privileged start loads the file again. If the agent can write the policy path, the next start uses the agent's policy.
- Rollback rejection does not stop that start from evaluating the file. See section 7.11.

Audit records:

- On Unix, a database created by root and chmodded `0600` is not readable by the agent, provided the agent did not create the file first.
- If the agent creates the database path first, the file stays owned by the agent. Root can chmod it, and the owner can chmod it back.
- On Windows, permissions are not restricted. The documented database path under `%TEMP%` is user-writable.
- An attacker who can write the database can edit `audit_chain` and recompute SHA-256 from the genesis hash. `verify_chain` will report success.
- An attacker can edit `events.body` without touching the chain. Verification does not read event bodies.
- An attacker can replace `policy_cache.body`. `active_policy` deserializes that body and does not check it against the `policy.accepted` hash. Live monitoring does not load policy from this cache; the cache is still an integrity gap for any later reader.
- Deleting the newest chain records leaves a shorter valid chain. Without an external record of the last sequence and head, truncation is not detected.

`queue verify` is useful for detecting partial tampering. It is not a tamper-proof log.

### 7.7 Attacker replaces ShieldOps binaries

Severity: Critical for any deployment that runs a binary from a user-writable directory. The documented workflow runs `./target/debug/shieldops-agent`, which the building user can replace.

There is no Authenticode, Developer ID, or Linux package signature check at start. The process does not hash itself. Replacing the binary before the operator runs it with `sudo` or an elevated shell gives the replacement the operator's privilege.

After start, replacing the on-disk binary does not change the already running process. The next start runs the replacement.

### 7.8 Attacker compromises the software update process

Severity: High. No agent-security updater exists, so there is no verified update path to compromise and no verified update path to rely on.

The existing product updater is `install.sh`:

- `curl` of `install.sh` from `main`, piped to bash.
- `git clone --depth 1` of `main`, with no tag or signature check.
- Docker build from that tree.
- Trivy installed in `Dockerfile` by `curl` of a moving `main` install script.

`cargo` builds trust crates.io through the lockfile. That is appropriate for source builds. It is not a signed endpoint update.

A compromised update must be assumed able to replace the monitor binary until signatures are verified before execution.

### 7.9 Attacker sends malicious or malformed IPC messages

Severity: High for the file control channel. There is no classic IPC.

The control messages are files:

| File | Writer check | Reader behavior |
|---|---|---|
| `monitor.stop` | None. Existence is enough. | Privileged loop begins shutdown. |
| `monitor.pid` | None. | `monitor stop` later signals this pid if the process has not exited. The pid is not checked against the ShieldOps executable. |
| `monitor.status.json` | None. | `monitor status` prints the file and exits 0 when it claims running and the pid is alive. |
| `monitor.status.json.tmp` | None. | Status writer renames this path into place. |

Malformed status JSON is treated as not running, and status exits 2. That fail-closed parse is implemented.

A writable state directory lets an unprivileged attacker request stop, and lets a privileged `monitor stop` be pointed at another pid. The stop fallback runs `kill -TERM` on Linux and `taskkill /PID /F` on Windows. It does not confirm the target image name.

Detached start treats an existing `monitor.status.json` as readiness. It does not delete the previous status file first. A leftover or planted status file can make `monitor start` print `monitor started` before the new process has written status.

Collector-to-engine communication is in-process function calls, not messages. There is nothing to authenticate on that path, and there is also no isolation if either side is compromised.

### 7.10 Event floods, resource exhaustion, and monitoring failure

Severity: High.

Implemented limits:

- Windows userspace queue drops at 8192 events and counts the drop.
- Linux counts ring-buffer loss.
- Event argv is truncated before storage.
- SQLite evicts oldest low-priority events above 500,000 and audits the eviction.

Gaps:

- An agent can generate watched-file activity and connect attempts until the collector drops events. Drops are audited, but status can remain successful.
- High-priority events are never evicted. Repeated reads of a watched credential path, attributed to an agent, grow the database without the 500,000 cap.
- `read_argv` reads the entire `cmdline` before truncation.
- Replay `read_line` accepts an unbounded line.
- Linux file and network attach failures are optional. The process continues and status can still report running.
- There is no watchdog. If the process exits, monitoring stays down.
- Loss of events is not the same as a healthy collector. The current status command can still exit 0.

### 7.11 Policy rollback or signature bypass

Severity: High.

Signature bypass is complete: there is no signature to bypass. Any syntactically valid policy file is accepted.

Rollback protection exists only inside `accept_policy`:

- A version less than or equal to the cached version is rejected and audited.
- The same version is rejected.
- Tests in `queue/src/lib.rs` cover this for the queue API.

The live monitors do not honor that rejection:

```text
match queue.accept_policy(&bundle) {
    Ok(()) => {}
    Err(queue::QueueError::PolicyRejected(reason)) => {
        eprintln!("warning: kept active policy ({reason})");
    }
    ...
}
let engine = Engine::new(&bundle, ...)?;
```

The engine is built from the file bundle before or regardless of cache rejection. On rejection the warning says the active policy was kept, while evaluation uses the rejected file. The cached policy is not loaded into the engine. `active_policy()` is implemented and is not called by `monitor start`.

Also:

- The version check does not require the same `policy_id`. A different policy id with a higher version replaces the cache.
- The version is not covered by a signature, so the attacker who can present a policy file chooses the version.
- Offline `policy evaluate --db` has the same warning-and-continue behavior.

### 7.12 Attacker compromises an AI explanation component

Severity: Medium for misleading output. The decision-path requirement is currently met.

The agent-security module has no explanation component. Policy outcomes do not depend on model text.

The repository scanner sends CVE identifiers and descriptions to Groq and prints the returned text (`scanner.py` `ask_groq`, `print_section`). The text is not passed to a shell. `run_trivy` uses a fixed argument vector. A compromised or injected model can mislead a reader. It cannot, through the current scanner code, become the policy authority.

Any future "explain this event" feature must remain display-only. Model output must not select policy, change mode, install software, or run a command.

## 8. Findings

Severity is the effect on the stated goal: one compromised component should not yield unrestricted host access, and unknown security state must not look healthy.

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| T1 | Critical | Documented Windows state and database paths are under the user temp directory. An unprivileged agent can request monitor stop and can modify the audit database. Windows database permission tightening is not implemented. | `windows-observation.md` commands; `main.rs` `resolve_state_dir`; `queue/src/lib.rs` `restrict_permissions` |
| T2 | Critical | The privileged collector, policy engine, redactor, and database writer are one process. Compromise of that process is compromise of the monitor's host privilege. There is no second component boundary. | `monitor.rs`, `monitor_windows.rs`, `Cargo.toml` workspace members |
| T3 | Critical | No binary integrity check. A user-writable `shieldops-agent` binary can be replaced before a privileged start. | No signature verification in `agentctl`; README runs `./target/debug/shieldops-agent` |
| T4 | High | A writable state directory is an unauthenticated stop channel. `monitor stop` can signal a pid taken from an unchecked pid file. | `monitor.rs` `stop`; `monitor_windows.rs` `stop` |
| T5 | High | Live monitoring evaluates a policy even when the queue rejects it as a rollback. The warning claims the active policy was kept. | `monitor.rs` and `monitor_windows.rs` `accept_policy` handling |
| T6 | High | Policies and catalogs are unsigned. Version rollback checks are local and unsigned. | `main.rs` `load_policy`; `queue/src/lib.rs` `accept_policy` |
| T7 | High | `queue verify` does not cover event bodies, and the chain is unkeyed. A writer can recompute a valid chain. Suffix truncation is undetected without an external head. | `verify_chain` |
| T8 | High | Status can exit 0 while events were lost. Linux status does not fail when optional tracepoints failed to attach. Neither platform treats `lost > 0` as degraded. | `monitor.rs` status write and `status`; `monitor_windows.rs` `status` |
| T9 | High | Detached start reports success if any status file already exists. | `start_detached` in both monitor modules |
| T10 | High | No service hardening, dedicated account, or restart. Monitoring exists only while the operator-started process lives. | No unit files or service installer in the repository |
| T11 | High | Self-protection rules do not name the directories the monitor actually uses, and they cannot block. | `policy/src/builtin.rs`; monitor state paths |
| T12 | High | High-priority audit events are never evicted, so an agent can grow the database without bound. | `queue/src/lib.rs` `evict` |
| T13 | High | The separate scanner installer executes unverified code from `main`, and the scanner container mounts the Docker socket. | `install.sh`, `Dockerfile`, generated wrapper |
| T14 | Medium | Unix `0600` does not protect a database file the attacker created first, and WAL sidecars are not explicitly restricted. | `Queue::open`, `restrict_permissions` |
| T15 | Medium | `policy_cache` is not checked against the audit chain when read. | `active_policy` |
| T16 | Medium | Replay input and Linux argv reads are unbounded before later truncation. | `platform/src/lib.rs` `ReplayAdapter::run`; `linux.rs` `read_argv` |
| T17 | Medium | Agent attribution is name-based. Catalog signers and hashes are empty. A renamed binary can avoid `likely` attribution. | `policies/agent-catalog.yaml` |
| T18 | Medium | Device identity, key storage, enrollment, rotation, and revocation are absent. | No identity crate; `device_id: None` |
| T19 | Medium | macOS has no collector, signing, notarization, or system extension. | Workspace members; CI test job only |
| T20 | Low | SQLite `synchronous=NORMAL` can lose recent commits on power failure. | `Queue::init` |
| T21 | Medium | `~/.shieldops/config` is executed by `source` on each scanner invocation. | `install.sh` |

## 9. What must not be claimed

- Do not claim the device is protected because `monitor status` exited 0.
- Do not claim file or network coverage is complete. Both collectors drop paths and syscalls outside their documented set.
- Do not claim enforcement. Live mode records `would_deny` and allows the operation.
- Do not claim the hash chain proves integrity against an attacker who can write the database.
- Do not claim resistance to root, Administrator, or kernel compromise.
- Do not claim backend, dashboard, device identity, or signed updates exist.
- Do not treat a skipped Windows live test as a passed observation test. `PHASE-3-WINDOWS.md` records the elevated live session separately from the Linux build, and it records which Windows checks were not executed.

## 10. Unknown or degraded state

When any of the following is true, the reported state is degraded or untrusted, never fully protected:

- Collector process is not running, or the pid is not the ShieldOps monitor.
- Status file is missing, unreadable, or not valid JSON.
- A required telemetry source is not attached.
- Event loss increased, or the loss counter cannot be read.
- Audit-chain verification failed, or the database cannot be opened.
- Policy signature is missing or invalid, once signing exists. Until signing exists, policy integrity is unverified.
- Binary integrity is unverified.
- The platform has no collector. macOS is in this state today.

The implementation plan for reporting that state is in [`SECURITY-HARDENING-ROADMAP.md`](SECURITY-HARDENING-ROADMAP.md).
