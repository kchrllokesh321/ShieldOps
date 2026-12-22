# ShieldOps AI Agent Security — Phase 0 Repository Audit and Architecture

Status: **Approved.** Decisions: FastAPI backend, purpose-built policy matcher, Linux first.
Phase 1 (Rust core, no OS hooks) is implemented in `agent-security/`; see its README.
Phase 2 adds Linux observation only; coverage and gaps are in `linux-observation.md`.
Phase 3 adds Windows observation only; coverage, limits, and the execution record are in
`windows-observation.md` and `PHASE-3-WINDOWS.md`. Enforcement is still not implemented.
Findings F1–F2 (hard-coded keys) were removed from `Dockerfile` and `.gitignore` in a separate
commit; the keys still have to be revoked at the providers because they remain in git history.

Scope of Phase 0: read-only inspection of the existing repository plus a design for a new,
independent AI Agent Security module. No existing file was modified, no dependency was installed.

---

## 0. Findings that need action before any new work

These are not part of the new module, but they affect it and they are urgent.

| # | Finding | Location | Severity |
|---|---|---|---|
| F1 | A Groq API key (`gsk_Xbd…`) and an NVD API key (`93d2…`) are hard-coded as `ENV` in the image. Anyone who pulls or builds the image can read them with `docker inspect`. | `Dockerfile` lines 20–21 | Critical |
| F2 | A second Groq API key (`gsk_SVqZ…`) is committed as a line in `.gitignore` (first added in commit `aa45eb1`). | `.gitignore` line 8 | Critical |
| F3 | Both are in git history, so deleting the lines is not enough. The keys must be **revoked and rotated** at console.groq.com and nvd.nist.gov; the history rewrite is optional once revoked. | git history | Critical |
| F4 | `shieldops scan --json` prints the ASCII banner and spinner to stdout before the JSON, so the "CI/CD JSON output" is not valid JSON. | `scanner.py` `main()` lines 605–630 | Medium |
| F5 | The README describes a local Ollama + `qwen2.5:0.5b` engine, "no API keys, no data sent anywhere". The code actually calls Groq's cloud API (`llama-3.1-8b-instant`). `docker-compose.yml` still starts an Ollama container that nothing uses. README scoring rules (−10/−5/−2/−1) also differ from the code (−25/−10/−3/−1 with caps). | `Readme.md`, `docker-compose.yml`, `scanner.py` | Medium (trust/privacy claim) |
| F6 | The scanner container gets `/var/run/docker.sock` and `--network host`. Docker socket access is root-equivalent on the host. | `install.sh` lines 357–375 | Medium (by design for Trivy, but relevant to the threat model below) |
| F7 | Supply chain is unpinned: `python:3.11-slim`, Trivy installed by `curl … trivy/main/contrib/install.sh \| sh` from a moving branch, `pip install requests` unpinned, installer builds from `main` HEAD without verification. | `Dockerfile`, `install.sh` | Medium |
| F8 | `~/.shieldops/config` is `source`d by bash, so anything written to that file runs as the user on every `shieldops` call. | `install.sh` lines 148–151, 238–241 | Low–Medium |
| F9 | `fetch_nvd` caches `None` for 7 days on any transient error (timeout, 429), so one network blip hides NVD data for a week. | `scanner.py` lines 130–170 | Low |

Fixing F1–F5 requires modifying existing files, which this phase is not allowed to do. I recommend
a separate, small, approved change for them that does not touch the new module.

---

## 1. Existing repository architecture

### 1.1 Inventory

The repository has exactly six tracked files and 45 commits (latest `348aac5 Update Readme.md`).

| File | Lines | Role |
|---|---|---|
| `scanner.py` | 642 | The entire application: Python 3 CLI |
| `install.sh` | 457 | Bash installer that builds the image and writes a `shieldops` wrapper command |
| `Dockerfile` | ~25 | `python:3.11-slim` + Trivy + `requests`, entrypoint `python scanner.py` |
| `docker-compose.yml` | ~25 | `ollama` service (unused by code) and `scanner` service (profile `scan`) |
| `Readme.md` | ~310 | User documentation (partly out of date, see F5) |
| `.gitignore` | 8 | Ignores, plus a leaked key (F2) |

### 1.2 Answers to the inspection checklist

| Area | What exists |
|---|---|
| Frontend framework | **None.** Terminal output only (ANSI tables). "Team dashboard" is an unchecked README roadmap item. |
| Backend framework | **None.** No server, no HTTP listener. |
| Project structure / entry points | Flat. Entry point `scanner.py:main()` via `ENTRYPOINT ["python", "scanner.py"]`. Host entry point is the generated `/usr/local/bin/shieldops` (or `~/bin/shieldops` on Git Bash) which wraps `docker run`. |
| CLI commands | `scan <image> [--severity …] [--top N] [--offline] [--json]`, `cache clear\|stats`, `version`, plus wrapper-only `uninstall`. Bare `shieldops <image>` is rewritten to `scan`. |
| API routes | **None.** |
| Authentication | **None** for the app. Outbound only: Groq bearer token, optional NVD `apiKey` header, and the user's existing `~/.docker` credentials mounted read-only for private registries. |
| Database models / migrations | **None.** Only a JSON file cache at `~/.shieldops/nvd_cache.json` (7-day TTL, keyed by CVE ID). |
| Docker functionality | Image build in `install.sh:build_image`, wrapper `docker run` with docker socket, `~/.shieldops` and `~/.docker:ro` mounts. Auto-pull of missing images and interactive `docker login` on auth errors. Windows Git Bash path-conversion workaround (`MSYS_NO_PATHCONV=1`, `//var/run/docker.sock`). |
| Trivy functionality | `run_trivy()` shells out to `trivy image --format json --quiet --timeout 5m <image>`; `parse_cves()` flattens `Results[].Vulnerabilities[]` into `{id, pkg, severity, fixed, desc}`. |
| NVD functionality | `fetch_nvd()` queries `services.nvd.nist.gov/rest/json/cves/2.0?cveId=…`, extracts English description, CVSS v3.1 → v3.0 → v2 score/vector/severity, rate-limit sleeps 0.3 s / 0.7 s. |
| AI/LLM integrations | `ask_groq()` → Groq OpenAI-compatible chat completions, model `llama-3.1-8b-instant`, temperature 0.1, 180 max tokens, two-sentence "attack + fix" prompt. Only CVE ID, package, CVSS and NVD description are sent. Output is **displayed text only — never executed.** Ollama is configured in compose but unused. |
| Scoring | `score()`: 100 minus weighted penalty, with floors when CRITICALs exist; `score_label()` buckets. |
| Logging | `print()` to stdout only. No log levels, files, or structured logs. |
| Monitoring | None. |
| Deployment | `curl … install.sh \| bash` → local `docker build` → wrapper script. Compose for development. Image name `lokesh86186/shieldops:latest`. No registry publishing pipeline. |
| Tests | **None.** |
| CI/CD | **None** (no `.github/`, no other CI config). |
| Cross-platform | Linux and macOS via Docker; Windows via Git Bash + Docker Desktop. Python runs only inside the container. |

### 1.3 Data flow today

```text
host: shieldops wrapper (bash)
  ├─ docker image inspect / docker pull / docker login
  └─ docker run lokesh86186/shieldops:latest  (docker.sock, ~/.shieldops, ~/.docker:ro, --network host)
        └─ scanner.py
             ├─ trivy image --format json   (local)
             ├─ NVD REST API                 (public CVE IDs)  → ~/.shieldops/nvd_cache.json
             ├─ Groq chat completions        (public CVE data) → 2-sentence text
             └─ stdout report / JSON
```

---

## 2. Existing files and services that can be reused

The existing code is a single-purpose container-scanning CLI. Very little of it is directly reusable
by a cross-platform endpoint security daemon, and that is fine: the requirement is that the new
module is **independent** and must not break the scanner.

| Existing asset | Reuse | How |
|---|---|---|
| Product name, `shieldops` CLI namespace | Yes | The new tools are named `shieldops-agentd` (daemon) and `shieldops-agent` (control CLI) so they never collide with `shieldops scan`. |
| `~/.shieldops/` per-user directory | Partially | User-level CLI preferences only. Daemon state must **not** live there, because a user-owned directory is writable by the AI agents it is meant to constrain. Daemon state goes in OS system locations (see §4.10). |
| OS detection logic in `install.sh:detect_os` | Pattern only | The new module ships native installers (MSI / pkg / deb+rpm); bash detection is not sufficient for a service install. |
| Docker + compose conventions | Yes | Backend and dashboard ship as their own images and their own compose file under the new module folder; the root `docker-compose.yml` stays untouched. |
| `requests`/Groq integration | No (deliberately) | The policy engine must be deterministic and must not depend on an LLM. An optional, later "explain this event" feature could reuse the Groq pattern, but only as advisory display text, never as a decision input, never producing commands that are executed. |
| Trivy / NVD | Optional later | A dashboard could later show container scan results next to agent activity (e.g. "agent pulled image X; X has 2 CRITICAL CVEs"). That would call the scanner's `--json` output after F4 is fixed. Not part of the first slices. |
| Scoring / severity vocabulary | Yes | Reuse `CRITICAL/HIGH/MEDIUM/LOW` for event and rule severities so the product feels consistent. |
| Tests, CI, backend, DB, auth, logging | Nothing to reuse | They do not exist; the new module must bring them. |

---

## 3. Proposed module folder structure

Everything new lives under one top-level folder, `agent-security/`, plus this document. The scanner
files at the root are not touched.

```text
ShieldOps/
├── scanner.py, install.sh, Dockerfile, docker-compose.yml, Readme.md, .gitignore   (unchanged)
├── docs/
│   └── ai-agent-security/
│       ├── PHASE-0-AUDIT.md            this document
│       └── policy-language.md          policy format reference (threat model and platform matrix stay in §7–§8 here)
└── agent-security/
    ├── README.md
    ├── .gitignore                       target/, node_modules/, *.db, .env
    ├── policies/
    │   ├── schema/policy.schema.json    JSON Schema for the policy bundle
    │   ├── examples/                    observe-default.yaml, protect-secrets.yaml, egress-allowlist.yaml
    │   └── agent-catalog.yaml           known agent signatures (see §4.2)
    ├── daemon/                          Rust cargo workspace
    │   ├── Cargo.toml                   workspace
    │   ├── rust-toolchain.toml
    │   ├── deny.toml                    cargo-deny licence/advisory policy
    │   ├── crates/
    │   │   ├── agentd/                  bin: shieldops-agentd (service entry, supervisor, wiring)
    │   │   ├── agentctl/                bin: shieldops-agent (local admin CLI over IPC)
    │   │   ├── launcher/                bin: shieldops-agent-run (sandboxed launch of an agent)
    │   │   ├── events/                  normalized event model + serde + versioning
    │   │   ├── attribution/             process tree, agent catalog matching, confidence
    │   │   ├── policy/                  deterministic policy engine (parse, compile, evaluate)
    │   │   ├── redact/                  secret / credential redaction
    │   │   ├── queue/                   SQLite event queue, outbox, hash-chained audit log
    │   │   ├── identity/                device keys, enrollment, key storage adapters
    │   │   ├── sync/                    backend client: policy pull, event push, heartbeat
    │   │   ├── ipc/                     authenticated local IPC (UDS / named pipe / XPC bridge)
    │   │   ├── enforce/                 enforcement orchestration + verification
    │   │   ├── platform/                trait definitions shared by all adapters
    │   │   ├── platform-linux/          eBPF (aya), fanotify, audit fallback, cgroup BPF, Landlock, seccomp
    │   │   ├── platform-linux-ebpf/     eBPF programs (no_std, built with aya)
    │   │   ├── platform-windows/        ETW consumer, WFP filter manager, job objects / AppContainer
    │   │   └── platform-macos/          Rust side of ES + NE (FFI / XPC to the Swift extensions)
    │   ├── macos/                       Xcode project: host app + ES system extension + NE system extension (Swift)
    │   ├── packaging/                   msi (WiX), pkg (productbuild + notarization), deb/rpm (cargo-deb, cargo-generate-rpm), systemd/launchd units
    │   └── tests/
    │       ├── fake-agent/              scripted test binary that performs exec/file/network actions
    │       ├── integration/             per-OS end-to-end tests
    │       └── fuzz/                    cargo-fuzz targets (policy parser, event decoders)
    ├── backend/                         see §4.11 for the technology choice
    │   ├── pyproject.toml
    │   ├── Dockerfile
    │   ├── alembic.ini, migrations/
    │   ├── app/
    │   │   ├── main.py
    │   │   ├── api/v1/                  devices.py, enrollment.py, policies.py, events.py, agents.py, audit.py, auth.py
    │   │   ├── models/                  SQLAlchemy models (§5)
    │   │   ├── schemas/                 Pydantic request/response models
    │   │   ├── services/                policy_signing.py, ingest.py, chain_verify.py, rbac.py
    │   │   └── core/                    config.py, security.py, logging.py
    │   └── tests/
    ├── dashboard/                       Next.js + TypeScript + Tailwind + shadcn/ui
    │   ├── package.json
    │   ├── Dockerfile
    │   ├── app/(console)/
    │   │   ├── devices/, devices/[id]/
    │   │   ├── agents/, agents/[id]/
    │   │   ├── policies/, policies/[id]/, policies/[id]/versions/
    │   │   ├── events/, events/[id]/
    │   │   └── audit/
    │   ├── components/, lib/api-client.ts (generated from OpenAPI)
    │   └── tests/e2e/                   Playwright
    ├── api/
    │   └── openapi.yaml                 single source of truth shared by daemon, backend, dashboard
    ├── docker-compose.yml               backend + postgres + dashboard (separate from the root compose)
    └── .github-workflows-proposal/      CI definitions to move into .github/workflows once approved (§9)
```

Why `agent-security/` and not mixing into the root: the root is a flat Python CLI whose installer
`git clone`s the repo and runs `docker build` on the root `Dockerfile`. Keeping the new module in a
subfolder with its own build files guarantees the scanner image and installer behave exactly as
before. The root `Dockerfile` copies only `scanner.py`, so new folders do not change the image.
One side effect is that the installer's shallow clone gets bigger; a root `.dockerignore` (a new
file) would keep the Docker build context small, and it changes nothing else.

---

## 4. Component-level technical architecture

### 4.1 Overview

```text
                         ┌────────────────────────── backend (optional, online) ───────────────────────────┐
                         │  enrollment · signed policy bundles · event ingest · audit verify · RBAC · API  │
                         └───────────────▲───────────────────────────────┬─────────────────────────────────┘
                                         │ mTLS, device-signed batches   │ Ed25519-signed policy bundles
┌──────────────────────── device ────────┼───────────────────────────────┼─────────────────────────────────┐
│                                        │                               │                                 │
│  shieldops-agentd  (root / LocalSystem / launchd daemon; independent of any AI app or LLM)              │
│  ┌───────────────┐   ┌──────────────┐   ┌───────────────┐   ┌──────────────┐   ┌──────────────────────┐ │
│  │ platform      │──▶│ normalizer + │──▶│ attribution   │──▶│ policy engine│──▶│ decision router      │ │
│  │ adapters      │   │ redaction    │   │ (process tree,│   │ (determin-   │   │  observe → record    │ │
│  │ Linux/Win/mac │   └──────────────┘   │  catalog,     │   │  istic,      │   │  enforce → adapter   │ │
│  │  · process    │                      │  confidence)  │   │  offline)    │   │  verify → audit      │ │
│  │  · file       │◀─────────────── enforcement hooks (sync verdicts) ───────────┘                      │ │
│  │  · network    │                                                                                     │ │
│  └───────────────┘   ┌──────────────────────────────────────────┐   ┌───────────────┐                  │ │
│                      │ SQLite: events, decisions, audit chain,  │──▶│ sync client   │──────────────────┘ │
│                      │ policy cache, outbox                     │   └───────────────┘                    │
│                      └──────────────────────────────────────────┘                                        │
│  shieldops-agent (admin CLI) ── authenticated IPC (peer-credential checked) ──▶ agentd                   │
│  shieldops-agent-run -- <agent cmd>  (optional sandboxed launch: Landlock/seccomp, Job/AppContainer)    │
│                                                                                                          │
│  AI applications (Claude Code, Cursor, Codex CLI, Aider, Copilot agent, Ollama clients, …) run as the   │
│  normal user and have no write access to the daemon, its policy, its database, or its IPC admin role.  │
└──────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 4.2 Agent discovery and process attribution (`crates/attribution`)

Goal: for every event, answer "which AI agent, if any, caused this?" with an explicit confidence.

Signals, strongest first:

1. **Launch provenance** — the process was started by `shieldops-agent-run`, which registers the PID
   (and on Linux a dedicated cgroup) with the daemon before exec. Confidence `confirmed`.
2. **Code identity** — executable hash (SHA-256), plus code-signing identity where the OS provides it:
   Authenticode publisher (Windows), Team ID + signing ID (macOS), package ownership via dpkg/rpm
   database (Linux, weaker). Matched against `policies/agent-catalog.yaml`.
3. **Executable and argv shape** — e.g. `node …/@anthropic-ai/claude-code/cli.js`, `codex`,
   `aider`, Cursor helper processes, VS Code extension hosts running Copilot agent mode. Confidence
   `likely`, because interpreters (`node`, `python`) are shared and argv is attacker-controlled.
4. **Ancestry** — descendants of an attributed process inherit the attribution (a shell spawned by
   an agent is the agent's action). Tracked from exec/fork events, keyed by
   `(pid, start_time)` to survive PID reuse; on Windows also by process creation time, on macOS by
   audit token (pid + pidversion).
5. **Environment markers** — e.g. variables some agents set in child shells. Used only as a
   supporting hint, never alone, because any process can set them.

Confidence levels and conservative handling:

| Level | Meaning | Policy treatment |
|---|---|---|
| `confirmed` | launched via launcher, or signed binary matching the catalog | agent's assigned policy |
| `likely` | name/argv/ancestry match without signature | agent's assigned policy (same as confirmed for deny rules; never eligible for allow-list exceptions that require `confirmed`) |
| `none` | full ancestry observed, no agent in it (an ordinary user or system process) | agent rules do not apply; not recorded |
| `unknown` | ancestry gap (daemon started after the process, missed events) | **never treated as trusted**: never receives `allow` exceptions; `applies_to_unknown: true` rules apply; when a `deny` rule would have matched had it been an agent, the decision is raised to at least `alerted` and recorded for review. Blocking unknown processes is opt-in per rule so tools started before the daemon are not broken |

*Phase 1 note:* the original draft had separate `unknown` (no match) and `lost` (gap) levels.
Implementation showed that treating every unmatched process conservatively would alert on
ordinary user activity (e.g. the user's own `ssh` reading `~/.ssh`), so a fully observed
non-agent process is now `none`, and `unknown` is reserved for real attribution gaps.

Discovery also runs periodically (process snapshot) so agents already running when the daemon
starts are found and marked `unknown`/`likely` rather than silently ignored.

### 4.3 Platform adapters (`crates/platform*`)

All adapters implement one trait so the core is OS-independent:

```rust
trait PlatformAdapter {
    fn capabilities(&self) -> CapabilitySet;               // what this host can monitor / enforce, detected at runtime
    fn start_monitoring(&mut self, sink: EventSink) -> Result<()>;
    fn install_enforcement(&mut self, plan: &EnforcementPlan) -> Result<AppliedEnforcement>;
    fn remove_enforcement(&mut self, id: EnforcementId) -> Result<()>;
    fn verify(&self, applied: &AppliedEnforcement) -> VerificationResult;
}
```

`CapabilitySet` is reported to the backend and shown in the dashboard per device, so the product
never claims a protection the host cannot provide (e.g. "network enforcement: yes, file
enforcement: monitoring only — BPF LSM not enabled").

### 4.4 Event collection

Normalized event model (`crates/events`), versioned, one envelope for all OSes:

```text
Event {
  id: UUIDv7, device_id, ts (monotonic + wall clock), seq,
  kind: process.exec | process.exit | file.open | file.write | file.rename | file.delete |
        net.connect | net.listen | net.dns,
  actor: { pid, ppid, start_time, exe_path, exe_sha256, signer, user, cgroup/job/session },
  attribution: { agent_id | null, confidence, chain: [pid…] },
  object: { path | (dst_ip, dst_port, proto, hostname?) | child exe },
  redacted_argv: [string],          // after redaction, truncated
  decision_ref: decision_id | null,
  source: ebpf | fanotify | audit | etw | wfp | es | ne | poll
}
```

Collection rules: never read file contents; never collect environment variable values (names
only, and only for attribution); argv is redacted (§4.6) before it touches disk; per-process rate
limiting and aggregation (e.g. 10 000 reads of the same file become one counted event).

### 4.5 Deterministic local policy engine (`crates/policy`)

- **No LLM, no network, no randomness** in the decision path. The same policy + same event always
  yields the same decision. This is the mechanism that makes "enforce independently of the AI
  application and LLM" true.
- Policy bundle = signed YAML/JSON document, validated against `policy.schema.json`, compiled at
  load time into indexed matchers (path tries / globsets, CIDR tries, hash sets).
- Rule shape:

  ```yaml
  - id: deny-ssh-keys
    subjects: { agents: ["*"], applies_to_unknown: true }
    actions: [file.open, file.write, file.rename, file.delete]
    objects: { paths: ["~/.ssh/**", "~/.aws/credentials", "~/.config/gcloud/**"] }
    effect: deny            # allow | deny | audit | alert
    severity: HIGH
  ```

- Precedence: built-in self-protection rules (not removable) → explicit `deny` → explicit `allow`
  → `audit` → mode default. More specific subject wins only within the same effect level, so an
  allow can never override a deny.
- Bounded evaluation time (target p99 < 50 µs per event), required because macOS ES AUTH events
  and fanotify permission events block the caller until we answer.
- Engine choice: a small purpose-built matcher, with the option of embedding
  [Cedar](https://www.cedarpolicy.com/) (Rust-native, deterministic, analyzable) for the
  subject/attribute logic. Decision point for approval — see §12.
- Offline: the last valid signed bundle is cached in SQLite and evaluated with no backend
  connection. If no bundle has ever been received, the built-in default (observe-only plus
  self-protection) applies.

### 4.6 Redaction (`crates/redact`)

Applied at collection time, before queueing, before upload:

- Known token formats: `gsk_…`, `sk-…`, `sk-ant-…`, `ghp_/gho_/github_pat_…`, `xox[abpr]-…`,
  `AKIA…`/`ASIA…`, `AIza…`, JWTs, PEM private key blocks, `Bearer …`, URL userinfo
  (`https://user:pass@`).
- Flag-based: values following `--password`, `--token`, `--api-key`, `-p` for known tools, and
  `KEY=value` pairs where the key matches `(?i)(secret|token|passw|api[_-]?key|credential)`.
- High-entropy string heuristic for anything longer than 20 characters.
- Replaced with `«redacted:<type>:<first 4 chars of SHA-256>»` so identical secrets can be
  correlated without being recoverable.
- Unit-tested against a corpus that includes the exact key formats found in this repo (F1, F2).

### 4.7 Observation and enforcement modes

| | Observation (default) | Enforcement |
|---|---|---|
| Default for new devices | **yes** | no; must be explicitly set per device or device group by an admin |
| Hooks used | notify-only sources | synchronous verdict hooks where available |
| Effect of `deny` rule | recorded as `would_deny` | operation blocked, then verified and audited |
| Failure behaviour | n/a | **fail-open per operation** with an alert by default (a crashed daemon must not brick the machine); optional `fail_closed` for specific rules such as secret paths, only where the OS mechanism supports it |
| Per-rule override | rules can be `audit` in an enforcing policy | rules can be forced to `observe` (dry-run a new rule on enforcing devices) |

Mode changes are themselves signed policy changes and appear in the audit history.

### 4.8 Enforcement, verification and audit (`crates/enforce`, `crates/queue`)

Every enforced decision produces a record:

```text
Decision { id, event_id, rule_id, policy_version, policy_hash, mode, effect,
           mechanism (fanotify_perm | bpf_lsm | cgroup_connect | wfp_filter | es_auth | ne_filter | landlock | seccomp),
           mechanism_result (e.g. EPERM returned, ES_AUTH_RESULT_DENY, WFP filter id 0x…),
           verification: verified | unverified | failed, verification_detail }
```

Verification means checking, by an independent signal, that the block actually happened:
- file: no subsequent `file.write`/`rename` for that path by that process; file hash/mtime unchanged;
- network: no established-connection event for that 5-tuple; for WFP, the filter is present and
  matched (`FWPM_NET_EVENT` classify-drop);
- exec: no `process.exec` with that image under that parent.

The local audit log is **hash-chained** (`hash_n = SHA-256(hash_{n-1} || canonical(record_n))`)
and periodically signed with the device key. The backend verifies the chain on ingest and raises an
alert on gaps or mismatches (tampering, lost data, or daemon downtime).

### 4.9 Device identity and secure policy distribution (`crates/identity`, `crates/sync`)

1. Admin creates a **one-time, short-lived enrollment token** in the dashboard (scoped to a device group).
2. Daemon generates an **Ed25519 device key pair** stored in the strongest available store: TPM 2.0 /
   Windows CNG Platform Crypto Provider, macOS Keychain (Secure Enclave where possible), Linux
   TPM 2.0 if present, else a root-only `0600` file.
3. Daemon sends public key + host facts + capability set + token; backend returns `device_id`, a
   device certificate for mTLS, and the **policy-signing public key**, which the daemon pins.
4. Policy bundles are signed by a dedicated policy-signing key (separate from TLS keys, ideally in a
   KMS/HSM). The daemon accepts a bundle only if the signature is valid, the bundle targets this
   device/group, and its version is **strictly greater** than the cached one (rollback protection).
5. Event batches are signed by the device key and carry sequence numbers (replay protection,
   idempotent ingest).

Policies can only restrict, observe or alert. There is no policy construct that makes the daemon
run a command, so a compromised backend cannot use policy distribution for remote code execution.

### 4.10 Local SQLite event queue (`crates/queue`)

- `rusqlite` with the bundled SQLite, WAL mode, `synchronous=NORMAL`, single writer task.
- Location (root/SYSTEM-only ACLs): `/var/lib/shieldops-agent/` (Linux),
  `C:\ProgramData\ShieldOps\Agent\` (Windows), `/Library/Application Support/ShieldOps/Agent/` (macOS).
- Tables: `events`, `decisions`, `audit_chain`, `policy_cache`, `outbox`, `kv` (device state).
- Size cap (default 512 MB) with priority-based eviction: decisions and audit records are never
  evicted before upload; low-severity observation events are aggregated first, then dropped with a
  counted `events_dropped` record so data loss is visible.
- Uploads in batches with exponential backoff; works indefinitely offline.

### 4.11 Backend APIs and database (`agent-security/backend`)

The repository has no backend, so a technology must be chosen. Proposal: **Python FastAPI +
SQLAlchemy 2 + Alembic + PostgreSQL** (SQLite for local development), because the existing project
is Python and the team already maintains Python. OpenAPI generated by FastAPI is checked against
`agent-security/api/openapi.yaml`. Alternative: a Rust (axum) backend sharing the `events`/`policy`
crates with the daemon. Decision point — see §12.

Authentication (new — none exists today):
- Devices: mTLS with the enrollment-issued certificate plus device-key signatures on batches.
- Dashboard users: OIDC (any IdP) with a local bootstrap admin for self-hosting; RBAC roles
  `viewer`, `analyst`, `policy_admin`, `owner`. Policy publishing requires `policy_admin` and is
  audited; optional two-person approval for switching a group to enforcement.

### 4.12 Dashboard (`agent-security/dashboard`)

Proposal: Next.js + TypeScript + Tailwind + shadcn/ui, talking only to the backend API.

| Page | Content |
|---|---|
| Devices | list with OS, daemon version, mode, last seen, capability matrix (monitor vs enforce per category), health; detail page with timeline |
| Agents | catalog of known agents, observed instances per device, attribution confidence breakdown, unknown-attribution queue for review |
| Policies | list, editor with schema validation, diff between versions, dry-run ("what would this rule have blocked in the last 7 days" evaluated against stored events), publish, assign to groups, mode toggle |
| Events | filterable stream (device, agent, kind, decision, severity), event detail with process chain and redacted argv |
| Audit history | admin actions + enforcement decisions with verification status, chain-integrity status per device, export |

---

## 5. Database schema proposal (backend, PostgreSQL)

```text
organizations        (id uuid pk, name, created_at)
users                (id uuid pk, org_id fk, email unique, display_name, oidc_subject, role, created_at, disabled_at)
device_groups        (id uuid pk, org_id fk, name, mode enum('observe','enforce') default 'observe', created_at)
enrollment_tokens    (id uuid pk, org_id fk, group_id fk, token_hash, expires_at, used_at, created_by fk users)
devices              (id uuid pk, org_id fk, group_id fk, hostname, os enum('windows','linux','macos'), os_version,
                      kernel_version, arch, daemon_version, public_key bytea, cert_fingerprint,
                      capabilities jsonb, effective_mode, policy_version_applied, last_seen_at,
                      last_seq bigint, chain_head_hash bytea, status enum('active','stale','revoked'), enrolled_at)
agents               (id uuid pk, org_id fk null (null = built-in catalog), slug, display_name, vendor,
                      match_rules jsonb, created_at)
agent_instances      (id uuid pk, device_id fk, agent_id fk null, exe_path, exe_sha256, signer,
                      confidence enum('confirmed','likely','none','unknown'), first_seen_at, last_seen_at)
policies             (id uuid pk, org_id fk, name, description, created_by fk, created_at, archived_at)
policy_versions      (id uuid pk, policy_id fk, version int, body jsonb, body_sha256, signature bytea,
                      signing_key_id, created_by fk, created_at, published_at)     -- immutable once published
policy_assignments   (id uuid pk, policy_version_id fk, group_id fk, assigned_by fk, assigned_at)
events               (id uuid pk (UUIDv7), device_id fk, ts timestamptz, seq bigint, kind, severity,
                      agent_instance_id fk null, confidence, actor jsonb, object jsonb, redacted_argv text[],
                      decision_id null, source, received_at)                          -- partitioned by month on ts
enforcement_decisions(id uuid pk, device_id fk, event_id, rule_id, policy_version_id fk, mode, effect,
                      mechanism, mechanism_result, verification enum('verified','unverified','failed'),
                      verification_detail jsonb, ts)
device_audit_chain   (device_id fk, seq bigint, record_hash bytea, prev_hash bytea, signature bytea null,
                      verified bool, pk(device_id, seq))
admin_audit_log      (id bigserial pk, org_id fk, actor_user_id fk null, actor_device_id fk null, action,
                      target_type, target_id, before jsonb, after jsonb, ip, user_agent, ts,
                      prev_hash bytea, hash bytea)                                     -- append-only, hash-chained
heartbeats           (device_id fk, ts, queue_depth, dropped_events, daemon_health jsonb)  -- retention-limited
```

Indexes: `events(device_id, ts desc)`, `events(agent_instance_id, ts)`, `events(kind, ts)`,
`enforcement_decisions(device_id, ts)`, GIN on `events.object` for path/host search.
Retention: configurable per org; `events` partitions dropped by age, decisions and audit retained longer.
Migrations: Alembic, one revision per phase; no destructive migrations without a down path.

Device-local SQLite schema mirrors `events`, `enforcement_decisions` (as `decisions`) and
`device_audit_chain`, plus `policy_cache(version, body, signature, received_at)` and
`outbox(batch_id, payload, attempts, next_attempt_at)`.

---

## 6. API endpoint proposal (`/api/v1`)

Device-facing (mTLS + device signature):

| Method | Path | Purpose |
|---|---|---|
| POST | `/enroll` | exchange enrollment token + public key + facts for device id, cert, policy-signing key |
| POST | `/devices/{id}/heartbeat` | health, capabilities, applied policy version, queue depth |
| GET | `/devices/{id}/policy?since_version=N` | latest signed bundle for the device (304 if unchanged) |
| POST | `/devices/{id}/events:batch` | signed, sequenced batch of events + decisions + audit chain segment (idempotent by batch id) |
| POST | `/devices/{id}/rotate-key` | key rotation signed by the old key |

User-facing (OIDC session/bearer, RBAC):

| Method | Path | Role |
|---|---|---|
| GET | `/devices`, `/devices/{id}` | viewer |
| PATCH | `/devices/{id}` (group, revoke) | policy_admin |
| POST/GET | `/device-groups`, PATCH `/device-groups/{id}` (incl. mode) | policy_admin |
| POST | `/enrollment-tokens` | policy_admin |
| GET | `/agents`, `/agents/{id}`, `/agent-instances?device_id=&confidence=` | viewer |
| POST/PATCH | `/agents` (custom catalog entries) | policy_admin |
| GET/POST | `/policies`, GET `/policies/{id}` | viewer / policy_admin |
| POST | `/policies/{id}/versions` (draft), POST `/policies/{id}/versions/{v}:validate` | policy_admin |
| POST | `/policies/{id}/versions/{v}:dry-run` (evaluate against stored events) | analyst |
| POST | `/policies/{id}/versions/{v}:publish`, POST `/policy-assignments` | policy_admin |
| GET | `/events?device=&agent=&kind=&decision=&from=&to=&cursor=` | analyst |
| GET | `/events/{id}` | analyst |
| GET | `/decisions?verification=failed&…` | analyst |
| GET | `/audit?…`, GET `/devices/{id}/chain-status` | analyst |
| GET | `/me`, POST `/auth/oidc/callback`, POST `/auth/logout` | any |

Cross-site write protection: state-changing user endpoints reject requests whose
`Sec-Fetch-Site` header is present and not `same-origin`/`none`, in addition to SameSite cookies.

Local daemon IPC (not HTTP; Unix socket `/run/shieldops-agent.sock`, named pipe
`\\.\pipe\shieldops-agent`, XPC on macOS). Caller identity is taken from the OS (SO_PEERCRED /
pipe client token / audit token), not from anything the caller sends:

| Command | Allowed caller |
|---|---|
| `status`, `capabilities`, `events tail` (redacted) | any local user (own events only) or admin |
| `policy show`, `policy evaluate --event file.json` (offline test) | any local user |
| `mode set`, `policy load --signed bundle` (offline/air-gapped devices), `enroll`, `uninstall` | root / Administrators / admin group **and** not an attributed agent process or descendant |

---

## 7. Cross-platform implementation feasibility

Legend: **M** = monitoring only (sees the action, cannot stop it), **E** = can actually block,
**L** = only for agents started through `shieldops-agent-run` (cannot be applied to an already
running process).

### 7.1 Windows

| Mechanism | Capability | Requirements and limits |
|---|---|---|
| ETW kernel providers (`Microsoft-Windows-Kernel-Process`, `-Kernel-File`, `-Kernel-Network`, DNS-Client) | **M** — process start/stop, file create/write/delete/rename, TCP/UDP connect/accept, DNS | Administrator/LocalSystem; user-mode real-time session (e.g. `ferrisetw` crate). Asynchronous and lossy under load (buffer drops must be counted). The `Microsoft-Windows-Threat-Intelligence` provider needs a PPL/ELAM-signed service and is **not** feasible for this project. |
| Windows Filtering Platform, user-mode filters (`FwpmFilterAdd0` at `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`, `ALE_AUTH_RECV_ACCEPT`) | **E** — block/allow outbound and inbound connections by application path (App ID), remote address/port, user SID | Administrator; **no kernel driver needed**. Granularity is per executable path, not per PID, so blocking `node.exe` affects every Node process unless agents are launched from a distinct copy/path or via the launcher. Dynamic sessions are removed if the service dies (good for fail-open, bad for tamper resistance; persistent filters are an option). Drops are visible through `FWPM_NET_EVENT` for verification. |
| WFP callout driver | **E**, per-process/flow | Kernel driver: EV certificate + Microsoft attestation signing, HVCI compatibility. Out of scope for early phases. |
| File and process-start **blocking** | **E only with a kernel minifilter / `PsSetCreateProcessNotifyRoutineEx` driver** | Same signing burden as above. Without a driver, user mode can only: run the agent in a **Job object** (child-process limits, kill-on-close) and/or an **AppContainer / restricted token** with explicit file capabilities (**L**); set NTFS ACL deny ACEs on protected paths for the agent's identity (coarse, **L**); or react after the fact by terminating a process (detection + response, **not** prevention). |
| AppLocker / WDAC | **E** for executable launch | Admin-managed system policy, edition-dependent (WDAC everywhere on supported Windows; AppLocker on Enterprise/Education), coarse, not per-agent. Mention as an optional integration, not a core mechanism. |

Realistic Windows target: full monitoring via ETW; **network enforcement via WFP user-mode
filters**; file/exec enforcement only for agents launched through the launcher (AppContainer/Job)
until a signed driver is justified.

### 7.2 Linux

| Mechanism | Capability | Requirements and limits |
|---|---|---|
| eBPF tracing (tracepoints `sched_process_exec/exit`, `sys_enter_openat`/fentry on `security_file_open`, `inet_sock_set_state`, `tcp_connect`) | **M** — exec, open, write, rename, unlink, connect, accept | Root or `CAP_BPF` + `CAP_PERFMON` (+ `CAP_SYS_RESOURCE` on older kernels). CO-RE needs kernel BTF (`/sys/kernel/btf/vmlinux`, common on 5.4+ distro kernels); ring buffer needs 5.8+. Use `aya` (pure Rust). Must handle lost events and verifier differences across kernels. |
| BPF LSM (`lsm/file_open`, `lsm/bprm_check_security`, `lsm/socket_connect`) | **E** — synchronous deny of open/exec/connect in kernel | Kernel 5.7+ with `CONFIG_BPF_LSM=y` **and** `bpf` in the active LSM list (`lsm=` boot parameter). Not enabled by default on many distributions, so it must be detected at runtime and reported as a capability. |
| cgroup BPF (`cgroup/connect4`, `connect6`, `sendmsg4/6`) | **E** — block network connects for all processes in a cgroup | Kernel 4.17+, cgroup v2. Excellent fit for agents launched by the launcher into their own cgroup (**L**) or for systemd-managed agent services. |
| fanotify permission events (`FAN_OPEN_PERM`, `FAN_OPEN_EXEC_PERM`, `FAN_ACCESS_PERM`) | **E** — allow/deny file opens and execs from user space | `CAP_SYS_ADMIN`; whole-filesystem marks (`FAN_MARK_FILESYSTEM`, 4.20+). Caller blocks until we respond, so latency and daemon liveness matter; does not cover rename/unlink blocking. Good portable fallback for file enforcement when BPF LSM is missing. |
| Linux audit (netlink, multicast reader) | **M** — syscall audit records | Overlaps with `auditd`; unicast socket is exclusive, the multicast group (3.16+) can be shared. Higher overhead; fallback when eBPF is unavailable (old kernels, restricted environments). |
| Landlock | **E**, **L** — unprivileged filesystem restrictions; TCP bind/connect restrictions from ABI v4 (kernel 6.7) | A process can only restrict **itself** (and its future children), so it is applied by `shieldops-agent-run` before exec. Cannot be attached to an already-running agent. |
| seccomp-bpf | **E**, **L** — syscall allow/deny (e.g. forbid `ptrace`, `bpf`, `mount`, `kexec_load`, raw sockets) | Applied before exec by the launcher. Not suitable for path-based decisions; seccomp user-notify (5.0+) has time-of-check/time-of-use races on pointer arguments and must not be used as a security boundary for paths. |

Realistic Linux target: full monitoring via eBPF (audit fallback); **network enforcement via
cgroup BPF** (and BPF LSM where enabled); **file/exec enforcement via BPF LSM or fanotify**;
strongest isolation for launcher-started agents via Landlock + seccomp + dedicated cgroup.

### 7.3 macOS

| Mechanism | Capability | Requirements and limits |
|---|---|---|
| Endpoint Security, NOTIFY events (`ES_EVENT_TYPE_NOTIFY_EXEC/FORK/EXIT/OPEN/WRITE/RENAME/UNLINK`) | **M** | Requires the `com.apple.developer.endpoint-security.client` entitlement, which Apple grants **on request and approval**; packaged as a System Extension inside a notarized, Developer ID–signed app; user (or MDM) must approve the extension and grant Full Disk Access. Cannot be tested on stock CI runners without the entitlement (development requires SIP disabled on a test machine/VM). |
| Endpoint Security, AUTH events (`ES_EVENT_TYPE_AUTH_EXEC/OPEN/RENAME/UNLINK/CREATE/…`) | **E** — synchronous allow/deny in kernel | Same entitlement. Each AUTH message has a **deadline**; missing deadlines repeatedly gets the client killed by the system. Requires response caching and a fast, bounded policy engine (§4.5). Muting of the daemon's own paths is required to avoid feedback loops. |
| Network Extension, content filter (`NEFilterDataProvider`) | **E** — allow/drop network flows with the source app's audit token / signing identifier | `com.apple.developer.networking.networkextension` (content-filter-provider) entitlement, system extension, user/MDM approval. Written in Swift; Rust daemon talks to it via XPC. Per-app attribution is good (signing identifier), per-child-process attribution needs mapping through the audit token PID to our process tree. |
| Sandbox profiles (`sandbox-exec`) | **E**, **L** | Deprecated interface with no stability guarantee; acceptable only as a best-effort launcher option, not a core mechanism. |
| Fallback without entitlements | **M**, degraded | Periodic process snapshots (`libproc`) and `lsof`-style socket listing. Coarse and lossy; clearly labelled "limited monitoring" in the capability matrix. |

Realistic macOS target: start the Apple entitlement requests **early** (they gate everything);
monitoring and enforcement both come from ES + NE once granted; until then macOS has only
degraded polling-based monitoring.

### 7.4 Monitoring vs enforcement summary

| Category | Windows | Linux | macOS |
|---|---|---|---|
| Process monitoring | ETW (M) | eBPF / audit (M) | ES notify (M, entitlement) |
| Process exec blocking | launcher only (Job/AppContainer) — kernel driver later | BPF LSM or fanotify exec-perm (E); seccomp/Landlock (L) | ES AUTH_EXEC (E, entitlement) |
| File monitoring | ETW (M) | eBPF / audit / fanotify (M) | ES notify (M) |
| File blocking | launcher only (AppContainer/ACL) — minifilter later | BPF LSM or fanotify open-perm (E); Landlock (L) | ES AUTH_OPEN/RENAME/UNLINK (E) |
| Network monitoring | ETW + WFP net events (M) | eBPF (M) | NE filter / ES (M) |
| Network blocking | WFP user-mode filters, per-exe path (E) | cgroup BPF (E, per cgroup); BPF LSM (E); Landlock v4 (L) | NE content filter (E) |

### 7.5 What this module cannot do (explicitly out of scope / not claimed)

- It does **not** intercept actions that AI services execute **in the cloud** (hosted coding agents,
  ChatGPT/Claude web tools, Copilot cloud agents, CI-hosted agents). It can only see the local
  device's network connections to those services.
- Browser-based agents are attributed to the browser process; individual tabs/extensions cannot
  be distinguished reliably.
- An agent running as root/Administrator, or a user who deliberately grants an agent admin rights,
  can defeat user-space protections. The daemon detects and alerts on known tampering paths, but
  does not claim to be tamper-proof against an administrator.
- Actions performed through a **privileged intermediary** (the Docker daemon via
  `/var/run/docker.sock`, `sudo`, a system service, an IDE's own privileged helper) are
  attributed to that intermediary unless the request chain is visible. Access to the Docker socket
  itself can be monitored and denied.
- Processes inside containers/VMs are only visible as host processes where the host kernel exposes
  them (Linux containers yes, with namespace mapping; VMs no).
- Interception is limited to supported OS operations: process execution, file-system operations
  and network connections. Clipboard, screen capture, keystroke injection and GUI automation are
  not covered in this design.

---

## 8. Security threat model

Assets: the user's secrets and source code, the integrity of policies and audit data, the
availability of the device, and the privacy of recorded activity.

Trust boundaries: AI application (untrusted) ↔ OS kernel ↔ daemon (trusted, privileged) ↔ admin
CLI (trusted only after OS-level admin check) ↔ backend (trusted for policy, verified by signature)
↔ dashboard users (RBAC).

| Threat | Example | Mitigation |
|---|---|---|
| Agent disables the daemon | `kill`, `systemctl stop`, `sc stop`, `launchctl unload` | Daemon runs as root/SYSTEM; agents run as the user. Service DACL denies stop to non-admins (Windows); systemd unit + polkit (Linux); ES denies signals/unload to our processes (macOS). Heartbeat gaps alert in the backend. Built-in non-removable self-protection rules deny agent access to daemon binaries, units, config and DB. |
| Agent edits its own policy | writes to policy cache, injects a bundle over IPC | Policy files and DB root-only; bundles must be signed by the pinned key; IPC admin commands require an OS-verified admin caller **that is not an attributed agent or a descendant of one**. |
| Policy rollback / replay | restore an older permissive bundle | Monotonic version check; signed version number; audit entry on every change. |
| Agent asks the user to elevate | agent prompts "run `sudo shieldops-agent mode set observe`" | Mode changes from the local CLI require interactive admin authentication and are audited and reported to the backend; optional backend lock makes local mode changes impossible on managed devices. |
| Attribution evasion | rename binary, copy `node`, double-fork, `setsid`, `nohup`, launch via `at`/cron/systemd-run/scheduled task, use another interpreter | Hash- and signature-based identity, ancestry by `(pid,start_time)`, watching scheduler entry points (cron, `systemd-run`, `schtasks`, launchd plist writes) as sensitive actions, `unknown`-confidence rules for protected resources. |
| Confused deputy | agent asks Docker, an IDE helper or a system service to act for it | Monitor and optionally deny agent access to the Docker socket and other privileged IPC endpoints; documented limitation (§7.5). |
| TOCTOU | symlink swap between check and use | Kernel-level hooks (BPF LSM, fanotify, ES AUTH) decide on the opened object, not the user-supplied path; seccomp user-notify not used for path decisions. |
| Event flooding / DoS | agent generates millions of file events | In-kernel filtering and aggregation, per-process rate limits, bounded queue with counted drops, response caching for AUTH events. |
| Daemon crash or deadline miss | ES client killed, fanotify waiting | Fail-open with alert by default; watchdog restart; bounded evaluation time; fail-closed only for explicitly chosen rules on mechanisms that support it. |
| Local DB tampering | edit SQLite to remove evidence | Root-only ACLs; hash-chained audit log verified by the backend; gaps raise alerts. |
| Secrets in telemetry | API keys in argv or URLs | Redaction at collection time; no file contents or env values collected; tests with real key formats. |
| Backend compromise | attacker publishes malicious policy | Policies can only restrict/observe (no command execution); policy-signing key separated from the web tier (KMS/HSM, optional two-person publish); mass "deny everything" is the worst case and is detectable. |
| Stolen device identity | copy device key to another host | Hardware-backed keys where available; certificate revocation; heartbeat facts mismatch detection. |
| Malicious enrollment | reuse a leaked token | One-time, short-lived, group-scoped tokens stored hashed. |
| LLM-driven decisions | prompt injection influences enforcement | No LLM anywhere in the decision path; any future AI explanation feature is display-only and never produces executed commands. |
| Privacy over-collection | recording everything the user does | Collection scoped to attributed agent activity plus protected-resource access; retention limits; per-org data controls. |
| Supply chain | compromised crate or npm package | `cargo-deny`, `cargo-audit`, lockfiles, pinned base images by digest, signed release artefacts (Authenticode, Developer ID + notarization, signed deb/rpm repos), SBOMs. |

---

## 9. Testing and validation strategy

| Layer | What | Tooling |
|---|---|---|
| Policy engine | unit tests, golden decision tables, property tests (determinism, "deny always beats allow", monotonic versions), performance budget (p99 per event) | `cargo test`, `proptest`, `criterion` |
| Parsers / decoders | fuzzing of policy YAML/JSON, event decoders, IPC messages | `cargo-fuzz` |
| Redaction | corpus of real secret formats (incl. the formats leaked in F1/F2), false-positive corpus | unit tests |
| Attribution | synthetic process trees, PID reuse, double-fork, renamed binaries | unit + integration |
| Platform adapters | per-OS integration tests driven by `tests/fake-agent` (scripted exec/open/write/connect), asserting events, decisions and **verification records** | Linux: privileged VMs across kernel versions (5.4, 5.15, 6.1, 6.8) with/without BPF LSM; Windows: Windows Server/11 VMs as admin; macOS: dedicated test Macs/VMs with entitlements (cannot run on stock hosted runners) |
| Enforcement verification | each rule type: attempt the blocked action, assert it failed at the OS level, assert decision `verified`; induce a failure and assert `failed` + alert | integration |
| Tamper tests | as a normal user: kill/stop daemon, edit DB, edit policy, replay old bundle, IPC admin call from an agent descendant | integration |
| Offline | backend unreachable for days: evaluation continues, queue bounded, upload resumes, chain verifies | integration |
| Backend | API tests, RBAC matrix, signature/rollback rejection, ingest idempotency, chain verification, migrations up/down | `pytest`, Testcontainers Postgres |
| Contract | daemon ↔ backend ↔ dashboard against `api/openapi.yaml` | schema tests |
| Dashboard | Playwright end-to-end for devices, agents, policies (incl. dry-run and publish), events, audit | Playwright |
| Existing scanner (regression) | `docker build` of the root image and `shieldops scan alpine:3.19 --offline` smoke test, so the new module provably does not break it | new CI job only, no change to scanner files |
| Performance / soak | CPU and memory overhead under developer workloads (builds, `npm install`) | benchmark harness |
| Security review | external review of the daemon IPC, self-protection and policy signing before any enforcement release | manual |

CI (new — none exists): GitHub Actions matrix `ubuntu-latest`, `windows-latest`, `macos-latest`
for build, unit, lint (`clippy -D warnings`, `rustfmt`, `ruff`, `eslint`), `cargo-deny`; privileged
Linux VM jobs for eBPF; macOS ES/NE and Windows enforcement tests on self-hosted runners.

---

## 10. Phased implementation roadmap

Each phase ends with a demo and an approval gate. No phase modifies the existing scanner files.

| Phase | Deliverable | Exit criteria |
|---|---|---|
| **0 — Audit** (this) | This document | Approval of architecture and the decisions in §12 |
| **1 — Core, no OS hooks** | Rust workspace; `events`, `policy`, `redact`, `queue`, `attribution` (logic only); `shieldops-agent policy evaluate` works fully offline on recorded/synthetic events; policy schema + examples; CI for the new module; scanner regression smoke job | Deterministic engine with property tests and fuzzing in CI; redaction corpus passes |
| **2 — Linux observation** | `agentd` service on Linux, eBPF monitoring (audit fallback), live attribution, SQLite queue, local CLI `status`/`events tail` | Observation of a real agent (e.g. Claude Code, Aider) with correct attribution on 3+ kernel versions; overhead within budget |
| **3 — Windows and macOS observation** | ETW adapter; macOS ES notify adapter (entitlement request filed in Phase 1), polling fallback; service/launchd packaging | Same scenarios pass on Windows and macOS; capability matrix accurate |
| **4 — Backend + identity** | FastAPI backend, Postgres schema, enrollment, mTLS, signed policy bundles, event ingest, chain verification | Device enrolls, receives a signed policy, uploads events offline-then-online; rollback and forged bundles rejected |
| **5 — Dashboard** | Devices, Agents, Policies (editor, diff, dry-run, publish), Events, Audit pages | E2E tests pass; observation mode fully usable end-to-end |
| **6 — Enforcement** | Linux: cgroup BPF, fanotify perm, BPF LSM where present, launcher with Landlock + seccomp. Windows: WFP user-mode filters, launcher with Job/AppContainer. macOS: ES AUTH, NE content filter. Verification + audit for every mechanism. Self-protection rules. | Each enforcement mechanism has passing block + verification + tamper tests; fail-open behaviour verified |
| **7 — Hardening and release** | Signed installers (MSI, notarized pkg, deb/rpm), upgrade/rollback, external security review, documentation | Security review findings resolved; reproducible signed builds |
| **Optional — CLI integration** | `shieldops agent …` subcommand in the existing CLI, installer option, README section | Requires separate approval because it modifies existing files |
| **Optional — Windows kernel driver** | WFP callout + minifilter for per-process file/exec enforcement without the launcher | Only if justified; requires EV cert + Microsoft attestation signing |

---

## 11. Exact files to create or modify

### 11.1 Created in Phase 0

- `docs/ai-agent-security/PHASE-0-AUDIT.md` (this file)

### 11.2 To be created in later phases

All paths below are new; the full tree is in §3.

Phase 1:
`agent-security/README.md`, `agent-security/.gitignore`,
`agent-security/daemon/Cargo.toml`, `agent-security/daemon/rust-toolchain.toml`, `agent-security/daemon/deny.toml`,
`agent-security/daemon/crates/{events,policy,redact,queue,attribution,platform,agentctl}/Cargo.toml` and `src/lib.rs` / `src/main.rs`,
`agent-security/daemon/tests/fuzz/…`,
`agent-security/policies/schema/policy.schema.json`, `agent-security/policies/examples/*.yaml`, `agent-security/policies/agent-catalog.yaml`,
`docs/ai-agent-security/policy-language.md`,
`.github/workflows/agent-security-daemon.yml`, `.github/workflows/scanner-smoke.yml`,
`.dockerignore` (excludes `agent-security/` and `docs/` from the scanner build context; changes no existing file).

Phase 2–3:
`agent-security/daemon/crates/{agentd,ipc,enforce,platform-linux,platform-linux-ebpf,platform-windows,platform-macos,launcher}/…`,
`agent-security/daemon/macos/…` (Xcode project + Swift system extensions),
`agent-security/daemon/packaging/{systemd/shieldops-agentd.service,launchd/com.shieldops.agentd.plist,wix/…,deb/…,rpm/…}`,
`agent-security/daemon/tests/{fake-agent,integration}/…`.

Phase 4:
`agent-security/api/openapi.yaml`, `agent-security/backend/{pyproject.toml,Dockerfile,alembic.ini}`,
`agent-security/backend/migrations/versions/0001_initial.py`,
`agent-security/backend/app/{main.py,api/v1/*.py,models/*.py,schemas/*.py,services/*.py,core/*.py}`,
`agent-security/backend/tests/*`, `agent-security/docker-compose.yml`,
`.github/workflows/agent-security-backend.yml`.

Phase 5:
`agent-security/dashboard/**` (Next.js app, pages listed in §4.12), `.github/workflows/agent-security-dashboard.yml`.

### 11.3 Existing files that need to be modified

**None are required** for the module to work.

Recommended, each needing separate approval:

| File | Change | Why |
|---|---|---|
| `Dockerfile` | remove the hard-coded `GROQ_API_KEY` / `NVD_API_KEY` `ENV` lines | F1 (after revoking the keys) |
| `.gitignore` | remove the leaked key line | F2 |
| `scanner.py` | print the banner to stderr (or skip it) when `--json` is set | F4, needed if the dashboard later shows scan results |
| `Readme.md` | correct Groq vs Ollama, scoring rules; add a link to the AI Agent Security module | F5 and discoverability |
| `docker-compose.yml` | remove or document the unused `ollama` service | F5 |
| `install.sh` | optional `--with-agent-security` flag (later optional phase) | integration |

---

## 12. Dependencies and implementation complexity

### 12.1 Dependencies (none installed in Phase 0)

Daemon (Rust, stable toolchain):
`tokio`, `serde`/`serde_json`/`serde_yaml`, `tracing` + `tracing-subscriber`, `rusqlite` (feature
`bundled`), `uuid` (v7), `sha2`, `ed25519-dalek`, `rustls`, `reqwest` (rustls), `globset`,
`ipnet`, `regex`, `thiserror`/`anyhow`, `clap`, optional `cedar-policy`;
Linux: `aya`, `aya-ebpf`, `nix`, `landlock`, `seccompiler` or `libseccomp`, `fanotify` via `nix`/`libc`;
Windows: `windows` (WFP `Win32_NetworkManagement_WindowsFilteringPlatform`, CNG, services), `ferrisetw`, `windows-service`;
macOS: `endpoint-sec` (or own FFI to `libEndpointSecurity`), `security-framework`, Swift for the system extensions;
Dev: `proptest`, `criterion`, `cargo-fuzz`, `cargo-deny`, `cargo-audit`, `cargo-deb`, `cargo-generate-rpm`, WiX.

Backend (Python 3.11+, matching the existing project):
`fastapi`, `uvicorn`, `pydantic` v2, `sqlalchemy` 2, `alembic`, `psycopg` 3, `cryptography` (Ed25519, X.509),
`authlib` (OIDC), `structlog`; dev: `pytest`, `httpx`, `testcontainers`, `ruff`, `mypy`.

Dashboard:
`next`, `react`, `typescript`, `tailwindcss`, `shadcn/ui` (Radix), `@tanstack/react-query`,
`openapi-typescript`, `zod`; dev: `playwright`, `eslint`.

Infrastructure and external requirements:
PostgreSQL 15+; Apple Developer Program account with Endpoint Security and Network Extension
entitlement approvals; Developer ID signing + notarization; Windows code-signing certificate
(EV only if a kernel driver is ever built); privileged Linux test VMs; self-hosted macOS and
Windows runners for enforcement tests.

### 12.2 Complexity (technical, not calendar)

| Component | Complexity | Main drivers |
|---|---|---|
| Event model, redaction, SQLite queue | Medium | Schema versioning, bounded storage, correctness of redaction |
| Deterministic policy engine | Medium | Precedence semantics, compilation to fast matchers, strict latency budget, property testing |
| Attribution | High | PID reuse, interpreters shared by many apps, ancestry gaps, per-OS identity sources |
| Linux observation (eBPF) | High | Kernel version variance, verifier limits, lost events, CO-RE |
| Linux enforcement (cgroup BPF, fanotify, BPF LSM, Landlock, seccomp) | High | Several mechanisms with different coverage; latency on permission events; runtime capability detection |
| Windows observation (ETW) | Medium–High | Event schema quirks, buffer loss, mapping file object handles to paths |
| Windows enforcement (WFP user mode + launcher) | High | Per-path granularity, persistent vs dynamic filters, AppContainer capability modelling |
| Windows kernel driver (optional) | Very high | Kernel development, signing, HVCI, crash risk |
| macOS ES + NE | Very high | Entitlement approval gate, Swift system extensions + XPC bridge to Rust, AUTH deadlines, notarization, MDM/TCC flows |
| Device identity and signed distribution | Medium–High | Hardware key stores on three OSes, rotation, revocation, rollback protection |
| Backend | Medium | Standard API + RBAC + OIDC; ingest scalability and chain verification are the hard parts |
| Dashboard | Medium | Policy editor with validation, diff and dry-run is the hardest page |
| Packaging, signing, upgrades | High | Three installer formats, service registration, safe upgrade/rollback of a privileged daemon |

### 12.3 Decisions needed before Phase 1

1. **Backend language:** FastAPI/Python (recommended, matches the existing project) or Rust/axum (shares crates with the daemon).
2. **Policy engine:** purpose-built matcher (recommended to start) or embed Cedar.
3. **Dashboard stack:** Next.js + TypeScript + Tailwind + shadcn/ui (recommended) or something else the team prefers.
4. **First platform for observation:** Linux (recommended: no external approval needed, eBPF tooling in Rust is mature).
5. **Apple entitlements:** confirm who owns the Apple Developer account so the Endpoint Security and Network Extension requests can be filed at the start of Phase 1.
6. **Secrets (F1–F3):** approve a separate small change to remove the hard-coded keys, after the keys are revoked.
