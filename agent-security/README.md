# ShieldOps AI Agent Security

A local security layer for AI agents (Claude Code, Codex CLI, Gemini CLI, Aider, Cursor's agent
CLI and others) running on developer machines. It records what agents do to processes, files and
the network, and, where the operating system allows, blocks what a policy forbids.

This module is independent of the ShieldOps container scanner in the repository root. Nothing
here changes how `shieldops scan` builds or runs.

> **Status: Phase 3 of the roadmap in
> [`docs/ai-agent-security/PHASE-0-AUDIT.md`](../docs/ai-agent-security/PHASE-0-AUDIT.md).**
> Linux and Windows live monitoring are observation only. They do not block processes.
> File and network coverage is partial; see
> [`docs/ai-agent-security/linux-observation.md`](../docs/ai-agent-security/linux-observation.md)
> and
> [`docs/ai-agent-security/windows-observation.md`](../docs/ai-agent-security/windows-observation.md).
> macOS live monitoring is not implemented. The Linux build host did not run
> Windows ETW. The elevated live Windows session is recorded in
> [`docs/ai-agent-security/PHASE-3-WINDOWS.md`](../docs/ai-agent-security/PHASE-3-WINDOWS.md).
> Local path, status, and audit checks from Phase H1 are recorded in
> [`docs/ai-agent-security/PHASE-H1-INTEGRITY.md`](../docs/ai-agent-security/PHASE-H1-INTEGRITY.md).
> The collector and engine privilege split from Phase H2 is recorded in
> [`docs/ai-agent-security/PHASE-H2-PRIVILEGE.md`](../docs/ai-agent-security/PHASE-H2-PRIVILEGE.md).
> Signed policy, device identity, and signed audit heads from Phase H3 are
> recorded in
> [`docs/ai-agent-security/PHASE-H3-SIGNED-POLICY.md`](../docs/ai-agent-security/PHASE-H3-SIGNED-POLICY.md).
> Signed updates, the service unit, and degraded restart after a collector
> crash from Phase H4 are recorded in
> [`docs/ai-agent-security/PHASE-H4-SIGNED-UPDATES.md`](../docs/ai-agent-security/PHASE-H4-SIGNED-UPDATES.md).
> The observation console, display-only explanations, and the enforcement
> review from Phase H5 are recorded in
> [`docs/ai-agent-security/PHASE-H5-DASHBOARD.md`](../docs/ai-agent-security/PHASE-H5-DASHBOARD.md).
> Enrollment, signed policy delivery, event upload, and chain-head checks
> from Phase 4 are recorded in
> [`docs/ai-agent-security/PHASE-4-BACKEND.md`](../docs/ai-agent-security/PHASE-4-BACKEND.md).
> Devices, agents, policy dry-run, events, and audit history from Phase 5
> are recorded in
> [`docs/ai-agent-security/PHASE-5-DASHBOARD.md`](../docs/ai-agent-security/PHASE-5-DASHBOARD.md).
> Live monitoring refuses an unsigned policy. Agent updates go through a
> signed release, not an unsigned clone of `main`. The console cannot
> execute endpoint commands. Enforcement remains unavailable.

## What works today

- **Deterministic policy engine.** Policies are YAML/JSON bundles. Evaluation is a pure
  function: no LLM, no network, no randomness. Observation is the default mode; enforcement must
  be set explicitly. `deny` always outranks `allow`.
- **Built-in self-protection.** Agents can never be allowed to modify the daemon's files, policy
  or database, or read the device key. A policy cannot remove or override these rules.
- **Attribution with explicit confidence.** Processes are matched against
  [`policies/agent-catalog.yaml`](policies/agent-catalog.yaml) and their descendants inherit the
  agent. Levels are `confirmed`, `likely`, `none` (ancestry fully seen, not an agent) and
  `unknown` (ancestry gap). `unknown` is handled conservatively: it never gets `allow`
  exceptions, and anything a `deny` rule would have caught is raised as an alert.
- **Redaction before storage.** API keys (Anthropic, OpenAI, Groq, GitHub, Slack, AWS, Google),
  JWTs, private keys, bearer headers, URL passwords, `--password`-style flags and `KEY=value`
  secrets are replaced with `«redacted:<kind>:<hash prefix>»` before anything is stored or shown.
- **Local SQLite queue with a hash-chained audit log.** Edits, deletions and reordering are
  detected by `queue verify`. Policies are only accepted with a strictly higher version, so
  rollbacks are rejected and audited.
- **Linux observation.** `shieldops-agent monitor` loads eBPF tracepoints for process
  fork/exec/exit, selected file syscalls, and IP `connect` attempts. Events are redacted,
  attributed and evaluated offline into the local queue. Enforcement stays off.
- **Windows observation.** On Windows, the same command starts an ETW session for process
  start/stop, watched file operations, and TCP connects. It needs an elevated shell.
  Enforcement stays off. Live Windows results are recorded separately from the Linux tests.

## Layout

```text
agent-security/
├── daemon/                 Rust workspace (toolchain pinned in rust-toolchain.toml)
│   ├── crates/events       normalized event model
│   ├── crates/redact       secret redaction
│   ├── crates/attribution  agent catalog + process tree
│   ├── crates/policy       policy format, validation, engine, built-in rules
│   ├── crates/queue        SQLite queue + audit chain
│   ├── crates/platform     platform adapter trait + replay adapter
│   ├── crates/platform-linux  Linux eBPF collector (observation only)
│   ├── crates/platform-windows  Windows ETW collector (observation only)
│   ├── crates/agentctl     the shieldops-agent CLI
│   ├── fuzz/               cargo-fuzz targets (nightly)
│   └── deny.toml           cargo-deny policy
├── dashboard/              observation console; no host shell
├── backend/                enrollment, signed policy delivery, event upload
└── policies/
    ├── agent-catalog.yaml  known agents (also built into the CLI)
    ├── schema/             JSON Schema for policy bundles
    ├── examples/           observe-default, protect-secrets, egress-allowlist
    └── samples/            recorded sessions for offline evaluation
```

## Run it locally

Requires Rust via [rustup](https://rustup.rs); the pinned toolchain installs automatically.
Building the Linux collector also needs `clang`.

```bash
cd agent-security/daemon
cargo build -p agentctl
alias shieldops-agent=./target/debug/shieldops-agent

# Check a policy
shieldops-agent policy validate ../policies/examples/protect-secrets.yaml

# Evaluate it against a recorded agent session
shieldops-agent policy evaluate \
  --policy ../policies/examples/protect-secrets.yaml \
  --events ../policies/samples/claude-session.jsonl \
  --target-os linux

# Dry-run an enforcing policy, record into a local queue, then verify the audit chain
shieldops-agent policy evaluate --policy ../policies/examples/protect-secrets.yaml \
  --events ../policies/samples/claude-session.jsonl --mode observe --db /tmp/agent-queue.db
shieldops-agent queue verify --db /tmp/agent-queue.db

# Use in CI: exit status 3 if anything would be denied
shieldops-agent policy evaluate --policy my-policy.yaml --events recorded.jsonl \
  --fail-on denied,would-deny

# Try the redactor
echo 'curl -H "Authorization: Bearer abcdefgh12345678" https://u:pw@host/' | shieldops-agent redact

# Linux observation (root). Does not block. Copy the policy into the root-owned directory first.
sudo install -d -m 0700 /etc/shieldops-agent /var/lib/shieldops-agent /run/shieldops-agent
sudo install -m 0600 ../policies/examples/protect-secrets.yaml /etc/shieldops-agent/policy.yaml
sudo shieldops-agent trust init
sudo shieldops-agent trust sign-policy --policy /etc/shieldops-agent/policy.yaml
sudo shieldops-agent monitor start --policy /etc/shieldops-agent/policy.yaml \
  --db /var/lib/shieldops-agent/queue.db --state-dir /run/shieldops-agent
sudo shieldops-agent monitor status --state-dir /run/shieldops-agent
sudo shieldops-agent monitor stop --state-dir /run/shieldops-agent

# Signed update. An unsigned package, a package signed by another key, and a
# downgrade are refused. `--recover` is the administrator downgrade path.
sudo shieldops-agent release init
sudo shieldops-agent release pack --binary ./target/debug/shieldops-agent --version 2 --out /var/lib/shieldops-agent/release-2
sudo shieldops-agent release apply --package /var/lib/shieldops-agent/release-2 --db /var/lib/shieldops-agent/queue.db

# Backend and console. The console shows sample events until the backend URL is set.
# See docs/ai-agent-security/PHASE-4-BACKEND.md

# Windows observation (elevated shell). Does not block. Copy the policy first.
# monitor start refuses %TEMP% and any policy a non-administrator can rewrite.
shieldops-agent trust init
shieldops-agent trust sign-policy --policy C:\ProgramData\ShieldOps\Agent\policy.yaml
shieldops-agent monitor start --policy C:\ProgramData\ShieldOps\Agent\policy.yaml \
  --db C:\ProgramData\ShieldOps\Agent\queue\queue.db --state-dir C:\ProgramData\ShieldOps\Agent\state
```

Exit codes: `0` success, `2` usage or input error, `3` a `--fail-on` outcome occurred,
`4` audit-chain verification failed.

The policy format is documented in
[`docs/ai-agent-security/policy-language.md`](../docs/ai-agent-security/policy-language.md).

## Tests

```bash
cd agent-security/daemon
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check                     # needs cargo-deny

# Fuzzing (nightly + cargo-fuzz)
cd fuzz && cargo +nightly fuzz run policy_parse -- -max_total_time=60
```

CI runs these on Linux, Windows and macOS (`.github/workflows/agent-security-daemon.yml`).
That workflow also builds the observation console and runs its H5 security
tests, and it runs the Phase 4 backend tests. A separate job confirms the existing container scanner still builds
and scans (`.github/workflows/scanner-smoke.yml`).

## What this does not do

- It does not see or stop actions AI services perform in the cloud; only this device's
  processes, files and connections.
- On Linux it observes only the syscalls listed in the observation document. On Windows it
  observes the ETW events listed in the Windows observation document. It does not see
  every file or network operation, and it does not block any of them.
- Reliability measurements for the tested Ubuntu 24.04 kernel are in
  [`docs/ai-agent-security/PHASE-2.5-RELIABILITY.md`](../docs/ai-agent-security/PHASE-2.5-RELIABILITY.md).
  Other kernels and Debian were not run.
- It never executes commands found in events, policies or model output.
- The observation console shows sample events. It does not upload the live
  queue, and it does not turn explanation text into a policy decision or a
  process.
