# Phase H2 — Privilege separation

Status: implemented. Linux checks on this host passed. The elevated Windows
`monitor_windows` tests passed on `2caf816`, and detached start, status, and
stop on the default Windows paths succeeded. Monitoring remains observation
only. This phase does not add blocking, WFP, a backend, or a dashboard.
Phase H3 is recorded in
[`PHASE-H3-SIGNED-POLICY.md`](PHASE-H3-SIGNED-POLICY.md).

## What changed

- `monitor start` stays the supervisor. It starts a collector and a separate
  engine.
- The Linux collector stays root so it can attach eBPF. The engine runs as the
  `shieldops` account with capabilities cleared, `no_new_privs`, and a seccomp
  filter that denies `bpf`, `ptrace`, module load, and mount syscalls.
- The Windows collector stays elevated so it can start the ETW session. The
  engine runs as the local account `ShieldOpsEngine`, which is not an
  Administrator. The account password is stored only in an administrator-owned
  file under the state directory.
- Collector and engine exchange length-prefixed JSON frames. A frame is at most
  256 KiB, schema version 1, and unknown fields are rejected. Policy text is
  not accepted on that channel.
- Linux peers are checked with `SO_PEERCRED`. The engine accepts collector
  frames only from uid 0. The administrator socket is `admin.sock` in the state
  directory, mode `0600`.
- Windows uses named pipes. The engine pipe accepts an administrator collector.
  The administrator pipe accepts only SYSTEM and Administrators.
- A bad frame closes that connection. Collection continues.
- If the engine exits, status is no longer healthy.
- The state directory stays administrator-owned and mode `0700` on Linux. When
  the database shares a parent with the state directory or the policy, that
  parent stays root-owned. It is group-writable only by `shieldops`, and the
  sticky bit stops the engine from replacing root-owned entries.
- Windows default paths are now
  `C:\ProgramData\ShieldOps\Agent\state` and
  `C:\ProgramData\ShieldOps\Agent\queue\queue.db`. The state directory must not
  be the database directory.
- An AppArmor profile for the engine is in
  `agent-security/deploy/apparmor/shieldops-engine`. Loading it is an
  administrator step. This host did not have AppArmor enabled, so the profile
  was not loaded here. No SELinux module was built.

`should_record()` and policy evaluation are unchanged. A missing parent stays
unknown. An exited ancestor is not treated as `no_agent`.

## Execution record

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | executed on the Linux host: passed |
| `cargo clippy --workspace --all-targets -- -D warnings` | executed on the Linux host: passed |
| Windows GNU clippy for `platform-windows`, `agentctl`, and `queue` | executed on the Linux host: passed |
| Windows GNU `monitor_windows` test binary | executed on the Linux host: linked |
| `cargo test --workspace --locked` | executed on the Linux host as uid 1000: passed. Live eBPF cases skip unless the test process is root |
| Linux `monitor_linux` as root | executed: 10 passed in 14.36s, including live collection, policy rollback, and the privilege-split checks |
| Engine uid is not 0 and `CAP_BPF` is clear | executed in `privilege_split_security_checks` |
| Unprivileged connect to `admin.sock` | executed: denied |
| Oversized frame and a policy frame on the collector channel | executed: status stayed healthy |
| Killing the engine | executed: `monitor status` exited 2 |
| AppArmor profile load | not executed: AppArmor was not enabled on this host |
| Elevated Windows build of `90376f6` | executed on the Windows test machine: succeeded |
| Elevated Windows `monitor start` of `90376f6` | executed: failed before status. `starting engine as ShieldOpsEngine failed: A required privilege is not held by the client. (0x80070522)` |
| Windows `monitor_windows` tests of `90376f6` | executed: 5 passed, 3 failed. Live cases failed because the policy directory granted write to the engine account |
| Windows CI | not executed |
| Fix for the privilege enable and the shared policy-directory check | compiled on the Linux host. Windows retest is not recorded yet |
| Windows `monitor_windows` tests after `d7cc1ad` | executed: 5 passed, 3 failed. Engine start failed with `cannot enable the privilege required to start the engine: 1300` because the elevated token does not hold `SeAssignPrimaryTokenPrivilege` |
| Windows engine launch after `0ae5e99` | executed: `CreateProcessWithLogonW` started `ShieldOpsEngine`. Detached start printed pid 2596. Status showed collector and engine pids |
| Windows `monitor stop` after `0ae5e99` | executed: graceful stop did not finish. The command used `taskkill` on supervisor pid 2596 |
| Windows `monitor_windows` tests after `0ae5e99` | executed: 6 passed, 2 failed. `process_is_administrator` failed with `0x8007051D` because `CheckTokenMembership` needs an impersonation token. The live test failed with `engine exited; monitoring is not healthy` |
| Fix for the token check, collector accept, queue file access, and engine stop | compiled on the Linux host. Windows retest is not recorded yet |
| Windows pull of `ccfa525` | executed: pull succeeded. `cargo build` failed because `shieldops-agent.exe` was locked. The following start used the previous binary and failed with a sharing violation |
| Windows process cleanup | executed: leftover engine pid 26112 and `target\debug\shieldops-agent.exe` pid 27120 were terminated. The checkout was still `ccfa525` |
| Windows `monitor_windows` tests on `ccfa525` | executed: 5 passed, 3 failed. Live cases reported `engine exited before the collector channel was ready` |
| Windows pull of `1f09cb1` | executed: checkout reached `1f09cb1` and `cargo build` succeeded |
| Windows `monitor_windows` tests on `1f09cb1` | executed: 5 passed, 3 failed. Engine exited (2) because SQLite could not open the test queue: `unable to open database file` |
| Fix so the shared queue directory keeps the engine directory ACE | compiled on the Linux host. Windows retest is not recorded yet |
| Windows pull of `2caf816` | executed: checkout reached `2caf816` and `cargo build` succeeded |
| Windows `monitor_windows` tests on `2caf816` | executed: 8 passed in 32.81s, including live collection, restart, audit, the engine administrator check, and clean stop. The unprivileged start case was not executed because the test process was elevated |
| Detached Windows start on `2caf816` | executed: `monitor started pid 30980` |
| Detached Windows status on `2caf816` | executed: `running` true, collector pid 4940, engine pid 18616, `ShieldOpsEngine`, sources healthy, lost 0, enforcement unavailable. `events_seen` was 0 on this immediate status read |
| Detached Windows stop on `2caf816` | executed: `monitor stopped`, with no `taskkill` line. No `shieldops-agent.exe` process remained |

## What this run does not show

- The unprivileged start case. That case needs a process that is not elevated.
- A non-zero `events_seen` count on the immediate default-path status read. The live test is the collection check.
- That the AppArmor profile loads and confines the engine.
- Enforcement. Observation mode still does not block.
