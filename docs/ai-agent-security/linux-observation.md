# Linux live observation (Phase 2)

Phase 2 adds observation-only collection on Linux. The collector loads eBPF
tracepoint programs, turns the records into the Phase 1 event model, attributes
them with the existing agent catalog, evaluates them with the existing policy
engine, and stores redacted events in the existing SQLite queue.

Nothing in this phase blocks a process, rewrites a syscall, or installs an
enforcement hook. If a policy bundle says `mode: enforce`, `shieldops-agent
monitor` still evaluates it in observation mode. A matching deny rule is stored
as `would_deny`.

## What is collected

| Category | Mechanism | Collected | Not collected |
|---|---|---|---|
| Process | `sched_process_fork`, `sched_process_exec`, `sched_process_exit` | fork relationships, exec path, exit of the thread-group leader | thread-only exits, processes that never exec after the collector starts unless `/proc` seeding saw them |
| File | `open`, `openat`, `openat2`, `unlink`, `unlinkat`, `rename`, `renameat`, `renameat2` | the path argument of those syscalls, when it contains a watched marker | reads and writes that do not go through those syscalls (`mmap`, `io_uring`, `sendfile`), relative paths whose process has already exited and whose cwd cannot be read, paths that contain none of the markers below |
| Network | `sys_enter_connect` | IPv4 and IPv6 connect attempts and the destination address/port | DNS, `listen`/`bind`, Unix sockets, the difference between TCP and UDP (recorded as TCP), connections made without `connect` |

Watched path markers, applied in userspace after the syscall is observed:

`.ssh`, `.aws`, `.env`, `.gnupg`, `.kube`, `.docker`, `.netrc`, `git-credentials`,
`gcloud`, `.azure`, `.bashrc`, `.zshrc`, `.profile`, `autostart`,
`shieldops-agent`, `LaunchAgents`.

A file operation whose path contains none of these strings is dropped and is
not claimed to have been observed. This list is incomplete on purpose: the
collector does not see every file operation on the machine.

## Requirements

- Linux with tracefs mounted at `/sys/kernel/tracing` or `/sys/kernel/debug/tracing`.
- Ring-buffer maps: kernel 5.8 or later.
- Load permission: root, or `CAP_BPF` and `CAP_PERFMON`, and read access to
  tracefs. On the Ubuntu 24.04 host used for Phase 2.5, tracefs was mode
  `0700`, so `CAP_BPF` and `CAP_PERFMON` alone still exited 2. Missing
  permission makes `monitor start` exit with status 2.
- Build: `clang` with the BPF target. The workspace pins Rust 1.100.1.
- BTF is useful for other eBPF tools. This collector reads tracepoint layouts
  from tracefs at startup, so a layout change does not require a rebuild.

## Commands

```bash
cd agent-security/daemon
cargo build -p agentctl

# Does not load programs. Exit 2 if this process cannot monitor.
./target/debug/shieldops-agent monitor capabilities

# Observation only, even if the policy says enforce.
sudo install -d -m 0700 /etc/shieldops-agent /var/lib/shieldops-agent /run/shieldops-agent
sudo install -m 0600 ../policies/examples/protect-secrets.yaml /etc/shieldops-agent/policy.yaml
sudo ./target/debug/shieldops-agent trust init
sudo ./target/debug/shieldops-agent trust sign-policy --policy /etc/shieldops-agent/policy.yaml

sudo ./target/debug/shieldops-agent monitor start \
  --policy /etc/shieldops-agent/policy.yaml \
  --db /var/lib/shieldops-agent/queue.db \
  --state-dir /run/shieldops-agent

sudo ./target/debug/shieldops-agent monitor status --state-dir /run/shieldops-agent
sudo ./target/debug/shieldops-agent monitor tail --db /var/lib/shieldops-agent/queue.db
sudo ./target/debug/shieldops-agent monitor stop --state-dir /run/shieldops-agent
sudo ./target/debug/shieldops-agent queue verify --db /var/lib/shieldops-agent/queue.db
```

`monitor start` detaches. `--foreground` keeps it in the terminal.
`--duration-secs` stops it automatically. The collector keeps writing the local
queue when no dashboard or network is available.

## Reliability

- Ring-buffer reserve failure increments a kernel counter. Userspace writes
  `events.lost` to the hash-chained audit log. The traced process is not blocked.
- Process identity uses `(pid, start_time)` from `/proc/<pid>/stat`. PID reuse
  does not inherit the previous attribution.
- A process that exits before `/proc` can be read keeps the kernel timestamp and
  the exec path from the tracepoint. Argv may be missing for that short-lived
  process.
- A process whose parent was never observed is `unknown`. Unknown attribution
  is handled by the existing policy engine: no allow rules, and a deny that
  would have matched is raised to an alert.
- `/proc` is snapshotted at startup so processes that began before the collector
  can still be attributed when their parent chain is visible.
- The collector ignores its own thread group so writing the queue does not
  create a feedback loop.
- Monitor start, stop, capability results and loss are appended to the same
  audit chain as policy decisions.
- `monitor stop` waits for the collector to write its stop record. The
  collector reads the ring in batches, so status and the loss counter keep
  moving while a backlog is stored. Stop flushes the ring for up to 20
  seconds. If the collector is killed, `monitor status` exits 2 when the
  status file still says `running: true`. A full disk or other store error is
  written to the status file as `running: false`.
- Recorded PIDs are translated into the collector's pid namespace. On the
  Phase 2.5 host, raw eBPF PIDs did not match `/proc`, and `/proc` lookups
  failed until that translation was added.

## Test matrix

Live eBPF tests need root. On an unprivileged runner they skip and the
unprivileged permission test still runs.

| Check | How it is tested | Where it ran |
|---|---|---|
| Known agent exec (`claude`) | live test | this environment, kernel 6.12, root |
| Child inherits agent attribution | live test, `/bin/true` under `claude` | same |
| Unknown ancestry | process-table test: unseen pid is `unknown` | unit test, no root |
| Rapid create and exit | live test, 25 short agent processes | same live run |
| Protected file read | live test, `/tmp/shieldops-live-test/.ssh/id_test` | same |
| Network connect | live test, connect to `1.1.1.1:443` | same |
| Secret redaction | fake Anthropic key in argv; raw value absent from the DB | same |
| Event loss reporting | `events.lost` audit record verifies on the hash chain | unit test |
| Policy evaluation of live events | enforcing bundle is forced to observe; decision is `would_deny` | live test |
| SQLite audit integrity | `queue verify` after the live run | live test |
| Permission failure | unprivileged `monitor start` exits 2 | unit/CLI test |
| PID reuse | Phase 1 attribution test, unchanged | unit test |

Phase 2.5 validation results are in
[`PHASE-2.5-RELIABILITY.md`](PHASE-2.5-RELIABILITY.md). The only environment
actually exercised is Ubuntu 24.04 with kernel 6.12. On that host, tracefs is
mode `0700`, so an unprivileged process cannot monitor even if it is given
capabilities. Other kernels and distributions below were not run:

| Kernel | Distributions | Status |
|---|---|---|
| 5.8 – 5.15 | Ubuntu 20.04, Debian 11, RHEL 9 era kernels with tracefs | expected, not run here |
| 6.1 – 6.8 | Ubuntu 22.04/24.04, Debian 12, Fedora current | expected, not run here |
| 6.12 | this build environment | live tests passed as root |
| older than 5.8, or no tracefs | any | collector refuses to start |

Windows observation is documented in
[`windows-observation.md`](windows-observation.md). macOS live monitoring is
still unavailable.

## Overhead measured here

Phase 2.5 measurements, including loss under a paused collector and under a
4-second open flood, are in
[`PHASE-2.5-RELIABILITY.md`](PHASE-2.5-RELIABILITY.md). The Phase 2 sample
below is an earlier run on the same kernel:

- 4,000 `open("/etc/hostname")` calls took 0.028 s with no collector and 0.035 s
  while the collector was running.
- The collector process used about 190 ms of CPU during that 8-second run and
  saw 6,015 raw records, with 0 ring-buffer losses.

That is one machine and one workload. It is not a budget for every distribution.

## Security limitations

- Observation can miss events. Loss is counted; absence of an event is not proof
  that the operation did not happen.
- A process that can kill the collector, or that starts before it, is outside
  what this phase can guarantee. Self-protection rules still evaluate, and in
  observation mode they produce `would_deny` rather than a block.
- The daemon does not execute commands found in events, policies or model output.
- Secrets are redacted before evaluation output and before SQLite storage. A
  secret that never appears in argv or in a collected path is not redacted
  because it was never collected.
- Cloud-side agent actions are not visible. Only this host's hooked syscalls are.
- State, database, and policy paths must be root-owned and not writable by group
  or other. `/tmp` and `/var/tmp` are refused. The state directory is created
  mode `0700`.
- `monitor status` exits 2 when the status file claims the collector is running
  but the PID is not the monitor, when `lost` is greater than 0, or when a
  required tracepoint is not attached.
- `monitor stop` signals a PID only after confirming that process is
  `shieldops-agent` running a `monitor` command.
- A policy version that is not newer than the stored policy is rejected. The
  monitor keeps the last accepted policy, or exits if none is stored.
- The hash chain records a hash of each stored event body. Editing `events.body`
  fails `queue verify`. The chain is not tamper-proof against a writer who can
  rewrite the database and recompute the hashes.
