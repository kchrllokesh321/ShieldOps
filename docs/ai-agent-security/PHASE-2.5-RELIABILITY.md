# Phase 2.5 — Linux observation reliability

This report covers the Linux observation collector. Monitoring stayed
observation only. The policy language, self-protection rules, and Docker
scanner were not changed. Phase 3 and enforcement were not started.

Every number below was measured on this machine. Debian and other kernel
versions were not available: `/dev/kvm` is absent, `/boot` has no other
kernel, and Docker is not installed. Those rows are marked not run.

## Host that was tested

| Item | Value |
|---|---|
| Distribution | Ubuntu 24.04.5 LTS |
| Kernel | 6.12.120+ x86_64 |
| CPUs | 4 |
| BTF | `/sys/kernel/btf/vmlinux` present |
| tracefs | `/sys/kernel/tracing`, mode `0700` |
| PID namespace | pid 1 is `tini`; `/proc` PIDs are namespace PIDs |
| Binary | debug build of `shieldops-agent` |
| Live tests | root |

## Compatibility matrix

| Environment | Result |
|---|---|
| Ubuntu 24.04.5, kernel 6.12.120, root | Collector started. All 12 tracepoints attached. Mode stayed `observe`. Enforcement reported `unavailable`. |
| Same host, unprivileged user | `monitor start` exited 2: `tracefs is not mounted or not readable`. |
| Same host, file capabilities `cap_bpf,cap_perfmon+ep` | Capabilities were present (`CapEff` `000000c000000000`). Start still exited 2 because tracefs stayed unreadable. |
| Debian, other Ubuntu releases, kernels 5.8 through 6.8 | Not run. |
| Kernel older than 5.8, or tracefs absent | Not run. |

Requirements supported by this run:

- Linux with readable tracefs.
- Ring-buffer maps, which need kernel 5.8 or later. This run used 6.12 only.
- On this host, root. `CAP_BPF` and `CAP_PERFMON` are not sufficient while
  tracefs is mode `0700`.
- `clang` with the BPF target to build.
- The collector reads tracepoint layouts from tracefs. A kernel without BTF
  was not tested.

eBPF features used: tracepoint programs, `BPF_MAP_TYPE_RINGBUF` (4 MiB),
array and hash maps, and `bpf_get_ns_current_pid_tgid` so recorded PIDs match
`/proc`. Unsupported or untested features are listed under coverage gaps.

## Defects found and fixed

1. `monitor stop` sent `SIGTERM` immediately, so the collector could die
   before writing `monitor.stopped`. Stop now waits for the stop file.
2. After `SIGKILL`, `monitor status` repeated a stale `running: true` file.
   Status now exits 2 when that pid is gone or is a zombie.
3. A full disk stopped the collector and left the status file saying it was
   running. The monitor now writes `running: false` and the SQLite error, and
   status exits 2.
4. The collector drained the whole ring in one pass. While it wrote that
   backlog to SQLite, status stayed stale and the stop file was not checked.
   It now reads at most 256 records per pass, updates status and the loss
   counter between passes, and flushes the ring for up to 20 seconds on stop.
   `monitor stop` waits up to 30 seconds before `SIGTERM`.
5. On this host, `bpf_get_current_pid_tgid` and sched tracepoint PIDs did not
   match `/proc`. One debug sample showed collector pid 28629 in userspace and
   30526 from eBPF, and `/proc/30526` did not exist. The self-filter missed
   the collector's own status writes, and `/proc/<pid>` lookups for start time
   and executable failed. The collector now records PIDs in its own pid
   namespace. After that change, a child `getpid()` of 29442 matched the
   stored pid, the executable path was `/tmp/shieldops-p25/claude`, and a
   watched state directory produced 0 stored events from the collector itself.
6. The status field `events_recorded` ignored stored process-exit events.
   Exit storage now increments that counter.

## Event collection

Post-fix run on this host:

| Check | Result |
|---|---|
| Attach | 12/12 tracepoints attached. |
| Child identity | Userspace pid 29442 was stored as pid 29442 with executable `/tmp/shieldops-p25/claude`. |
| Rapid create and exit | 80/80 short `claude` processes exited 0. The same run stored 113 `process.exit` events. |
| Reparented child | A child that read the watched file after its parent exited was stored as pid 29463, parent 29462, `descendant of attributed process`. |
| Short-lived parent | 15 `claude` processes spawned by the harness were stored with the harness pid as `ppid`. |
| Agent self-exec | No `process.exec` row was stored. The exec decision is attributed to the parent. When the parent is not an agent, that exec is allowed and not recorded. Later file and exit events for the agent were stored. |
| PID reuse | `pid_max` was lowered to 34000 and restored to 4194304. Pid 29588 was reused after 33588 forks. The original agent read and exit stayed attributed to `claude-code`. The later read by the reused pid was not stored, and no later event kept that `claude-code` attribution. Loss during that run was 0. A second reuse run, with a policy that records unknown readers, also stored only the original agent read. |

## Ring-buffer loss and recovery

The collector was paused with `SIGSTOP`, the workload opened the watched file
40,000 times, and the collector was resumed.

| Measurement | Value |
|---|---|
| Loss visible in status | 0.2 s after resume |
| Lost events | 30,992 |
| Events seen at stop | 9,403 |
| Events recorded at stop | 9,009 |
| `events.lost` audit records | 1 |
| `monitor stop` | exit 0, `monitor.stopped` written |
| Chain verify | ok |

A separate sustained run left the collector running and opened the watched
file for 4.013 seconds:

| Measurement | Value |
|---|---|
| Opens completed | 2,740,709 |
| Collector CPU | 90.45% of one core |
| RSS | 25,000 KB |
| Lost events | 2,726,939 |
| Events seen / recorded at stop | 12,044 / 12,000 |
| `events.lost` audit records | 19 |
| `monitor stop` | exit 0, `monitor.stopped` written |
| Chain verify | ok |

The opens completed. Loss was counted and audited. Lost events were not
reconstructed.

Restart after `SIGKILL`: the same database started a new collector, rejected
policy version 1 as not newer, stored later events, and `queue verify`
succeeded. That restart check was run before the PID translation fix. The
final binary still passed `queue verify` after `SIGKILL`.

## Filesystem and network coverage

Observed on this host:

- watched `file.read`, create or write, `file.rename`, and `file.delete`
- IPv4 connect to `127.0.0.1` and IPv6 connect to `::1`
- `/etc/hostname` was not stored
- a Unix-socket connect was not stored as an IP connect
- `getaddrinfo("localhost")` did not add a hostname to stored connect events

Limits, not claimed as coverage:

- `mmap` of an already opened file. The open can be seen. The mapped read is
  not a separate hooked syscall. A workload that opened, mapped, and read the
  watched file exited 0.
- `io_uring`. `io_uring_setup` returned fd 3 on this kernel. A full io_uring
  read was not compared event by event. Reads that never call the hooked
  open, unlink, or rename syscalls are outside the collector.
- DNS, `listen`, `bind`, and Unix sockets.
- TCP versus UDP. Connect events are stored with protocol `tcp`.

This is not comprehensive system-activity visibility.

## Audit and data integrity

| Check | Result |
|---|---|
| Redaction | Fake key `sk-ant-api03-FakeExampleKeyNotReal0123456789` was absent from the database after one read and after 30 further reads. |
| Clean stop | Chain verify ok. |
| `SIGKILL` | Final binary: status exit 2, message says the collector is not running, chain verify ok. |
| Malformed records | Unit test: a short buffer is rejected, and a full-size garbage record decodes without panicking. Unknown kinds are ignored. |
| Sensitive argv | The fake key was passed in argv and did not appear in the database bytes. |

## Failure handling

| Failure | Result |
|---|---|
| Missing privileges | Exit 2. The message names unreadable tracefs. |
| `CAP_BPF` and `CAP_PERFMON` without readable tracefs | Exit 2. |
| SQLite path is a directory | Exit 2, `unable to open database file`. |
| Disk exhaustion | Final binary: collector exited, status `running: false`, error `database or disk is full`, `monitor status` exit 2. |
| `SIGKILL` | Status exit 2. The stale `running: true` file is not treated as a live collector. |
| eBPF load failure | Not injected. A load error already makes `monitor start` exit non-zero. |
| Ring-buffer read error | Not injected. A poll error writes `running: false` and exits. |

A monitoring failure exits non-zero or leaves status that `monitor status`
reports with exit 2. It does not leave a successful status that looks like
complete coverage.

## Performance

Debug binary, one machine. Open latency is three consecutive samples of 800
opens of the watched file. Spawn latency is three consecutive samples of 40
`claude -c pass` processes, measured on the final binary.

| Measurement | Baseline | Monitoring enabled |
|---|---|---|
| Idle collector CPU, 5 s | n/a | 2.6% of one core |
| Idle RSS | n/a | 22,724 KB |
| Open median | 3.82, 3.78, 3.78 µs | 4.22, 4.21, 4.23 µs |
| Open p95 | 4.09, 5.97, 3.98 µs | 4.61, 4.54, 6.88 µs |
| Spawn median | 14.71, 15.05, 11.76 ms | 10.44, 10.00, 10.01 ms |
| Spawn p95 | 18.58, 15.87, 14.80 ms | 13.72, 11.53, 12.85 ms |
| Loss during the idle and latency run | n/a | 0 |

Spawn timings moved between samples on this VM. This run does not show a
stable spawn slowdown, and it does not show that monitoring made spawns
faster. Open medians were about 0.4 µs higher with monitoring enabled.

SQLite burst: 80 watched reads stored 160 events in 1.321 s of wall time,
including process startup, collection, evaluation, and commit. That is an
end-to-end rate, about 61 stored events per second in that sample, not a raw
SQLite insert benchmark.

Under the 4-second open flood, loss was 2,726,939 events and collector CPU
was 90.45% of one core. Under the idle run, loss was 0.

## Known coverage gaps

- Only Ubuntu 24.04.5 and kernel 6.12.120 were run.
- File collection follows the watched path markers and the hooked syscalls
  only.
- `mmap`, `io_uring`, `sendfile`, DNS, Unix sockets, `listen`, and `bind` are
  outside the collector.
- Connect events do not distinguish TCP from UDP.
- An agent exec whose parent is not an agent is often not stored.
- A fully observed non-agent read of a watched path is not stored.
- Ring overflow drops events. The loss counter is the signal that collection
  was incomplete.
- `SIGKILL` can skip `monitor.stopped`. Status then reports that the process
  is gone.
- Other kernels, Debian, and capability-only monitoring on a readable tracefs
  were not run.

## Checks

- `cargo fmt --all --check`
- `cargo clippy --workspace --all-targets --locked -- -D warnings`
- `cargo test --workspace --locked`: 93 passed. The live eBPF test skips
  without root.
- Live monitor test as root: passed in 8.84 s.
- Example policy evaluation: exit 0.
- `cargo deny check advisories bans licenses sources`: passed.
- Fuzz targets `policy_parse`, `event_evaluate`, `redact`, and
  `catalog_parse`: 60 seconds each, exit 0. The default `c++` on this machine
  could not find `cassert`, and the linker could not find `libstdc++`, so the
  fuzz build used `g++` and the GCC library directory.
- Docker scanner smoke test: not run. Docker is not installed on this
  machine, and the scanner was not changed.
