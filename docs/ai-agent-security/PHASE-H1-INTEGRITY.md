# Phase H1 — Local integrity and honest status

Status: implemented and checked. Monitoring remains observation only. This
phase does not add blocking, WFP, a backend, or a dashboard. Phase H2 is
recorded in [`PHASE-H2-PRIVILEGE.md`](PHASE-H2-PRIVILEGE.md).

## What changed

- Default state and database paths are administrator-owned:
  `/run/shieldops-agent` and `/var/lib/shieldops-agent/queue.db` on Linux,
  `C:\ProgramData\ShieldOps\Agent` on Windows.
- `monitor start` refuses a state directory, database, or policy that a
  non-administrator can rewrite, and refuses `/tmp`, `/var/tmp`, and the user
  temporary directory.
- The Linux state directory is set to mode `0700`. An elevated Windows start
  sets the owner to Administrators and limits write access to Administrators
  and SYSTEM.
- `monitor status` exits 2 when the status file claims the collector is
  running and the PID is not the monitor, when `lost` is greater than 0, or
  when a required source is down.
- Detached start deletes the previous status file and waits until the new
  process writes a running status for its own PID.
- `monitor stop` writes the stop file only after confirming that the PID is
  the ShieldOps monitor.
- A policy rejected by `accept_policy` is not evaluated. The monitor loads the
  last accepted policy, or exits if none is stored.
- `queue verify` checks a hash of each stored event body. The chain is not
  tamper-proof against a writer who can rewrite the database and recompute the
  hashes.

Binary signature checks are not part of this phase. The debug binary used for
these checks is still writable by the user who built it.

## Execution record

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | executed on the Linux host: passed |
| `cargo clippy --workspace --all-targets -- -D warnings` | executed on the Linux host: passed |
| Windows GNU clippy for `platform-windows`, `agentctl`, and `queue` | executed on the Linux host: passed |
| `cargo test --workspace --locked` | executed on the Linux host as uid 1000: passed. Live eBPF cases skip unless the test process is root |
| Linux `monitor_linux` as root | executed: 9 passed in 12.69s, including the live eBPF case, temporary-path refusal, policy rollback, and unprivileged write denial |
| Unprivileged Linux `monitor start` | executed as uid 1000: exit 2 |
| Editing `events.body` fails `queue verify` | executed in the queue unit test `detects_edited_event_body` |
| Elevated Windows build of `d6615f2` | executed on the Windows test machine |
| Elevated Windows start, status, stop, and `queue verify` on ProgramData paths | executed; see below |
| Windows `monitor_windows` tests, elevated, `--test-threads=1` | executed: 7 passed in 15.63s |
| Unprivileged Windows `monitor start` after H1 | not executed in this run; the test shell was elevated |
| Unprivileged write denial of the Windows ProgramData directory | not executed |
| Windows CI | not executed |

## Windows session

These commands were run from an elevated PowerShell on the Windows test
machine after pulling `d6615f2`.

The policy was copied to `C:\ProgramData\ShieldOps\Agent\policy.yaml`.
`monitor start` used that policy, `C:\ProgramData\ShieldOps\Agent\queue.db`,
and state directory `C:\ProgramData\ShieldOps\Agent`. Start printed
`monitor started pid 33376`.

`monitor status` reported:

- `running: true`
- `pid: 33376`
- `mode: observe`
- `enforcement: unavailable`
- `policy_id: protect-secrets`
- `policy_version: 1`
- sources process, file, and network `running`, `healthy: true`
- `lost: 0`
- `elapsed_ms: 67`
- `events_seen: 0`

That status was read 67 ms after start. `monitor tail` printed no events.
The empty tail is not a collection failure and is not a new `.env` sample.
`monitor stop` printed `monitor stopped`. `queue verify` returned `ok: true`,
`records: 3`.

The automated Windows run reported 7 passed. The live restart printed
`kept active policy (version 1 of live-windows-test is not newer than active
live-windows-test version 1)` and then passed. `stop_does_not_signal_an_unrelated_pid`
left the unrelated `ping` process running. `unprivileged_start_fails_without_claiming_health`
printed `not executed` because the test process was elevated, and the harness
counted that skip as passed.

## What this run does not show

- A new live collection of an agent `.env` read. Phase 3 already recorded that
  observation result, and H1 did not change `should_record()`.
- That an unprivileged Windows user cannot write
  `C:\ProgramData\ShieldOps\Agent`.
- That the hash chain survives an attacker who can rewrite the database.
