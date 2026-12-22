# Phase 3 — Windows live observation

Status: implemented for review. Observation only. No enforcement, no macOS
collector, no Docker scanner changes.

## What was built

- `platform-windows` starts an ETW session for Kernel-Process, Kernel-File, and
  Kernel-Network and normalizes events into the shared schema.
- `shieldops-agent monitor` on Windows uses the existing attribution, redaction,
  policy engine, and SQLite hash chain. Enforce-mode policies are forced to
  observe and record `would_deny`.
- Optional event fields `operation_result` and `collection_status` distinguish
  attempts from completed operations when the collector can tell. Linux events
  omit them.
- Host-independent tests cover path watching, NT-to-DOS rewriting, PID reuse,
  parent creation time, connect payload decoding, bounded queues, malformed
  short payloads, and unhealthy source state.

## Execution record

This build host is Linux (Ubuntu, kernel 6.12). It cannot load Windows ETW
providers or run the Windows test binary.

| Check | Result |
|---|---|
| Host-independent `platform-windows` unit tests | executed on Linux: 18 passed |
| `cargo test --workspace --locked` on Linux | executed: passed |
| Linux `monitor_linux` tests as root, including the live eBPF case | executed: 6 passed |
| `cargo clippy` for the Windows GNU target, warnings denied | executed: passed |
| Link of `shieldops-agent.exe` for `x86_64-pc-windows-gnu` | executed: succeeded |
| Windows live ETW tests in `monitor_windows.rs` | executed on the Windows test machine after `bf70135`: 5 passed |
| Windows CI job on `windows-latest` | not executed in this session |
| Unprivileged Windows `monitor start` | executed: exit 2, status `running: false` |
| Idle sample on the Windows test machine | executed; see below. Not an overhead budget |
| Throughput and file/process/network overhead under load | not executed |
| Elevated live ETW session on the Windows test machine | executed; see below |

The idle sample below is one measurement on the test machine. It is not a
Windows overhead budget. Linux Phase 2.5 numbers are not Windows results.

The Windows test binary and the ETW collector were cross-compiled on the Linux
host. Cross-compile success is not the live result. The live result is the
elevated session recorded below.

## Live Windows session

These checks were run from PowerShell on the Windows test machine, against
`protect-secrets.yaml`, after commits `9c11ecf`, `5634dc2`, and `bf70135`.
Windows CI, Windows Server, and overhead under load were still not run.

After `9c11ecf`, a process copied to `Temp\shieldops-live\claude.exe` created,
wrote, and read `Temp\shieldops-live\.env`, then exited. The queue stored those
four events. Each one was attributed `claude-code` with confidence `likely` and
reason `name/argv matched catalog`. That session saw 1533 observations: 128
process, 1354 file, and 51 network. All 1533 were evaluated. 4 were recorded and
1529 were filtered. `queue verify` succeeded. `unresolved_files` for that
session was 1625.

A later `cmd.exe` read of the same `.env` was stored as `file.read` with
attribution `unknown` and reason `process ancestry not fully observed`. The
actor parent pid was 4776. The same unknown attribution was stored again after
`5634dc2`, including the read at `2026-12-22T07:32:33Z` by `cmd.exe` pid 6288.
That session lasted about 4 seconds, saw 155 observations, evaluated 155,
filtered 154, and recorded 1. `lost` was 0.

The parent chain of pid 4776 was:

- `powershell.exe` pid 4776, parent 26820
- `WindowsTerminal.exe` pid 26820, parent 9244
- `explorer.exe` pid 9244, parent 7392
- pid 7392 was not running

Explorer was seeded `unknown` because its parent was absent from the startup
snapshot. Windows Terminal, PowerShell, and `cmd.exe` inherited that gap. The
`.env` read stayed stored because the existing deny rule flags an unknown
process for review. The decision after that check was to keep a missing parent
as `unknown`. `should_record()` and the policy files were not changed.

`file_decode_failed` in status counts Kernel-File records the raw decoder does
not handle, including ids that are also counted as `file_unsupported`. It is
not a count of watched file operations that failed after a path was present.

In a normal PowerShell window, `monitor capabilities` and `monitor start` both
exited 2. The status file showed `"running": false` and `"elevated": false`.

After `bf70135`, the elevated window ran
`cargo test -p agentctl --test monitor_windows --locked -- --nocapture`.
The result was 5 passed and 0 failed in 15.62 seconds. The unprivileged case
inside that elevated run printed `not executed`, because the test process was
elevated. The live observation test and the stop test both passed. The restart
printed that policy `live-windows-test` version 1 was kept, because that
version was already active.

A separate elevated monitor ran for about 15 seconds with no extra workload
started by the check. Status showed pid 14984, `elapsed_ms` 15051,
`process_cpu_ms` 3219, `events_seen` 813, `events_recorded` 0, `filtered` 813,
`lost` 0, and `unresolved_files` 393. The process working set was 15,081,472
bytes and private memory was 4,546,560 bytes. `Get-Process` reported 3.265625
seconds of CPU. The collector saw 813 observations during that interval, so
the machine was not free of other process, file, and network activity. This is
one sample, not an overhead budget.

## Compatibility

| Target | Status |
|---|---|
| Windows, elevated, on the test machine | live session received process, file, and network observations; see the live record above |
| Windows Server | not run |
| Windows without an administrator token | `monitor start` exited 2 and status stayed `running: false` |
| Linux | existing observation path retested; live eBPF test passed as root |
| macOS | live monitoring still unavailable |

Event IDs and provider GUIDs were taken from published provider manifests and
generated ETW bindings. They were not confirmed against a live Windows manifest
on this host.

## Limitations

- Coverage is partial. Absence of an event is not proof that the operation did
  not happen.
- File reads and writes depend on a prior Create or NameCreate mapping. If that
  mapping was lost, the operation is counted as unresolved and dropped.
- Command lines and Authenticode signers are not collected. Catalog matching
  uses the image path and ancestry.
- TCP failed-connect event 17 is ignored because its template may omit the PID.
- UDP, DNS, and listen are not collected.
- ETW is asynchronous and lossy. Loss is counted when the session reports it.
- The collector must be elevated. It does not fall back to a polling collector
  and then report healthy monitoring.
- Enforcement remains unavailable. WFP is not used.
- The local hash chain detects edits to chained records and to stored event
  bodies. It is not tamper-proof against a writer who can rewrite the database
  and recompute the chain. Device-key signatures of chain heads are not part of
  this phase.
