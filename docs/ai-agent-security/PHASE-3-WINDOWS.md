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
| Windows live ETW tests in `monitor_windows.rs` | not executed |
| Windows CI job on `windows-latest` | not executed in this session |
| Unprivileged Windows `monitor start` | not executed |
| Idle CPU, idle memory, throughput, event loss, file/process/network overhead | not executed |

No Windows performance number is reported, because none was measured. Linux
Phase 2.5 numbers are not Windows results.

The Windows test binary and the ETW collector were cross-compiled. Cross-compile
success is not evidence that a live session receives process, file, or network
events.

## Compatibility

| Target | Status |
|---|---|
| Windows 10 / Windows 11 / Windows Server, elevated | expected from the documented ETW providers; not run here |
| Windows without an administrator token | collector is expected to exit 2; not run here |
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
