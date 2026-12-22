# Windows live observation (Phase 3)

Phase 3 adds observation-only collection on Windows. The collector starts one
ETW real-time session, enables the kernel process, file, and network providers,
turns the events into the shared event model, attributes them with the existing
agent catalog, evaluates them with the existing policy engine, and stores
redacted events in the existing SQLite queue.

Nothing in this phase blocks a process, changes a file permission, or installs
a WFP filter, minifilter, or kernel driver. If a policy bundle says
`mode: enforce`, `shieldops-agent monitor` still evaluates it in observation
mode. A matching deny rule is stored as `would_deny`.

Linux collection is unchanged. macOS live monitoring is not implemented.

## What is collected

| Category | Mechanism | Collected | Not collected |
|---|---|---|---|
| Process | `Microsoft-Windows-Kernel-Process` `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`, events 1 and 2 | start and stop, PID, parent PID, creation FILETIME, image path | command line, Authenticode signer, thread start/stop, image load |
| File | `Microsoft-Windows-Kernel-File` `{EDD08927-9CC4-4E65-B970-C2560FB5C289}` | read, write, create-new, delete, rename, when a path can be resolved and contains a watched marker | operations whose path cannot be resolved from FileKey/FileObject, paths with none of the markers, memory-mapped I/O that never emits a read or write event |
| Network | `Microsoft-Windows-Kernel-Network` `{7DD42A49-5329-4832-8DFD-43D979153A88}`, TCP connect events 12 and 28, established events 15 and 31 | payload PID, destination address, destination port | DNS, listen, UDP, failed-connect event 17 (that template may omit the PID) |

Watched path markers, applied after the path is resolved. Matching is
case-insensitive and accepts `\` or `/`:

`.ssh`, `.aws`, `.env`, `.gnupg`, `.kube`, `.docker`, `.netrc`, `git-credentials`,
`gcloud`, `.azure`, `.bashrc`, `.zshrc`, `.profile`, `autostart`,
`shieldops-agent`, `LaunchAgents`.

A file operation whose path contains none of these strings is dropped. This
list is incomplete on purpose.

## Identity and schema

Windows events use `source: etw`.

- `actor.start_time` and process `start_time` are the creation FILETIME: 100 ns
  intervals since 1601-01-01 UTC. They are not Linux nanoseconds since boot.
- A PID plus that FILETIME identifies a process across PID reuse. A late stop
  for an earlier process does not remove the process that now holds the PID.
- Parent PID comes from the process-start event. A process that started before
  the collector is seeded from a Toolhelp snapshot. Seeding attributes a parent
  before its children, including when the child's creation time could not be
  read and is stored as `0`. If the parent was never seen, attribution stays
  `unknown`.
- `operation_result` distinguishes a TCP connect attempt (`attempted`) from an
  established connection (`succeeded`). File deletes requested with SetDelete
  are `attempted`; DeletePath and NameDelete are `succeeded`.
- `collection_status` is `partial` when a process exit has no creation time.
  A file event whose path cannot be resolved is counted in `unresolved_files`
  and is not stored. Read and write events do not carry a path. The collector
  decodes the Kernel-File payload and matches `FileObject` from the preceding
  Create event, or `FileKey` from NameCreate. A file opened before the session
  started can stay unresolved until a later Create or NameCreate names it.
- Optional schema fields are omitted on Linux events, so existing Linux JSON
  stays the same. Schema version remains 1.

NT device paths such as `\Device\HarddiskVolume3\Users\...` are rewritten to a
drive path when `QueryDosDevice` can map the volume. A path that cannot be
rewritten is stored as collected and may miss a `C:/Users/...` policy rule.

## Requirements

- Windows with the three kernel ETW providers above.
- Starting the real-time session needs an elevated administrator token.
  `SeSystemProfilePrivilege` can be enough on some hosts; this collector's
  probe currently requires the administrator token and then attempts the
  session. A failed start exits 2 and writes `running: false`.
- If process, file, or network enablement fails, the session is stopped and
  monitoring is not reported as healthy.
- Default state directory is `C:\ProgramData\ShieldOps\Agent\state`. The default
  database is `C:\ProgramData\ShieldOps\Agent\queue\queue.db`. The state
  directory must not be the database directory.
  `monitor start` refuses a state directory, database, or policy under `%TEMP%`
  or another user-writable temporary directory. The policy file must be copied
  into an administrator-owned directory before start. An elevated start sets the
  owner to Administrators and limits write access to Administrators and SYSTEM.

## Commands

```powershell
cd agent-security/daemon
cargo build -p agentctl

# Exit 2 if this process is not elevated.
.\target\debug\shieldops-agent.exe monitor capabilities

# Observation only, even if the policy says enforce. Run from an elevated shell.
# Copy the policy into the administrator-owned directory before starting.
New-Item -ItemType Directory -Force -Path C:\ProgramData\ShieldOps\Agent\state | Out-Null
New-Item -ItemType Directory -Force -Path C:\ProgramData\ShieldOps\Agent\queue | Out-Null
Copy-Item ..\policies\examples\protect-secrets.yaml C:\ProgramData\ShieldOps\Agent\policy.yaml
.\target\debug\shieldops-agent.exe trust init
.\target\debug\shieldops-agent.exe trust sign-policy --policy C:\ProgramData\ShieldOps\Agent\policy.yaml

.\target\debug\shieldops-agent.exe monitor start `
  --policy C:\ProgramData\ShieldOps\Agent\policy.yaml `
  --db C:\ProgramData\ShieldOps\Agent\queue\queue.db `
  --state-dir C:\ProgramData\ShieldOps\Agent\state

.\target\debug\shieldops-agent.exe monitor status --state-dir C:\ProgramData\ShieldOps\Agent\state
.\target\debug\shieldops-agent.exe monitor tail --db C:\ProgramData\ShieldOps\Agent\queue\queue.db
.\target\debug\shieldops-agent.exe monitor stop --state-dir C:\ProgramData\ShieldOps\Agent\state
```

`monitor status` exits 2 when the status file claims the collector is running
but the PID is gone or is not `shieldops-agent.exe`, when `lost` is greater
than 0, when the last run recorded an error, or when a required ETW source is
not running. `monitor stop` writes the stop file only after confirming that the
PID is the monitor.

A policy version that is not newer than the stored policy is rejected. The
monitor keeps the last accepted policy, or exits if none is stored. The hash
chain records a hash of each stored event body. Editing `events.body` fails
`queue verify`. The chain is not tamper-proof against a writer who can rewrite
the database and recompute the hashes.

`events_seen` counts observations delivered to the monitor loop. It is not the
number of stored events. `monitor status` includes a `diagnostics` object with
collector drop reasons, normalization rejections, policy evaluations, recorded
events, and events filtered because `should_record()` was false.

A process whose full ancestry was observed and contains no catalog agent is
attributed `none`. An allowed operation by that process is evaluated and then
left out of the queue. A file whose name merely contains `.env`, such as
`phase3.env`, is collected by the watched-path marker, but the policy pattern
`**/.env` matches a file named `.env`. Starting a process named `claude.exe`
puts later activity from that process in scope, because `should_record()` keeps
events whose attribution is `likely` or `confirmed`. A read of a file named
`.env` by a process whose ancestry is unknown is stored as an alert, because
the existing deny rule is flagged for review. The same read by `cmd.exe` is
left out of the queue when `cmd.exe` and its parent were both in the startup
snapshot, because that ancestry is attributed `none`. `should_record()` is
unchanged.

## Reliability

- Startup writes `monitor.pid` and a status file. A required source failure
  exits non-zero.
- `monitor stop` writes `monitor.stop`. The loop drains the bounded queue, writes
  `monitor.stopped`, and exits. If the process is still alive after 30 seconds,
  stop terminates only that collector PID.
- Event loss is the sum of ETW `EventsLost`, buffer-loss counters, and drops
  from the 8192-event queue. An increase is audited as `events.lost`.
- Malformed ETW records increment `malformed` and are not stored. They do not
  panic the collector.
- The file-name map is capped at 65536 entries. The oldest entry is dropped
  when the cap is reached.
- Restart after a clean stop starts a new session. A leftover session named
  `ShieldOpsAgentObs` is stopped before the new session starts.

## What was executed

See [`PHASE-3-WINDOWS.md`](PHASE-3-WINDOWS.md). The Linux build host did not run
ETW. The elevated live session, the automated Windows tests, the unprivileged
start, and one idle sample from the Windows test machine are recorded there.
Windows CI and overhead under load were not executed. The later H1 path and
status checks are recorded in [`PHASE-H1-INTEGRITY.md`](PHASE-H1-INTEGRITY.md).
