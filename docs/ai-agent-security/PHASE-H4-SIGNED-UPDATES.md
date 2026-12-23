# Phase H4 — Service packaging and signed updates

Status: implemented in `1a690c2`. Linux checks passed, including the signed-update tests,
a forced collector crash and restart, and a root check that the `ubuntu` user
cannot append to an installed binary. This host was not booted with systemd,
so the unit file was shipped and installed up to `systemctl daemon-reload`,
which failed because the service manager is not running. The crash restart
was executed by starting the monitor again after the collector was killed.
The elevated Windows retest of `f8800d1` passed the H4 update tests:
unsigned and wrong-key refusal, downgrade refusal, rollback, and
administrator recovery. The non-administrator refusal printed `not executed`
because the process was elevated. `monitor_windows` passed on `eaba448`.
Windows service install, a Windows collector-crash restart, MSI, rpm, and a
notarized macOS package were not run. Monitoring remains observation only.
This phase does not add blocking, WFP, a backend, or a dashboard. Phase H5
has not started.

## What changed

- An update is a directory with `manifest.json`, `manifest.sig`, and the
  binary. `release verify` and `release apply` accept it only when the
  Ed25519 signature matches the pinned release key and the payload hash
  matches the manifest.
- An unsigned package is refused. A package signed by another key is refused.
- A version that is not newer than the installed version is refused and
  audited as `update.rejected`. An administrator can install an older signed
  version with `release apply --recover`. That attempt is audited as
  `update.recovery`. Without root on Linux, or an elevated token on Windows,
  `--recover` is refused.
- If the new binary fails `--version`, the previous binary is copied back and
  the failure is audited as `update.rollback`.
- A collector or engine crash writes `health.gap` in the state directory.
  The next start stays degraded, and `monitor status` exits 2, until the
  collector has stayed healthy for two seconds. A normal stop does not write
  that gap.
- Linux status writes keep `trusted`, `db`, and `trust_dir` after the first
  status write.
- `deploy/systemd/shieldops-agent.service` restarts the monitor on failure.
  The supervisor stays root so the collector can attach eBPF. The engine
  account drop stays inside the supervisor.
- `service install` on Windows registers `ShieldOpsAgent` with a service
  dispatcher. `sc create` of `monitor start --foreground` is not the service
  entry. The service runs as LocalSystem because the collector still needs an
  administrator token. The engine stays `ShieldOpsEngine`.
- An installed binary that sits beside `release.manifest.json` refuses to
  start if the signature or hash does not match. A local debug build with no
  release manifest can still start, so the earlier retest path remains.
- After a root install, the install directory is owned by root and is not
  writable by group or others.
- `install.sh` remains the container scanner installer. It is not the update
  path for this module. Agent updates go through `shieldops-agent release`.
- `should_record()` is unchanged. A missing parent stays unknown. An exited
  ancestor is not treated as `no_agent`.

## Commands

```bash
sudo shieldops-agent release init
sudo shieldops-agent release pack --binary ./target/debug/shieldops-agent --version 2 --out /var/lib/shieldops-agent/release-2
sudo shieldops-agent release verify --package /var/lib/shieldops-agent/release-2
sudo shieldops-agent release apply --package /var/lib/shieldops-agent/release-2 --db /var/lib/shieldops-agent/queue.db
sudo shieldops-agent release apply --package /var/lib/shieldops-agent/release-1 --recover --db /var/lib/shieldops-agent/queue.db
sudo shieldops-agent service install
```

A documented recovery is an administrator `release apply --recover` of an
older package that still verifies against the pinned release key. The
attempt is written to the audit chain.

Build a deb on a Debian host:

```bash
agent-security/deploy/build-deb.sh \
  agent-security/daemon/target/debug/shieldops-agent \
  /var/lib/shieldops-agent/trust 1 /tmp/shieldops-deb
```

The deb carries the signed bundle. Its postinst verifies that bundle and
removes the binary if verification fails.

## Linux checks

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` | passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | passed |
| `cargo clippy` for `x86_64-pc-windows-gnu` | passed |
| `cargo deny check advisories bans licenses sources` | passed |
| `cargo test --workspace --locked` as uid 1000 | passed. Root-only H4 cases printed `not executed` |
| `h4_update` as root | 6 passed. Unsigned package, wrong key, downgrade, rollback, administrator recovery, install-directory write refusal, and crash restart |
| `monitor_linux` as root | 10 passed |
| deb build with `dpkg-deb` | built `shieldops-agent_1_amd64.deb` containing the binary, signed manifest, and systemd unit |
| systemd start and restart | not executed. PID 1 is not systemd on this host |
| rpm | not built. `rpmbuild` is not installed |
| MSI | not built on this Linux host |
| notarized pkg | not built. macOS live monitoring is not implemented |
| Elevated Windows pull of `eaba448` | executed: fast-forward from `b19888d` to `eaba448`. `cargo build -p agentctl` succeeded |
| Windows `h4_update` on `eaba448` | executed: unsigned and wrong-key refusal passed. Downgrade refusal and rollback passed. `recovery_without_administrator_is_refused` failed: the elevated process installed the older signed version, and the test expected exit 2 because `is_admin()` returned false on every Windows process |
| Windows `monitor_windows` on `eaba448` | executed: 8 passed in 30.43s. The live restart printed `policy was not verified (signed version 1 does not match the accepted policy bytes)` |
| Elevated Windows pull of `1d83be7` | executed: fast-forward from `eaba448` to `1d83be7` |
| Windows `h4_update` on `1d83be7` | executed: unsigned and wrong-key refusal passed. Administrator recovery passed. The non-administrator refusal printed `not executed` because the process was elevated. Downgrade and rollback failed: `release init` reported that the release key already existed in a temp trust directory shared with another test |
| Elevated Windows pull of `f8800d1` | executed: fast-forward from `1d83be7` to `f8800d1` |
| Windows `h4_update` on `f8800d1` | executed: 4 passed in 6.73s. Unsigned and wrong-key refusal, downgrade refusal, rollback, and administrator recovery passed. The non-administrator refusal printed `not executed` because the process was elevated |

## What this run does not show

- A Windows service start, stop, or crash restart.
- The unprivileged Windows recovery refusal. That case needs a process that is not elevated.
- An MSI install.
- systemd actually restarting the unit.
- Enforcement. Observation mode still does not block.
