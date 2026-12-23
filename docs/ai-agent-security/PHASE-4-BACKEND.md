# Phase 4 — Backend, enrollment, and signed upload

Status: implemented in `a64fec5`. A device can enroll, pull a signed policy, and upload
redacted events plus a device-signed chain head. The console shows uploaded
events when the backend URL and admin token are set. Enforcement stays
unavailable.

The backend does not hold the policy private key. It verifies a published
policy with the agent binary. The endpoint installs a pulled policy only
after the pinned key, expiry, device target, and rollback checks pass.

`should_record()` is unchanged. A missing parent stays unknown. An exited
ancestor is not treated as `no_agent`. Monitoring remains observation only.

## What changed

- `agent-security/backend` is a FastAPI service. Local development uses
  SQLite.
- An administrator creates a one-time enrollment token. Enrollment stores
  the device public key only after the device signs the token.
- Device requests carry a sequence number and an Ed25519 signature over the
  device id, sequence, method, path, and body hash. A replayed sequence is
  rejected. An identical retry of the last request is accepted.
- `PUT /v1/policy` stores a signed bundle. An unsigned bundle, a bundle
  signed by another key, and a lower version are rejected.
- `shieldops-agent backend enroll`, `pull-policy`, and `upload` are the
  device side. Upload marks queue rows uploaded only after the backend
  accepts the batch.
- A chain head is accepted only when its signature matches the enrolled
  device key. A lower record count, or a different hash at the same record
  count, is rejected.
- The backend has no route that executes a command on a device.
- The dashboard reads uploaded events from the backend when
  `SHIELDOPS_BACKEND_URL` and `SHIELDOPS_ADMIN_TOKEN` are set on the server.
  The browser does not receive the admin token. Without those variables the
  console still shows the H5 sample events.

mTLS is not enabled in this slice. Device identity is the enrolled Ed25519
key and the request signature. PostgreSQL is not required for the local
SQLite path.

## Commands

```bash
cd agent-security/daemon
cargo build -p agentctl

cd ../backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export SHIELDOPS_ADMIN_TOKEN=replace-this-local-token
export SHIELDOPS_POLICY_PUB="$(cat /tmp/shieldops-trust/policy.pub)"
export SHIELDOPS_POLICY_KEY_ID="$(cat /tmp/shieldops-trust/policy.key-id)"
export SHIELDOPS_AGENT_BIN="$PWD/../daemon/target/debug/shieldops-agent"
export SHIELDOPS_BACKEND_DB=/tmp/shieldops-backend.db
.venv/bin/uvicorn app:app --host 127.0.0.1 --port 43148
```

```bash
shieldops-agent backend enroll --url http://127.0.0.1:43148 --token "$TOKEN" --trust-dir /tmp/shieldops-trust
shieldops-agent backend pull-policy --url http://127.0.0.1:43148 --policy /tmp/pulled.yaml --db /tmp/pull.db --trust-dir /tmp/shieldops-trust
shieldops-agent backend upload --url http://127.0.0.1:43148 --db /tmp/queue.db --trust-dir /tmp/shieldops-trust
```

## Checks

| Check | Result |
| --- | --- |
| `python -m unittest tests.test_phase4` | 2 passed. Unsigned policy, wrong key, enrollment, reused token, policy pull, event upload, forged upload, command route, signed rollback, and forged chain head |
| Live local upload | 12 recorded sample events uploaded. Signed chain head accepted |
| Dashboard with backend configured | Console listed the 12 uploaded events. Those rows came from an offline evaluate of `protect-secrets`, so a stored `denied` outcome is the recorded decision. Live monitoring still does not block |
| `cargo fmt --all --check` | passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | passed |
| `cargo test --workspace --locked` | passed |
| `cargo deny check advisories bans licenses sources` | passed. `CDLA-Permissive-2.0` was added because the HTTP client bundles Mozilla CA roots under that license |
| Dashboard lint, build, and H5 tests | passed with the backend unset |

## What this phase does not do

- It does not add mTLS or PostgreSQL.
- It does not install enforcement hooks.
- It does not let the backend sign policy.
- It does not change which events the collectors record.
