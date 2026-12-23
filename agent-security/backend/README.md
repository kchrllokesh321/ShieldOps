# ShieldOps agent-security backend

FastAPI service for device enrollment, signed policy delivery, event upload,
and chain-head checks. Local development stores data in SQLite.

The backend does not hold the policy private key. It verifies a published
policy with `shieldops-agent policy verify-signature`. A device installs a
pulled policy only after its own pinned-key, target, expiry, and rollback
checks pass. Enforcement stays unavailable.

Administrator reads for the console are `GET /v1/devices`, `GET /v1/agents`,
`GET /v1/policies`, and `GET /v1/audit`. `POST /v1/policies/validate` and
`POST /v1/policies/dry-run` check a draft. `POST /v1/mode` refuses
enforcement.

## Run locally

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export SHIELDOPS_ADMIN_TOKEN=replace-this-local-token
export SHIELDOPS_POLICY_PUB=<policy.pub>
export SHIELDOPS_POLICY_KEY_ID=<policy.key-id>
export SHIELDOPS_AGENT_BIN=../daemon/target/debug/shieldops-agent
export SHIELDOPS_BACKEND_DB=/tmp/shieldops-backend.db
.venv/bin/uvicorn app:app --host 127.0.0.1 --port 43148
```

Create a one-time enrollment token:

```bash
curl -s -X POST http://127.0.0.1:43148/v1/enrollment-tokens \
  -H "Authorization: Bearer replace-this-local-token"
```
