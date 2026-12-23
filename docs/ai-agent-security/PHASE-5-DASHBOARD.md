# Phase 5 — Observation dashboard

Status: implemented in `e068ba9`. The console shows devices, agents, policies, uploaded
events, and audit history. Enforcement stays unavailable.

The dashboard talks to its own API. The API calls the Phase 4 backend only
when `SHIELDOPS_BACKEND_URL` and `SHIELDOPS_ADMIN_TOKEN` are set on the
console server. The browser does not receive the admin token.

`should_record()` is unchanged. A missing parent stays unknown. An exited
ancestor is not treated as `no_agent`. Monitoring remains observation only.

## What changed

- Events can be filtered by agent, action, and decision. An opened event
  shows the stored actor, object, attribution, and redacted arguments.
- Devices lists enrolled hosts. A device page shows mode, chain status, and
  the uploaded-event timeline. Daemon version and per-category capabilities
  say they were not reported, because enrollment does not send them.
- Agents shows the catalog, observed instances, confidence counts, and the
  unknown-attribution queue.
- Policies can validate a draft and dry-run it against events uploaded in
  the last 7 days. A dry-run does not block. Publishing still requires a
  bundle signed by the offline policy key. The backend does not sign policy.
- Requesting enforcement returns that enforcement is unavailable. The device
  group stays in observation mode.
- Audit shows chain status, recorded decisions, and administrator actions.
  The export is JSON.

A dry-run re-evaluates uploaded events. It does not rebuild the original
process ancestry, so its outcome can differ from the decision stored with
the event.

## Checks

| Check | Result |
| --- | --- |
| `python -m unittest tests.test_phase4 tests.test_phase5` | 4 passed |
| Dashboard lint and build | passed |
| `npm run test:h5` with the backend unset | 3 passed |
| Browser | Uploaded events, filters, explanation reload, device timeline, agents, validate, dry-run, enforcement refusal, and audit export passed. Enforcement stayed unavailable |

## What this phase does not do

- It does not add mTLS, PostgreSQL, or dashboard login.
- It does not install enforcement hooks.
- It does not let the backend sign policy.
- It does not change which events the collectors record.
