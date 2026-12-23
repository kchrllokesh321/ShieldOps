# Phase H5 — Dashboard, explanation, and enforcement review

Status: implemented in `9ff7e4a`. The console is an observation display. It cannot start a
process, and it does not evaluate explanation text as policy. Enforcement
hooks were not added. Status continues to say enforcement is unavailable.
Live queue upload is not connected. The events on the console are sample
records, labeled as sample.

`should_record()` is unchanged. A missing parent stays unknown. An exited
ancestor is not treated as `no_agent`. Monitoring remains observation only.

## What changed

- `agent-security/dashboard` is a Next.js console. It talks only to its own
  API routes.
- `GET /api/events` returns the sample observations. `POST /api/events`
  rejects a command payload and otherwise refuses event writes.
- `POST /api/command` always answers that the dashboard cannot execute
  endpoint commands, and `executed` is false.
- An explanation is stored as display text, from 1 to 4000 characters, and
  shown as plain text. The response says it was not executed.
- A request body that contains a command key (`command`, `cmd`, `exec`,
  `shell`, `script`, `run`, `argv`, `powershell`, `bash`, or `spawn`) is
  rejected.
- A state-changing request whose `Sec-Fetch-Site` is present and is neither
  `same-origin` nor `none` is refused. A request with no such header is
  allowed.
- The enforcement review page states that hooks are a later review, and that
  observation stays on until that review.
- Prompt-injection text in an event's argv or user field does not change the
  policy decision for a credential read.

## Commands

```bash
cd agent-security/dashboard
npm ci
npm run dev -- -H 127.0.0.1 -p 43147
```

With the console running:

```bash
npm run test:h5
```

Policy injection check:

```bash
cd agent-security/daemon
cargo test -p policy --test engine prompt_injection
```

## Checks

| Check | Result |
| --- | --- |
| `npm run build` | passed |
| `npm run lint` | passed |
| `npm run test:h5` | 3 passed. Command payload rejected, marker file not created, explanation stored as text, enforcement unavailable |
| `cargo fmt --all --check` | passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | passed |
| `cargo test --workspace --locked` | passed, including the prompt-injection case. Injected argv and user text left the credential-read decision denied |
| Browser, desktop | Events table, explanation save, and enforcement review passed |
| Browser, 390px | Event cards show time, decision, agent, action, and target without sideways scrolling. The saved explanation is fully visible |

## What this phase does not do

- It does not upload the live agent queue.
- It does not add authentication.
- It does not install enforcement hooks, WFP, or a host shell.
- It does not evaluate model output as policy.
- It does not change Linux or Windows collection.
