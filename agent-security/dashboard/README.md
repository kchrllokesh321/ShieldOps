# ShieldOps Agent Security console

Observation console for sample AI agent activity. It shows recorded
decisions and stores explanation text for display. Enforcement is
unavailable. The console has no host shell and no route that starts a
process.

Without a backend URL, the console shows sample records. When
`SHIELDOPS_BACKEND_URL` and `SHIELDOPS_ADMIN_TOKEN` are set for the console
server, it shows events uploaded by an enrolled device. The browser does not
receive the admin token.

## Run locally

```bash
npm ci
npm run dev -- -H 127.0.0.1 -p 43147
```

Open the console in a browser. Select an event to read or save an
explanation. Devices, Agents, Policies, and Audit read the backend when it
is connected. A policy draft can be validated and dry-run. Publishing still
requires a signed bundle. Requesting enforcement is refused. The
Enforcement review page states that blocking is off.

## Checks

```bash
npm run lint
npm run build
npm run test:h5
```

`test:h5` expects the console to be listening. A command payload is
rejected. Explanation text that contains a shell command is stored and is
not executed.
