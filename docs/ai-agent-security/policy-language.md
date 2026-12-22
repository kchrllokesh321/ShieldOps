# Policy language (schema version 1)

A policy bundle is a YAML or JSON document. Offline validate and evaluate
accept an unsigned draft. Live monitoring and `policy install` require a valid
signature. The JSON Schema is
`agent-security/policies/schema/policy.schema.json`; the daemon applies further semantic checks
listed under [Validation](#validation).

```yaml
schema_version: 1
policy_id: protect-secrets       # [A-Za-z0-9._-]{1,128}
version: 3                       # must increase with every published change
description: optional text
mode: observe                    # observe (default) | enforce
expires_at: 2027-12-22T00:00:00Z # required for a signed live policy
targets: ["*"]                   # device ids, or "*" for any enrolled device
signature:                       # added by `trust sign-policy`
  key_id: policy-0123456789abcdef
  alg: ed25519
  sig: "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
rules:
  - id: credential-read
    description: optional text
    subjects:
      agents: ["*"]              # catalog ids, or "*" for any attributed agent
      min_confidence: likely     # likely (default) | confirmed
      applies_to_unknown: false  # also apply to processes with unknown attribution
    actions: [file.read]
    objects:
      paths: ["~/.ssh/**", "**/.env"]
    except:
      paths: ["~/.ssh/known_hosts", "~/.ssh/*.pub"]
    effect: deny                 # deny | allow | alert | audit
    severity: HIGH               # LOW (default) | MEDIUM | HIGH | CRITICAL
    observe_only: false          # deny rules only: record would_deny instead of blocking
```

## Actions

| Action | Object fields that apply |
|---|---|
| `process.exec`, `process.exit` | `executables`, `exe_sha256` |
| `file.read`, `file.write`, `file.create`, `file.rename`, `file.delete` | `paths` (renames match the source or the destination) |
| `net.connect`, `net.listen`, `net.dns` | `hosts`, `cidrs`, `ports` |

Empty `objects` match every object of the rule's actions. For network rules, `hosts` or `cidrs`
give the destination and `ports` must also match when present.

## Patterns

- **Paths and executables** are globs. `*` stays within one directory, `**` crosses
  directories. Patterns must start with `/`, `~/`, `**/` or a drive letter (`C:/`, `?:/`).
  `~/` expands to every user's home directory (`/home/*` and `/root` on Linux, `/Users/*` on
  macOS, `?:/Users/*` on Windows). Matching is case-insensitive on Windows and macOS. Observed
  paths are normalized first (`\` → `/`, `.` and `..` resolved), so traversal cannot bypass a
  rule. `..` is not allowed in patterns.
- **Hosts** are exact names or `*.example.com`, which matches subdomains of `example.com` (list
  `example.com` separately if needed). `evilexample.com` never matches `*.example.com`.
- **CIDRs** are IPv4 or IPv6 networks, such as `169.254.169.254/32` or `::1/128`.
- **Ports** are numbers or inclusive ranges, such as `443` or `"8000-8999"`.

## How a decision is made

For each event the engine finds the rules whose actions and objects match (and whose `except`
does not), then whose subjects match the event's attribution, and picks a winner:

1. built-in self-protection rules,
2. `deny`,
3. `allow`,
4. `alert`,
5. `audit`,
6. otherwise no rule matched (allowed).

Within one level, the first rule in bundle order wins. `allow` therefore never overrides a
`deny`; its use is to silence `alert`/`audit` rules for known-good activity.

| Winner | Mode `observe` | Mode `enforce` |
|---|---|---|
| `deny` | `would_deny` | `denied` (the OS hook blocks), or `would_deny` with `observe_only: true` |
| `alert` / `audit` / `allow` | `alerted` / `audited` / `allowed` | same |

Every decision carries the policy id, version and SHA-256, the rule id, the agent and the
attribution confidence, so it can be traced to the exact policy that produced it.

## Attribution and subjects

| Confidence | Meaning | Which rules apply |
|---|---|---|
| `confirmed` | started by the ShieldOps launcher, or hash / signer + name matched the catalog | rules for that agent or `*` |
| `likely` | name, path or argv matched the catalog, or a descendant of an attributed process | same, except rules with `min_confidence: confirmed` |
| `none` | full ancestry observed, no agent: an ordinary user or system process | none; not recorded |
| `unknown` | ancestry has a gap (started before the daemon, lost events) | only `applies_to_unknown: true` rules |

Unknown attribution is handled conservatively:

- `allow` rules can never apply to it (validation rejects `applies_to_unknown` on `allow`);
- if a `deny` rule would have matched had the process been an agent, the decision is at least
  `alerted` (severity at least `MEDIUM`) and is recorded for review;
- set `applies_to_unknown: true` on a `deny` rule to block unknown processes too, at the risk
  of breaking long-running tools that started before the daemon.

## Built-in rules

Always present, evaluated first, cannot be removed or overridden:

- `builtin:protect-daemon-files` — agents may not write, create, rename or delete the daemon's
  binaries, service files, configuration, policy cache or database.
- `builtin:protect-device-identity` — agents may not read the device identity key.

They follow the bundle's mode: in observation mode they produce `would_deny`, and the files are
protected by OS permissions (root-owned, mode 0600).

## Validation

Besides the JSON Schema, a bundle is rejected when:

- a rule id is duplicated or uses the reserved `builtin:` prefix;
- `actions` is empty, or `subjects.agents` is empty without `applies_to_unknown`;
- an object field does not fit any of the rule's actions (for example `paths` on `net.connect`);
- a pattern is relative, contains `..`, or is not a valid glob;
- a host pattern has a `*` anywhere except a leading `*.`;
- `exe_sha256` is not 64 hex characters;
- `allow` is combined with `applies_to_unknown`, or `observe_only` is set on a non-`deny` rule;
- any unknown field is present. There is no field that runs a command.

## Versioning

The daemon caches the last accepted bundle and evaluates offline with it. A bundle is accepted
only if its `version` is strictly greater than the active one; older or equal versions are
rejected and the rejection is written to the audit chain. Before any bundle is received, the
daemon uses `builtin-default` (version 0, observe, built-in rules only).
