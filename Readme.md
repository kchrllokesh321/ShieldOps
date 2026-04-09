You hit the nail on the head. That is exactly right, and adding that distinction to the README is a massive improvement for user experience. 

If someone just clones the repo and skips the `curl` script, they will get very frustrated when their computer says `shieldops: command not found`. Explaining the two different ways to run it based on how they installed it is the mark of great documentation.

Here is the fully updated `README.md` in a single code block. I updated the **Usage** section to clearly show "Option A" (using the global `shieldops` command) and "Option B" (using the local `docker compose` command).

```markdown
# ShieldOps

**AI-powered DevSecOps platform — built for everyone.**

Scan any Docker image for vulnerabilities. Get plain-English AI explanations. Get the exact fix. Block bad images from deploying. All running locally — no cloud, no API keys, no data sent anywhere.

[![GitHub](https://img.shields.io/badge/GitHub-kchrllokesh321%2FShieldOps-blue?logo=github)](https://github.com/kchrllokesh321/ShieldOps)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/kchrllokesh321/ShieldOps/blob/main/LICENSE)
[![Docker](https://img.shields.io/badge/Runs%20on-Docker-2496ED?logo=docker)](https://docker.com)

---

## What it does

ShieldOps wraps Trivy (the industry-standard CVE scanner) with a local AI model (Qwen 2.5) to go from raw vulnerability data to actionable fixes in seconds.

```text
docker image → Trivy scans → CVE list → Qwen explains → fix suggestion → security score
```

---

## Install

### Linux / macOS — one command

```bash
curl -fsSL [https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh](https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh) | bash
```

### Windows — one command (Git Bash)

```bash
curl -fsSL [https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh](https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh) | bash
```

> Requires Docker Desktop to be installed and running. That is the only dependency.

The installer will automatically:
- Start an Ollama container (local AI engine)
- Download the `qwen2.5:0.5b` model (one time only)
- Pull the ShieldOps scanner image
- Create a `shieldops` command you can run from anywhere

---

## Usage

**Option A: If you used the `curl` installer**
You can run ShieldOps globally from any terminal folder:
```bash
# Scan any public image
shieldops scan alpine/ollama

# Scan a private image (login first with docker login)
shieldops scan your-org/your-app:production
```

**Option B: If you cloned the repo directly (Developer Mode)**
If you skipped the installer, you must run scans using Docker Compose from inside the project folder:
```bash
docker compose run --rm scanner alpine/ollama
```

### Example output

```text
======================================================================
  ShieldOps — Security Report
  Image  : alpine/ollama
  Score  : 58/100  [NEEDS ATTENTION]
  Model  : qwen2.5:0.5b  |  Engine: ShieldOps Core + NVD
======================================================================

  +----------+------+
  | Severity | Count|
  +----------+------+
  | CRITICAL | 2    |
  | HIGH     | 9    |
  | MEDIUM   | 16   |
  | LOW      | 2    |
  +----------+------+

  AI explanations — enriched from NVD database

  CRITICAL (2 found)

  +--------------------+--------------+---------------+----------------------------------------------+----------+
  | CVE ID             | Package      | Fix Version   | Risk Summary                                 | Priority |
  +--------------------+--------------+---------------+----------------------------------------------+----------+
  | CVE-2025-68121     | stdlib       | 1.24.13       | 1) An attacker can exploit a flaw in TLS     | Critical |
  |                    |              |               | session resumption to bypass certificate     |          |
  |                    |              |               | validation. 2) Upgrade stdlib to version     |          |
  |                    |              |               | 1.24.13 or higher.                           |          |
  +--------------------+--------------+---------------+----------------------------------------------+----------+
  | CVE-2026-33186     | grpc         | no fix        | 1) An attacker with network access can send  | Critical |
  |                    |              |               | unauthorized requests bypassing auth checks. |          |
  |                    |              |               | 2) There is no known fix available yet.      |          |
  +--------------------+--------------+---------------+----------------------------------------------+----------+

======================================================================
  Action : Fix 2 Critical CVEs immediately.
  Note   : 'no fix' means the base OS has not released a patch yet.
======================================================================
```

---

## How it works

```text
+-------------------------------------------------+
|                   ShieldOps                     |
|                                                 |
|  +---------+    +----------+    +-----------+   |
|  |  Trivy  |--->|  Parser  |--->| Score/100 |   |
|  | scanner |    | (Python) |    +-----------+   |
|  +---------+    +-----+----+                    |
|                       |                         |
|                       v                         |
|                 +----------+                    |
|                 | Qwen2.5  |                    |
|                 |   :0.5b  |                    |
|                 | (Ollama) |                    |
|                 +----------+                    |
|                 explains + fixes                |
+-------------------------------------------------+
```

| Component | What it does | Open source base |
|---|---|---|
| Trivy | Scans image for CVEs | aquasecurity/trivy |
| Qwen 2.5:0.5b | Explains CVEs in plain English + generates fix | Alibaba / Ollama |
| Scorer | Calculates security score 0-100 | Custom |

Everything runs locally inside Docker. No data leaves your machine.

---

## Project structure

```text
ShieldOps/
├── install.sh          <- one-command installer for any OS
├── Dockerfile          <- scanner image (Trivy + Python)
├── docker-compose.yml  <- local dev setup
├── scanner.py          <- core scan + score + AI explain logic
└── README.md           <- this file
```

---

## Clone and run locally (for developers)

```bash
# 1. Clone the repo
git clone [https://github.com/kchrllokesh321/ShieldOps.git](https://github.com/kchrllokesh321/ShieldOps.git)
cd ShieldOps

# 2. Start Ollama
docker compose up -d ollama

# 3. Pull the AI model (first time only)
docker exec -it shieldops-ollama ollama pull qwen2.5:0.5b

# 4. Build the scanner
docker compose build scanner

# 5. Run your first scan
docker compose run --rm scanner alpine/ollama
```

---

## Scoring system

| Score | Status | Meaning |
|---|---|---|
| 70-100 | GOOD | Safe to deploy |
| 40-69 | NEEDS ATTENTION | Fix Critical and High CVEs |
| 0-39 | CRITICAL RISK | Do not deploy |

Penalty per CVE: Critical = -10, High = -5, Medium = -2, Low = -1

---

## Requirements

| Requirement | Minimum |
|---|---|
| Docker | 20.x or higher |
| RAM | 2GB free (for Qwen 2.5:0.5b) |
| Disk | 3GB free (model + scanner image) |
| OS | Windows 10+, Ubuntu 20+, macOS 12+ |

---

## Roadmap

- [x] CVE scanning via Trivy
- [x] AI-powered plain English explanations (Qwen 2.5)
- [x] Security score 0-100
- [x] One-command installer (Linux, macOS, Windows)
- [ ] Auto-fix PR generation
- [ ] GitHub Actions / GitLab CI plugin
- [ ] Team dashboard
- [ ] SOC2 / ISO27001 compliance reports
- [ ] Kubernetes cluster scanning

---

## Why ShieldOps

| Feature | ShieldOps | Docker Scout | Snyk | NemoClaw |
|---|---|---|---|---|
| Works for any stack | YES | YES | YES | NO - NVIDIA only |
| Runs locally | YES | NO | NO | NO |
| AI fix generation | YES | NO | NO | NO |
| Plain English explain | YES | NO | Partial | NO |
| Free forever | YES | Partial | Partial | NO |
| No data sent to cloud | YES | NO | NO | NO |
| One-command install | YES | NO | NO | NO |

---

## Contributing

Pull requests are welcome. Please open an issue first at
https://github.com/kchrllokesh321/ShieldOps/issues

---

## License

MIT - free to use, modify, and distribute.

---

*Built with Trivy, Ollama, and Qwen 2.5.*

*GitHub: https://github.com/kchrllokesh321/ShieldOps*
```
