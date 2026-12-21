

# ShieldOps
  
**AI-powered DevSecOps platform — built for everyone.**
 
Scan any Docker image for vulnerabilities. Get plain-English AI explanations. Get the exact fix. Block bad images from deploying. All running locally — no cloud, no API keys, no data sent anywhere.
 
[![GitHub](https://img.shields.io/badge/GitHub-kchrllokesh321%2FShieldOps-blue?logo=github)](https://github.com/kchrllokesh321/ShieldOps)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/kchrllokesh321/ShieldOps/blob/main/LICENSE)
[![Docker](https://img.shields.io/badge/Runs%20on-Docker-2496ED?logo=docker)](https://docker.com)
 
---
 
## What it does
 
ShieldOps scans your Docker image for vulnerabilities, enriches every CVE with data from the NVD database, then uses a local AI model to explain in plain English what an attacker can do and exactly how to fix it.
 
```text
docker image → scan → CVE list → NVD enrichment → AI explains → fix suggestion → security score
```
 
---
 
## Before you install
 
You only need one thing installed on your machine:
 
**Docker Desktop** — download from https://docker.com and make sure it is running before you proceed.
 
That is the only requirement. Everything else (Ollama, AI model, scanner) is installed automatically.
 
---
 
## Install
 
> **Works on Windows (Git Bash), macOS, and Linux with a single command.**
 
```bash
curl -fsSL https://raw.githubusercontent.com/kchrllokesh321/ShieldOps/main/install.sh | bash
```
 
### What happens during install
 
The installer runs automatically and does the following steps in order:
 
```
Step 1 — Checks that Docker is running
Step 2 — Finds a free port for Ollama (uses 11434, falls back to 11435 if taken)
Step 3 — Starts the Ollama AI container
Step 4 — Downloads the qwen2.5:0.5b AI model (~398MB, one time only)
Step 5 — Builds the ShieldOps scanner from GitHub source
Step 6 — Creates the shieldops command on your machine
```
 
When it finishes you will see:
 
```
══════════════════════════════════════════════════════
  ShieldOps installed successfully!
══════════════════════════════════════════════════════
 
  AI model :  qwen2.5:0.5b  (398MB, runs locally)
  Ollama   :  port 11434
 
  Scan an image:
  shieldops scan alpine/ollama
  shieldops scan nginx:latest
  shieldops scan your-org/your-image:tag
 
  Uninstall:  shieldops uninstall
  GitHub  :   https://github.com/kchrllokesh321/ShieldOps
```
 
### Windows users — one extra step after install
 
After the installer finishes, run this once to make the `shieldops` command available permanently:
 
```bash
echo 'export PATH=$HOME/bin:$PATH' >> ~/.bashrc && source ~/.bashrc
```
 
Then close and reopen your terminal, or run `source ~/.bashrc`.
 
---
 
## Scan an image
 
### Public image (no login needed)
 
```bash
shieldops scan nginx:latest
shieldops scan alpine/ollama
shieldops scan node:20
```
 
### Private image (login first)
 
```bash
# Step 1 — login to Docker Hub with your credentials
docker login
 
# Step 2 — scan your private image using the full name
shieldops scan your-org/your-repo:your-tag
```
 
---
 
## Example output
 
```text
[shieldops] Scanning alpine/ollama with Trivy...
 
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
 
## Uninstall
 
To completely remove ShieldOps from your machine:
 
```bash
shieldops uninstall
```
 
This removes the Ollama container, the AI model (~400MB), the scanner image, and the `shieldops` command. Your machine is left exactly as it was before install.
 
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
|                  NVD  v  enrich                 |
|                 +----------+                    |
|                 | Qwen2.5  |                    |
|                 |   :0.5b  |                    |
|                 | (Ollama) |                    |
|                 +----------+                    |
|                  explains + fixes               |
+-------------------------------------------------+
```
 
| Component | What it does | Based on |
|---|---|---|
| Trivy | Scans image for CVEs | aquasecurity/trivy |
| NVD API | Enriches CVEs with full technical details | nvd.nist.gov (free) |
| Qwen 2.5:0.5b | Explains CVEs + generates fix (local AI) | Alibaba / Ollama |
| Scorer | Calculates security score 0–100 | Custom |
 
Everything runs locally inside Docker. No data leaves your machine.
 
---
 
## Developer setup (clone and run locally)
 
If you want to modify ShieldOps or contribute, clone the repo and use Docker Compose directly.
 
```bash
# 1. Clone the repo
git clone https://github.com/kchrllokesh321/ShieldOps.git
cd ShieldOps
 
# 2. Start Ollama
docker compose up -d ollama
 
# 3. Pull the AI model (first time only — ~398MB)
docker exec -it shieldops-ollama ollama pull qwen2.5:0.5b
 
# 4. Build the scanner
docker compose build scanner
 
# 5. Run a scan
docker compose run --rm scanner alpine/ollama
```
 
After making code changes:
 
```bash
# Rebuild and scan
docker compose build scanner
docker compose run --rm scanner nginx:latest
```
 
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
 
## Scoring system
 
| Score | Status | Meaning |
|---|---|---|
| 70–100 | GOOD | Safe to deploy |
| 40–69 | NEEDS ATTENTION | Fix Critical and High CVEs |
| 0–39 | CRITICAL RISK | Do not deploy |
 
Penalty per CVE: Critical = −10, High = −5, Medium = −2, Low = −1
 
---
 
## Requirements
 
| Requirement | Minimum |
|---|---|
| Docker Desktop | 20.x or higher |
| RAM | 2GB free (for Qwen 2.5:0.5b) |
| Disk | 3GB free (model + scanner image) |
| OS | Windows 10+, Ubuntu 20+, macOS 12+ |
 
---
 
## Roadmap
 
- [x] CVE scanning via Trivy
- [x] NVD database enrichment for specific AI explanations
- [x] AI-powered plain English explanations (Qwen 2.5)
- [x] Security score 0–100
- [x] One-command installer (Linux, macOS, Windows)
- [x] Private image scanning via docker login
- [x] Smart port detection (no conflicts with other apps)
- [ ] Auto-fix PR generation
- [ ] GitHub Actions / GitLab CI plugin
- [ ] Team dashboard
- [ ] SOC2 / ISO27001 compliance reports
- [ ] Kubernetes cluster scanning
---
 
## Why ShieldOps
 
| Feature | ShieldOps | Docker Scout | Snyk |
|---|---|---|---|
| Works for any stack | YES | YES | YES |
| Runs locally | YES | NO | NO |
| AI explanation of each CVE | YES | NO | NO |
| NVD-enriched specific fixes | YES | NO | Partial |
| Free forever | YES | Partial | Partial |
| No data sent to cloud | YES | NO | NO |
| One-command install | YES | NO | NO |
 
---
 
## Contributing
 
Pull requests are welcome. Please open an issue first at
https://github.com/kchrllokesh321/ShieldOps/issues
 
---
 
## License
 
MIT — free to use, modify, and distribute.
 
---
 
*Built with Trivy, Ollama, and Qwen 2.5. GitHub: https://github.com/kchrllokesh321/ShieldOps*
 
