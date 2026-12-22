# Automated Container Vulnerability Management (`atlas-container-vuln-scanner`)

A lightweight, zero-runtime-dependency Python scanner that discovers running Docker container images, audits them with [Trivy](https://github.com/aquasecurity/trivy) for **actionable** (`--ignore-unfixed`) `HIGH` and `CRITICAL` CVEs, ranks the top findings per image, and delivers a color-coded summary embed to Discord via webhook.

Designed with **security-by-default** and **OPSEC hygiene** in mind: no real webhooks, internal IPs, or personal identifiers are stored in the repository, and `.env` files plus JSON scan reports are strictly blocked by `.gitignore`.

## Key Features

- **Automatic Image Discovery or Explicit Targets:** Queries running containers via `docker ps --format '{{.Image}}'` (deduplicated) or scans an explicit `--images` list.
- **Safe Subprocess Execution:** Invokes `docker` and `trivy` strictly with argument lists (`shell=False`), resolved executable paths, timeouts, and image-reference validation to block option injection.
- **Actionable Signal Over Noise:** Filters Trivy output to `HIGH,CRITICAL` with `--ignore-unfixed`, counts severity totals per image, and ranks the top 3 distinct actionable CVEs (severity, CVSS score, CVE ID) with package, installed version, and fixed version.
- **Color-Coded Discord Embeds:**
  - Red (`#E74C3C`) when any `CRITICAL` CVE is present
  - Amber (`#F39C12`) when `HIGH` CVEs or scan errors are present
  - Green (`#2ECC71`) when all scanned images are clean
- **Zero-Friction Demo Mode:** `--demo` runs end-to-end against synthetic Trivy JSON reports with no Docker daemon, Trivy binary, or webhook required.
- **Zero Runtime Dependencies:** Uses only the Python standard library; `pytest` and `bandit` are needed only for development and CI.

## Architecture & Workflow

```mermaid
flowchart LR
    A["Trigger (Cron / CI / Manual)"] --> B{"Target Source"}
    B -->|"Auto-discover"| C["docker ps --format '{{.Image}}'"]
    B -->|"Explicit list"| D["--images flag"]
    B -->|"Demo mode"| M["Mock Trivy JSON"]
    C --> E["Validate Image Refs"]
    D --> E
    E --> F["Trivy Image Scan (HIGH,CRITICAL, ignore-unfixed)"]
    F --> G["Parse JSON & Rank Top 3 CVEs"]
    M --> G
    G --> H["Build Color-Coded Discord Embed"]
    H --> I{"Delivery Mode"}
    I -->|"--demo / --dry-run"| J["Print Report & Payload Preview"]
    I -->|"Live"| K["HTTPS POST to Discord Webhook (.env)"]
    K --> L["Triage Against SLA Policy"]
```

## Vulnerability Triage Policy

This project focuses on **actionable** vulnerabilities (findings with a published vendor fix). Teams adopting the scanner should triage alerts using the following SLA targets:

| Severity | CVSS Range | Remediation SLA | Required Action | Escalation Path |
| :--- | :--- | :--- | :--- | :--- |
| **CRITICAL** | 9.0 - 10.0 | **<= 48 hours** | Immediately patch/rebuild image, rotate exposed secrets if applicable, and redeploy | Service owner + Security Lead immediately (page on-call if internet-facing or actively exploited) |
| **HIGH** | 7.0 - 8.9 | **<= 14 days** | Schedule base image or package upgrade in the current sprint and verify via CI rescan | Service owner; escalate to Engineering Manager if overdue past day 10 |
| **MEDIUM** *(reference)* | 4.0 - 6.9 | **<= 30 days** | Track in backlog and resolve during routine dependency updates (excluded from Discord alert noise) | Standard sprint planning |
| **LOW** *(reference)* | 0.1 - 3.9 | **<= 90 days / next rebuild** | Remediate opportunistically during scheduled base image refreshes | No escalation required |

> **Exception handling:** If a `HIGH` or `CRITICAL` CVE is not reachable in runtime or lacks a safe upgrade path, document a time-bound risk acceptance (maximum 30 days) with compensating controls and review it before expiry.

## Quick Start

### 1. Clone the repository

```bash
git clone https://github.com/<your-username>/atlas-container-vuln-scanner.git
cd atlas-container-vuln-scanner
```

### 2. Run in demo mode (no Docker or webhook required)

```bash
python3 -m src.scanner --demo
```

Example output:

```text
=== [DEMO] Container Vulnerability Scan Report (Synthetic Mock Data) ===

[CRITICAL] demo-api:1.4.2: 2 CRITICAL, 2 HIGH
  - **CVE-2026-0001** `openssl`: `3.0.13-1` -> `3.0.15-1` (CRITICAL, CVSS 9.8)
  - **CVE-2026-0003** `zlib1g`: `1:1.2.13-1` -> `1:1.2.13-3` (CRITICAL, CVSS 9.1)
  - **CVE-2026-0002** `libcurl4`: `7.88.1-10` -> `7.88.1-12` (HIGH, CVSS 8.1)

[HIGH] demo-worker:2.1.0: 0 CRITICAL, 2 HIGH
  - **CVE-2026-0005** `cryptography`: `42.0.0` -> `42.0.8` (HIGH, CVSS 7.8)
  - **CVE-2026-0006** `urllib3`: `2.0.5` -> `2.2.2` (HIGH, CVSS 7.4)

[CLEAN] demo-static:1.0.0: 0 CRITICAL, 0 HIGH

Summary: 3 image(s) | 2 CRITICAL | 4 HIGH
```

### 3. Configure Discord notifications (for live runs)

Copy the template and add your own Discord webhook URL:

```bash
cp .env.example .env
# Edit .env and set DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/<ID>/<TOKEN>
```

> `.env` and all `*.json` report files are ignored by `.gitignore` so secrets and raw scan output are never committed.

### 4. Scan containers

Prerequisites for live scans: **Trivy** (`trivy`) and (for auto-discovery) **Docker** (`docker`).

```bash
# Scan all running Docker container images and send the Discord embed
python3 -m src.scanner

# Scan explicit images without sending to Discord
python3 -m src.scanner --images nginx:1.25-alpine python:3.11-slim --dry-run

# Exit with status code 1 if any CRITICAL finding is detected (useful for CI/CD gates)
python3 -m src.scanner --images my-app:1.0.0 --fail-on-critical
```

## Development & Verification

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt

pytest -v
bandit -r src/
```

## Continuous Integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push and pull request to `main` with least-privilege `contents: read` permissions:

1. **pytest** unit tests covering clean images, `HIGH`/`CRITICAL` ranking, Discord payload formatting, webhook validation, `.env` parsing, and safe subprocess usage.
2. **Demo smoke check** (`python -m src.scanner --demo`).
3. **Bandit** static application security testing across `src/`.
4. **Trivy** filesystem scan via `aquasecurity/trivy-action@v0.36.0` failing the pipeline on actionable `HIGH` or `CRITICAL` issues.

## Security & OPSEC Controls

- **No secrets in source control:** Strict `.gitignore` blocks `.env`, `.env.*` (except `.env.example`), `*.json`, `*.sarif`, report folders, and `.venv/`.
- **Strict webhook validation:** Only `https://` URLs targeting official Discord webhook hosts and `/api/webhooks/` paths are accepted; webhook tokens are never printed in error messages.
- **No shell injection:** All external commands execute with argument lists (`shell=False`), absolute resolved binary paths, and validated OCI image references.
- **Discord API safety:** Embed fields and total character counts are truncated to stay within Discord payload limits (25 fields, 1024 chars per field, 6000 chars total).

## License

MIT — adapt freely for your own container security automation.
