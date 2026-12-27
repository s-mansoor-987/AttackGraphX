<p align="center"><img src="static/brand-logo.png" width="580" alt="AttackGraphX logo"></p>

# AttackGraphX — Academic Release 1.0

**See the Risk. Secure the Path.**

AttackGraphX is an academic defensive-security platform for authorized lab network exposure assessment. It discovers observable TCP services, associates potential vulnerabilities with version-specific software identifiers, visualizes hypothetical exposure paths, and prioritizes remediation. It does not exploit hosts or establish actual compromise.

University: KLH University, Hyderabad · B.Tech CSE (Cyber Security & Blockchain).

## What's included

- Original branded login, secure registration, profile page, dashboard and navigation.
- Case-insensitive unique usernames, scrypt password hashing, session expiration, password change, account audit history, rate limits and same-origin request protection.
- Offline synthetic demo with 3 hosts, 7 services, 4 exposure findings, 2 illustrative CVE matches and 9 hypothetical routes.
- Authorized single- or multi-host private IPv4 assessment (up to 3 explicit IPs or local hostnames); Nmap TCP service discovery.
- Version-specific NVD enrichment, bounded lookups, explicit missing/partial/unavailable evidence states, CVSS severity and CISA KEV context.
- Interactive graph with severity legend, selected red arrows, ranked route table, keyboard-accessible controls, zoom and drag-to-pan.
- Separate exposure heuristics and CVSS score, per-host summary, coverage accounting and explainable remediation prioritization.
- Optional local Ollama AI summary (no target addresses or profile data sent to the model); not required for normal use.
- Owner-isolated assessment history, branded paginated PDF with selected route diagram, and JSON export.
- Offline regression tests and GitHub Actions workflow.

## Architecture

```mermaid
flowchart TD
    A[Registration / login] --> B[FastAPI authenticated dashboard]
    B --> C{Assessment mode}
    C -->|Demo| D[Local synthetic fixture]
    C -->|Authorized private lab| E[Nmap service discovery]
    E --> F[Service and version evidence]
    D --> F
    F --> G[Exposure rules and NVD potential matches]
    G --> H[CISA KEV context]
    H --> I[Evidence-linked graph and ranked routes]
    I --> J[Risk and coverage assessment]
    J --> K[Expert-system remediation]
    K --> L[Dashboard / PDF / JSON]
    K --> M[Optional local AI summary]
    L --> N[(SQLite assessment history)]
```

## File structure

```text
AttackGraphX/
  main.py                 FastAPI routes, auth, scanning and persistence
  vulnerability_engine.py  NVD CPE/CVE enrichment and CVSS parsing
  analysis_engine.py      Graph generation, route ranking and risk coverage
  intelligence.py         CISA KEV context and remediation expert system
  local_ai.py             Optional loopback-only Ollama summary
  reports.py              Branded ReportLab PDFs
  static/                 HTML, CSS, JavaScript, original logo and icon
  test_app.py             Offline API/security/analysis regression tests
  tests/                  Frontend smoke test
  docs/                   Release notes, sample report, validation guide
  setup.bat               First-run Windows setup
  start.bat               Subsequent Windows startup
  requirements.txt
  .github/workflows/tests.yml
  .gitignore
```

Technologies: Python 3.11+, FastAPI, SQLite, Nmap, NetworkX (optional graph consistency checks), HTML, CSS, JavaScript, HTTPX, ReportLab.

## Install on Windows

1. Install Python 3.11 or later (include the Python launcher).
2. Extract the ZIP and open the AttackGraphX folder in VS Code.
3. Double-click `setup.bat`, or run these commands in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000**. Create your own account. On subsequent runs, double-click `start.bat`. Stop with Ctrl+C. No default account, database, credentials or API keys are included. The SQLite database is created automatically in the project folder. If replacing an older version, stop its server and back up its project and data.db first; the existing table schema is retained, but back up before migrating.

For macOS/Linux, use `python3 -m venv .venv` and `.venv/bin/python -m pip install -r requirements.txt`, then `.venv/bin/python -m uvicorn main:app --host 127.0.0.1 --port 8000`.

## Demonstration

1. Sign in. Select Network Discovery → Run demo.
2. View Dashboard, Hosts, Vulnerability Assessment and Threat Intelligence.
3. Open Attack Graph: select a ranked route, zoom/reset and drag to pan.
4. Open Risk Assessment and review coverage and remediation.
5. Open Security Reports → Download PDF or Export JSON.
6. Open My Profile → update details or change password.

Demo uses a fixed illustrative dataset with no network requests or Nmap dependency. Its CVEs and scores are fixtures, not a current NVD/KEV response. No exploitation occurs.

## Authorized live assessment

Install Nmap and confirm it is on PATH (`nmap --version`). Use only a lab machine you own or have written permission to assess. Select one to three explicitly authorized private IPv4 IPs or local hostnames, comma-separated. Public addresses, IPv6, URLs and ranges are rejected. Nmap checks selected TCP ports and service fingerprinting; no open ports does not prove host reachability or safety. A scan can take several minutes. Do not expose the application to the internet.

CVE data is retrieved from NVD when a supported version-specific CPE and version evidence exist; at most five distinct CPEs and first 20 results per CPE are queried per assessment. Partial and unavailable results are reported; an empty result is not proof of safety. CISA KEV context is retrieved only for observed potential CVE matches. Production feed/network access may be unavailable.

Optional PowerShell environment variables (set before starting the server):

```powershell
$env:ATTACKGRAPHX_ALLOWED_NETWORKS = "127.0.0.1/32,192.168.100.0/24"
$env:ATTACKGRAPHX_OFFLINE = "1" # disables live NVD/KEV lookups; omit for live feeds
# $env:NVD_API_KEY = "your-own-key"  # optional; never commit it
# $env:ATTACKGRAPHX_ENABLE_KEV = "0" # disable KEV feed
```

Use an allowlist matching your real approved lab, not the example network. If no allowlist is configured, private/loopback checks still apply. For local HTTP, keep the app bound to loopback. HTTPS deployments require proper reverse-proxy configuration, secure cookies and independent hardening; not provided as a production service.

## Risk algorithm and interpretation

Exposure score = maximum matched open-port rule score (0 indicates no rule matched, not safety). CVSS score = maximum valid potential CVE score, or unknown when there are no scored matches. Route priority = maximum of its exposure and CVSS values. Rank descending; stable tie-break by node IDs. Severity bands are numeric heuristics, not probabilities. Known-exploited context raises remediation priority without altering NVD base scores. P1 = KEV or score ≥9, P2 ≥7, P3 ≥4, Review otherwise. Each recommendation includes a reason, action and validation step.

Each graph route links the assessment origin, an observed service, optionally a potential CVE, and its host. Graph supports multiple explicitly assessed assets but does **not** fabricate host-to-host reachability, privilege escalation or lateral exploit paths. Independent network topology and verified preconditions would be required for that extension.

## Optional AI summary

The normal expert-system recommendations are always available; an LLM is not required. To enable the optional local summary, install Ollama separately, start its local service and install a model supported by your machine. Set `$env:ATTACKGRAPHX_OLLAMA_MODEL = "your-installed-model-name"` before starting the app. Click Generate optional local AI summary on Risk Assessment. The model receives only priority counts and a generic defensive prompt. Its output is labeled unverified; review it before use. The endpoint is disabled by default and does not send credentials or targets to an external AI API.

## Tests and release

```powershell
.\.venv\Scripts\python.exe -m unittest -v test_app
# Optional pytest equivalent:
.\.venv\Scripts\python.exe -m pytest -v
# Optional frontend smoke test requires Node.js:
node --check static/app.js
node tests/frontend-smoke.cjs
```

Tests use a temporary isolated database and offline fixtures, not a live external target. See [validation](docs/VALIDATION.md), [release notes](docs/RELEASE_NOTES.md) and the [sample synthetic report](docs/Sample_Demo_Report.pdf).

## Security and limitations

Academic prototype; not a penetration-testing exploit engine, production-grade vulnerability scanner or automatic patching system. Port rules do not establish vulnerabilities. CPE matches, CVSS, KEV status and AI recommendations require analyst validation. Real Nmap lab smoke testing, real feed validation, live local model testing and production hardening must be performed in the user's environment. No scan authorization can be verified automatically; the operator is responsible.

Never commit data.db, environment files, session tokens, real reports or API keys. GitHub release and deployment are operator-controlled.
