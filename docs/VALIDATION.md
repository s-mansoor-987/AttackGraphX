# AttackGraphX 1.0 — validation guide

## Verified in the packaging environment

- Python compilation succeeded.
- 15 automated offline tests passed using FastAPI TestClient and a fresh temporary SQLite database.
- JavaScript syntax and dependency-free DOM-contract smoke test passed, including demo metrics, tables, graph selected-path arrow, alternate path selection, zoom/reset and empty rendering.
- Local HTTP server startup and static/API routing smoke test passed.
- HTML ID uniqueness and JavaScript literal-ID mapping were checked.
- Synthetic PDF opened successfully, has 3 pages, and its rendered CVE table and route diagram were inspected.
- The original logo, icon, frontend theme and navigation were preserved from the development branch.

## Test scope and results

| Test | Result |
|---|---|
| Anonymous API requests blocked | Pass |
| Strong passwords, username uniqueness, hashed password storage and cookies | Pass |
| Profile validation and password change, session revocation | Pass |
| Demo graph, ranking, report and JSON export | Pass |
| Cross-account history/report/export isolation | Pass |
| Public targets, ranges, URLs, IPv6 and unauthorized input rejected | Pass |
| Mixed private/public DNS resolution rejected | Pass |
| Nmap XML parsing, missing service and conflicting version handling | Pass |
| Multi-host authorized scan processing with mocked Nmap output | Pass (fixture) |
| NVD response parsing, rejected CVEs and missing score | Pass (fixture) |
| Unknown CVSS remains unknown | Pass |
| Cross-origin protection, content type, logout | Pass |
| Login rate limiting | Pass |
| AI disabled case and mocked optional summary | Pass (fixture) |
| Missing Nmap error handling | Pass |

## What remains environment-dependent

Real Nmap was not installed in the packaging environment; live scanning has been tested using mocked Nmap XML, not VMware or a real lab. Live NVD and CISA KEV services and a real local Ollama model were not reachable/installed here; no external scan or service verification was performed. The Chromium executable was missing, so the frontend was syntax/DOM-contract tested rather than rendered through a full browser end-to-end test. NetworkX was unavailable here; the evidence-linked graph generation's dependency-free route builder was tested, while the optional NetworkX consistency-check branch will run when the requirements are installed. Automated tests are not a substitute for production security review.

## Five-minute Windows demo acceptance

1. Extract the project, run setup.bat, and open http://127.0.0.1:8000.
2. Create an account. Try a weak password and a repeated username to verify rejection. Sign in.
3. Run the demo. Expect 3 hosts, 7 services, 4 exposure findings, 2 illustrative CVE matches and 9 routes. Highest exposure heuristic 8/10; highest fixture CVSS 10/10.
4. In Attack Graph, select path #1 and path #3 and verify red arrowheads/edges change; zoom, pan, reset and clear selection.
5. In Vulnerability Assessment, confirm CVE evidence and missing-CPE statuses display correctly. Check the risk and threat pages. Confirm the optional AI summary reports not configured if there is no installed model.
6. Download the PDF and JSON from Security Reports; verify correct results and report branding.
7. Edit profile, change password, sign in again. Log out and verify the history is inaccessible.

## Authorized on-machine lab acceptance

1. Install Nmap and verify it is on PATH. Use your own isolated/private VMware test network; enable only the interfaces and targets you have authorization to assess. Configure ATTACKGRAPHX_ALLOWED_NETWORKS to your approved subnet(s) if possible.
2. Run a live assessment against loopback or an explicit authorized lab host. Review the observation status, open TCP ports and service fingerprint evidence. A host with no observed ports is not confirmed down or safe.
3. Verify detected software/version against the actual installed application in your lab. Review CVE lookup statuses; if unavailable, do not treat them as zero vulnerabilities. When Internet access is enabled, compare potential matches with official vendor applicability information and NVD. Verify KEV context against the CISA catalog.
4. For multiple assets, enter up to three explicitly authorized hostnames/IPs. Confirm that each asset has its own observations and routes. The tool intentionally does not infer unknown host-to-host connectivity.
5. If desired, configure a locally installed Ollama model and test the optional summary. Review output for correctness; never apply unreviewed recommendations.
6. Create an approved remediation change in your lab, rerun the assessment and compare the observations from the two reports. Avoid changing any unrelated services or credentials.

Collect screenshots or exported reports for the capstone review, with synthetic or appropriately redacted lab data.
