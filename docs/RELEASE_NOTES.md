# Release 1.0 — academic completion package

Source baseline: GitHub `s-mansoor-987/AttackGraphX`, development commit `876238ac5886e4ebeda30859d904d92f57c798b3`.

This release package retains the user's original frontend and branding and adds:

- Graph legend, red selected arrowheads, ranked selectable routes, pan and zoom.
- Multi-asset assessment using explicitly authorized lab targets; no fabricated lateral movement.
- Evidence quality and CVE coverage states, separate CVSS/exposure, deterministic ranking, KEV context and prioritized remediation.
- Offline demo (changed deliberately from live NVD-dependent demo to deterministic illustrative records).
- Optional local AI summary, not enabled by default; core recommendations remain deterministic.
- Enhanced PDF with branding, selected route visual, ranked route table, coverage and remediation; JSON export.
- Authentication hardening with rate limits and password change + session revocation, owner isolation, same-origin controls and audit history.
- Windows setup/start helpers, README, offline test suite and CI configuration.

## GitHub update (operator controlled)

This package does not push or merge into GitHub automatically. Stop the old server and back up your existing project and data.db. Copy the release project's source files into your existing repository clone **without overwriting its .git directory or existing database**. Keep .gitignore and never upload database files or API keys. In PowerShell inside the existing repository:

```powershell
git status
git switch development
# Copy the new source files after switching branches.
git add .
git status
# Review staged files before committing.
git commit -m "Complete AttackGraphX academic release 1.0"
git push origin development
```

Open your GitHub repository, create a pull request from development into main, verify CI passes and inspect the changes, then merge when you are satisfied. Create a release/tag v1.0.0 only after your on-machine acceptance tests. The ZIP includes no .git repository and no GitHub credentials.

This is a complete source package for an academic demonstration, not a claim of production readiness or external security certification. See VALIDATION.md for verification boundaries.
