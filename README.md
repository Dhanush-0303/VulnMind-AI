# VulnMind AI

An authorized, defensive vulnerability-analysis tool. It reads scan results
(Nmap XML, OWASP ZAP JSON, or its own JSON format), checks that every target is
one you are allowed to test, ranks the findings, and can ask an AI model to
explain them. Results are stored per user and shown in a dashboard or a PDF.

**Use it only on systems you own or have written permission to test.**
It analyzes scan results you provide. It does not scan, exploit or run commands.

## What it does

- Parses Nmap XML, ZAP JSON and VulnMind JSON through one validation path.
- Refuses reports for targets that are not in `authorized_assets.json`.
- Ranks findings with an internal score (Critical 10, High 7, Medium 4, Low 1, Info 0).
  This is not CVSS. CWE names and CVSS 3.1 scores are shown when a report supplies them.
- Optional AI explanations (Gemini) that only see finding text, never asset names,
  and are checked so they cannot invent CVE, CWE or URL references.
- A web API with per-user keys, rate limits, saved history, and PDF reports.
- A dashboard at `/dashboard` for browsing, deleting and downloading your analyses.
- Comparison of two saved analyses (new, fixed, unchanged and severity-changed findings).
- One combined PDF for several analyses, with an overview and a section for each.

## Setup (Windows, PowerShell)

```powershell
cd C:\Projects\VulnMind-AI
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -q
```

Python 3.12 or newer. For development tools (`pip-audit`):
`pip install -r requirements-dev.txt`.

## Command line

```powershell
python main.py                              # sample report
python main.py sample_reports\sample_cvss.json
python main.py scan.xml --json              # machine-readable
python main.py report.json --ai             # AI explanations (needs GEMINI_API_KEY)
```

Set the AI key in your environment only, never in a file:
`$env:GEMINI_API_KEY = "..."`. Without `--ai` nothing leaves your machine.

## Web API and dashboard

1. Create a user (the key is shown once):
   `python manage_users.py create alice`
2. Make a local certificate (once, valid 30 days): `python make_dev_cert.py`
3. Start the server:

```powershell
python -m uvicorn app.api.main:create_server_app --factory --host 127.0.0.1 --port 8443 --ssl-keyfile certs\localhost.key --ssl-certfile certs\localhost.crt --no-server-header
```

4. Open `https://127.0.0.1:8443/dashboard`, accept the local certificate warning,
   and enter your key.

| Route | Purpose |
|---|---|
| `GET /health` | open status check |
| `POST /analyze` | upload `.json` or `.xml`, analyze and save |
| `GET /analyses` | list your saved analyses |
| `GET /analyses/{id}` | one saved analysis |
| `GET /analyses/{id}/report.pdf` | PDF report |
| `GET /compare?baseline=ID&current=ID` | what changed between two of your analyses |
| `GET /reports/combined.pdf?ids=ID&ids=ID` | one PDF for 2 to 10 of your analyses |
| `DELETE /analyses/{id}` | delete an analysis |

All routes except `/health` and the dashboard files need an `X-API-Key` header.

User management: `python manage_users.py list | rotate NAME | revoke NAME`.

## Security summary

- Deny-by-default scope check; no DNS lookups; wide ranges rejected.
- Untrusted input: 5 MB cap, safe XML parsing (no entity expansion), text limits,
  control-character stripping, deeply nested JSON refused.
- API keys are stored only as SHA-256 hashes; each user sees only their own data.
- Rate limits per user and per address; failed-key attempts are blocked for a minute.
- Security headers on every response; interactive API docs are disabled.
- The dashboard inserts report text as plain text only and keeps the key in memory.
- The AI cannot run commands; its output is validated and kept separate from results.
- Audit log in `logs\vulnmind.log` (never contains keys or file names).
- Dependencies are audited with `pip-audit`; see `docs/SECURITY_CHECKS.md`.

## Known limits

- Rate-limit counts reset on restart; keys have no expiry.
- The certificate is self-signed and for local use only.
- One process and one SQLite connection; not built for heavy load.
- Open ports are exposures to review, not confirmed vulnerabilities.

## Deployment checklist (before anyone else uses it)

- [ ] Replace the self-signed certificate with one from a trusted authority.
- [ ] Put the server behind a reverse proxy and keep it off the public internet
      unless users need it.
- [ ] Rotate any key that has appeared in a screenshot, recording or chat.
- [ ] Run `pip-audit -r requirements.txt` and `python -m pytest -q`; both must be clean.
- [ ] Back up `data\vulnmind.db`; it holds scan results, so protect it.
- [ ] Confirm `data/`, `logs/`, `certs/` and `.env` are not in Git.
- [ ] Review `authorized_assets.json` so it lists only systems you may test.
