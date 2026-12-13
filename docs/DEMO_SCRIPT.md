# VulnMind AI - 3 minute demo

Use only the sample reports. Never demo with real client data on screen.

## Before you start (once)
- Server running on https://127.0.0.1:8443, a user created with `manage_users.py`.
- `$env:GEMINI_API_KEY` set in the terminal window you will use.
- Browser tab open at https://127.0.0.1:8443/dashboard (certificate warning already accepted).
- Terminal font large, key never visible. Keep the key in a password manager.

## Script

| Time | Say | Do |
|---|---|---|
| 0:00 | "Scanners give you long reports. VulnMind turns them into a ranked, explained list. It analyzes scan results you give it; it never scans or exploits anything." | Show the README title. |
| 0:20 | "Every target must be on my authorized list, or the report is refused." | Open `authorized_assets.json`. |
| 0:35 | "One command ranks the findings." | `python main.py sample_reports\sample_cvss.json` |
| 1:05 | "Critical first, with CVSS and the CWE reference. Scores are internal priorities, not CVSS." | Point at the SQL injection finding and the summary. |
| 1:20 | "The same works for Nmap and OWASP ZAP files." | `python main.py sample_reports\sample_nmap.xml` (note: an open port is an exposure to review, not a confirmed vulnerability) |
| 1:45 | "The AI only explains verified findings. It cannot run commands, and its answer is checked so it cannot invent CVE numbers." | `python main.py sample_reports\sample_cvss.json --ai --ai-limit 1` |
| 2:15 | "For teams there is a dashboard with per-user keys." | Dashboard: enter key, click a row. |
| 2:40 | "And a PDF for the client." | Click Download PDF, show the summary table and footer. |
| 2:55 | "Open source, tested, and honest about its limits." | `python -m pytest -q` result on screen (490 passed). |

## If something fails
- 429 from the AI: say "free-tier limit", skip the AI step, carry on.
- Dashboard asks for the key again after a reload: expected, the key is kept in memory only.
- Certificate warning: expected, the certificate is local.

## Tailor the opening (10 seconds)
- Students: "This is a practice tool for turning lab scan results into a report."
- Freelancers/small teams: "This cuts the time from raw scan to client-ready report."
- Hiring managers/investors: "I built the whole pipeline: parsing, safety checks, API, dashboard, tests."


## Optional 30-second extension: before and after (freelancers, small teams)

| Time | Say | Do |
|---|---|---|
| +0:00 | "Clients ask what changed since the last scan." | Dashboard: open **Compare two analyses**. |
| +0:10 | "Pick the old and the new scan. New, fixed, unchanged and changed severity are separated, and the matching rule is shown." | Choose two different reports (for example the scan and the CVSS sample) and click Compare. |
| +0:25 | "And one PDF can cover both." | Click **Download combined PDF** and show the overview page. |

Note: comparing two copies of the same report shows everything as unchanged. Use two different samples for a visible result.