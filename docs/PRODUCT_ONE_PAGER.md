# VulnMind AI - one page

## The problem
Scanners such as Nmap and OWASP ZAP produce long, noisy output. Turning it into a
prioritized, readable report takes hours, and unclear findings get skipped.

## What VulnMind does
- Reads Nmap XML, ZAP JSON or its own JSON format.
- Refuses any target that is not on your authorized list.
- Ranks findings by severity and confidence, adds CWE names and CVSS scores
  where the report supplies them.
- Optional AI explanations in plain language, limited to the finding's own
  evidence and checked against invented references.
- Per-user history, a dashboard, and a PDF report.
- Comparison of two scans of the same target: new, fixed, unchanged and severity-changed findings.
- One combined PDF covering several reports, with an overview and a section for each.

## What it does not do
- It does not scan, exploit, or run commands. It analyzes results you provide.
- It does not confirm vulnerabilities. Findings come from your scanner.
- It is not a replacement for a security professional's judgment.

## Why trust it
- Authorization first: deny-by-default scope, audit log, per-user keys, rate limits.
- Untrusted input is handled defensively (size caps, safe XML parsing, malformed reports refused).
- AI output is validated and kept separate from deterministic results.
- 490 automated tests, a recorded AI evaluation (10 of 10 cases passed on 2026-12-13),
  and a dependency audit with no known vulnerabilities.

## Status and limits (be upfront)
Working prototype for a single server. Local certificate, in-memory rate limits,
no key expiry yet. See the deployment checklist in the README.

## Who it is for
Learners practising on lab targets, freelancers and small teams delivering
assessment reports, and anyone reviewing the project as a portfolio piece.

## Optional 30-second extension: before and after (freelancers, small teams)

| Time | Say | Do |
|---|---|---|
| +0:00 | "Clients ask what changed since the last scan." | Dashboard: open **Compare two analyses**. |
| +0:10 | "Pick the old and the new scan. New, fixed, unchanged and changed severity are separated, and the matching rule is shown." | Choose two different reports (for example the scan and the CVSS sample) and click Compare. |
| +0:25 | "And one PDF can cover both." | Click **Download combined PDF** and show the overview page. |

Note: comparing two copies of the same report shows everything as unchanged. Use two different samples for a visible result.