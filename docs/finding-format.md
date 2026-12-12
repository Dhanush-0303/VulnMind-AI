# Finding format

Every data source (JSON report, Nmap XML, OWASP ZAP JSON) is converted into the
same dictionary and validated by one function, `analyze_data()` in
`app/engines/analyzer.py`.

## Report structure

```json
{
  "scan_metadata": {
    "target": "127.0.0.1",
    "scan_date": "2026-12-10",
    "scanner": "Nmap 7.93"
  },
  "vulnerabilities": [
    {
      "id": "NMAP-127.0.0.1-tcp-445",
      "title": "Open port 445/tcp (microsoft-ds)",
      "severity": "Medium",
      "description": "Text describing exactly what the scan evidence shows.",
      "affected_asset": "127.0.0.1:445/tcp"
    }
  ]
}
```

## Rules

| Field | Rule |
|---|---|
| `id` | Required text, unique within the report |
| `title` | Required text |
| `severity` | One of Critical, High, Medium, Low, Info (case-insensitive) |
| `description` | Required text |
| `affected_asset` | Required text |
| all text | Not empty, at most 5000 characters |
| file | At most 5 MB; `.json` or `.xml` |

## Optional fields

A finding is valid without any of these. Blank or `null` means "not provided".

| Field | Rule |
|---|---|
| `evidence` | Text, at most 5000 characters |
| `confidence` | Low, Medium, High or Confirmed (case-insensitive) |
| `cwe_id` | `79`, `CWE-79` or `cwe-79`; stored as `CWE-79` |
| `recommendation` | Text, at most 5000 characters |
| `cvss_score` | Number from 0.0 to 10.0 |
| `cvss_vector` | CVSS v3.1 base vector, e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |

Derived values (never read from the input file): `cwe_name` and `cwe_url` come
from the local table in `app/core/cwe.py`; `cvss_rating` comes from the score.
If both `cvss_score` and `cvss_vector` are given they must agree, otherwise the
report is rejected. With only a vector, the score is calculated.

CVSS is shown next to, and never mixed into, the internal severity below.

## Severity and scoring

The score is derived from severity only, so results are repeatable.

| Severity | Score |
|---|---|
| Critical | 10 |
| High | 7 |
| Medium | 4 |
| Low | 1 |
| Info | 0 |

These are internal prioritization values, **not** CVSS scores.
Overall risk level = the worst severity present.

## Nmap mapping

- Only ports with state `open` become findings.
- The `id` is `NMAP-<ip>-<protocol>-<port>`.
- Most open ports are rated Info. A small table in `nmap_parser.py`
  (`EXPOSURE_SEVERITY`) rates commonly risky services, for example Telnet (High)
  or SMB and Remote Desktop (Medium).
- If Nmap only guessed the service from the port number (`method="table"`), the
  description says so.
- Every finding states that an open port is not a confirmed vulnerability.

## OWASP ZAP mapping

- Input: ZAP "Traditional JSON Report".
- One finding per alert type per site. ZAP lists every affected URL under the
  alert; we show up to 5 example URLs and the total count.
- The `id` is `ZAP-<alertRef>-<host>-<port>`. Repeated alerts are merged and
  identical URL instances are counted once.
- Severity: ZAP High, Medium, Low and Informational map to the same names.
  ZAP has no Critical level.
- Alerts with ZAP confidence "False Positive" are skipped.
- ZAP's confidence, one evidence sample, the recommended fix and the CWE number
  are stored in the separate optional fields (`confidence`, `evidence`,
  `recommendation`, `cwe_id`). The description holds ZAP's explanation and the
  affected URLs.

## Safety rules for input files

- XML is parsed with `defusedxml` (blocks entity bombs and XXE).
- ZAP HTML snippets lose their tags; control and invisible characters are removed.
- Parsed text is plain text. Anything that displays it in a web page must escape it.
- Text from scans (service names, banners) is reduced to printable ASCII and
  100 characters.
- All hosts in an Nmap file and all sites in a ZAP report must be in `authorized_assets.json`, otherwise the
  whole report is refused.
  