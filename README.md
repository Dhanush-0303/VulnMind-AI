# VulnMind AI

AI-assisted vulnerability assessment platform (early development).

VulnMind AI reads vulnerability scan results, validates them, ranks the findings
by risk and produces a security summary. Detection and scoring are
**deterministic**. AI-generated explanations (planned) will be kept separate
and will only describe verified scan evidence.

> **Authorized use only.** Scan only systems you own or have explicit written
> permission to test. The tool refuses any target that is not listed in
> `authorized_assets.json`.

## Status

| Phase | Feature | State |
|---|---|---|
| 1 | Analysis engine (JSON load, validation, scoring, summary) | Done |
| 2 | Nmap XML parser and scope validation | Done |
| 3 | OWASP ZAP parser and local practice site | Done |
| 4 | CVE / CWE / CVSS intelligence | Planned |
| 5 | AI security analyst | Planned |
| 6+ | API, dashboard, PDF reports | Planned |

## Requirements

- Python 3.12 or newer
- Windows, Linux or macOS
- [Nmap](https://nmap.org/download) (only to create your own scans)

## Setup (Windows PowerShell)

```powershell
git clone https://github.com/Dhanush-0303/VulnMind-AI.git
cd VulnMind-AI
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Usage

```powershell
# Built-in sample JSON report
python main.py

# Sample Nmap scan
python main.py sample_reports\sample_nmap.xml

# Sample OWASP ZAP report
python main.py sample_reports\sample_zap.json

# Machine-readable output
python main.py sample_reports\sample_nmap.xml --json

# Check whether a target is authorized
python -m app.core.scope 127.0.0.1
```

### Scan your own machine with Nmap

```powershell
python -m app.core.scope 127.0.0.1
nmap -sT -Pn -p 1-1024 --open -oX sample_reports\local_nmap_raw.xml 127.0.0.1
python main.py sample_reports\local_nmap_raw.xml
```

Files named `*_raw.xml` and `*_raw.json` are ignored by Git because they contain details of your machine.

### Scan the practice website with OWASP ZAP

A deliberately weak demo site is included for safe practice. It listens only on
`127.0.0.1`. See [docs/zap-demo-guide.md](docs/zap-demo-guide.md).

```powershell
python lab\demo_site.py
```

## Authorized assets

Edit `authorized_assets.json` to list what you may scan (IPs, CIDR ranges up to
`/16`, or exact hostnames):

```json
{ "authorized_assets": ["127.0.0.1", "192.168.56.0/24"] }
```

Every allow/deny decision is written to `logs/vulnmind.log`.

## Severity scale (internal, not CVSS)

| Severity | Score |
|---|---|
| Critical | 10 |
| High | 7 |
| Medium | 4 |
| Low | 1 |
| Info | 0 |

An open port is reported as an *exposure to review*, never as a confirmed
vulnerability. See [docs/finding-format.md](docs/finding-format.md).

## Tests

```powershell
python -m pytest -q
```

## Project layout

```
app/
  core/       scope validation, logging
  engines/    analysis engine
  parsers/    scanner output parsers (Nmap, OWASP ZAP)
lab/              deliberately weak local practice site
sample_reports/   sample inputs
tests/            pytest tests
docs/             documentation
main.py           command-line entry point
```