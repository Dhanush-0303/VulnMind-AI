# Scanning the practice site with OWASP ZAP

Only scan systems you own or have written permission to test. The practice site
in `lab/demo_site.py` is safe for this because it runs only on your own computer
(`127.0.0.1`). Its weaknesses are intentional: missing security headers, a
version banner, cookies without protection flags and an unescaped search page.

## 1. Start the practice site

In a terminal with the virtual environment active:

```powershell
python lab\demo_site.py
curl.exe -i http://127.0.0.1:8000
```

The `curl` output should start with `HTTP/1.0 200 OK`. Leave the site running.
Never change the address in `demo_site.py` or expose the site to a network.

## 2. Check the target is authorized

```powershell
python -m app.core.scope 127.0.0.1
```

Expected: `ALLOWED: 127.0.0.1`.

## 3. Scan with ZAP

1. Open ZAP and choose **No, I do not want to persist this session**.
2. **Automated Scan**, URL `http://127.0.0.1:8000`, tick **Use traditional spider**, click **Attack**.
3. Wait for "Attack complete", then open the **Alerts** tab.

If ZAP reports "Read timed out", check that the practice site is running and
that **Tools, Options, Connection** does not route `127.0.0.1` through a proxy.

## 4. Export the report

**Report, Generate Report**, template **Traditional JSON Report**, folder
`sample_reports`, file name `zap_demo_raw`. Files ending in `_raw.json` are
ignored by Git because raw scans can contain local details.

## 5. Analyze it

```powershell
python main.py sample_reports\zap_demo_raw.json
```

Expected for ZAP 2.17.1: 7 findings (1 High, 2 Medium, 4 Low), total score 19,
overall level High.

## Interpreting results

- A finding is evidence of an exposure or weakness *as seen by the scanner*.
  ZAP shows its own confidence level; review high-impact findings manually.
- Scores are internal prioritization values, not CVSS.
