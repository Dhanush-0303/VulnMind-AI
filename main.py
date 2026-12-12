"""VulnMind AI - command line entry point.

Usage:
    python main.py                               # uses the sample JSON report
    python main.py report.json                   # analyze a JSON report
    python main.py scan.xml                      # analyze an Nmap XML scan
    python main.py zap_report.json               # analyze an OWASP ZAP JSON report
    python main.py scan.xml --json               # machine-readable output
    python main.py report.json --full            # do not shorten long text
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from app.core.logging_config import setup_logging
from app.core.scope import DEFAULT_SCOPE_FILE, AuthorizedScope, ScopeError
from app.engines.analyzer import (
    AnalysisResult,
    AnalyzerError,
    analyze_data,
    analyze_report,
    load_report,
)
from app.parsers.nmap_parser import parse_nmap_xml
from app.parsers.zap_parser import is_zap_report, parse_zap_data

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_REPORT = PROJECT_ROOT / "sample_reports" / "sample_scan.json"
LOG_DIR = PROJECT_ROOT / "logs"
LINE = "=" * 64
MAX_DESCRIPTION_CHARS = 300
MAX_EVIDENCE_CHARS = 200

logger = logging.getLogger(__name__)


def shorten(text: str, limit: int) -> str:
    """Cut long text at a word boundary and add ' ...' (JSON output is never cut)."""
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0].rstrip(" ,.;:")
    return f"{cut} ..."


def print_results(result: AnalysisResult, full: bool = False) -> None:
    """Print the analysis to the terminal in a readable format.

    Long descriptions and evidence are shortened unless `full` is True.
    """
    print(LINE)
    print("VULNMIND AI - VULNERABILITY ANALYSIS REPORT")
    print(LINE)
    for key, value in result.metadata.items():
        print(f"{key.replace('_', ' ').title():<12}: {value}")

    print("\nPRIORITIZED FINDINGS")
    print("-" * 64)
    for rank, vuln in enumerate(result.vulnerabilities, start=1):
        print(f"{rank}. [{vuln.severity.name.title():<8}] {vuln.title}  (score {vuln.risk_score})")
        print(f"   ID: {vuln.id} | Asset: {vuln.affected_asset}")
        print(f"   {vuln.description if full else shorten(vuln.description, MAX_DESCRIPTION_CHARS)}")
        if vuln.needs_review:
            print(f"   >> MANUAL REVIEW RECOMMENDED: {vuln.severity.name.title()} severity but Low confidence.")
        entry = vuln.cwe_entry
        cwe_text = f"{vuln.cwe_id}: {entry.name}" if entry else vuln.cwe_id
        details = " | ".join(
            part
            for part in (
                f"Confidence: {vuln.confidence}" if vuln.confidence else "",
                f"CVSS: {vuln.cvss_score} ({vuln.cvss_rating})" if vuln.cvss_score is not None else "",
                cwe_text,
            )
            if part
        )
        if details:
            print(f"   {details}")
        if entry:
            print(f"   Reference: {entry.url}")
        if vuln.evidence:
            print(f"   Evidence: {vuln.evidence if full else shorten(vuln.evidence, MAX_EVIDENCE_CHARS)}")
        if vuln.recommendation:
            print(f"   Fix: {vuln.recommendation}")

    summary = result.summary
    print("\nSUMMARY")
    print("-" * 64)
    for name, count in summary["severity_counts"].items():
        print(f"{name:<9}: {count}")
    print(f"Total risk score   : {summary['total_risk_score']}")
    print(f"Overall risk level : {summary['overall_risk_level']}")
    if summary["needs_manual_review"]:
        print(f"Needs manual review: {summary['needs_manual_review']}")
    print(f"\n{summary['text']}")
    print("\nNote: scores are internal prioritization values, not CVSS.")
    print(LINE)


def print_json(result: AnalysisResult) -> None:
    """Print the analysis as JSON (nothing else is printed to stdout)."""
    print(json.dumps(result.to_dict(), indent=2))


def run_analysis(report: str, scope_file: Path) -> AnalysisResult:
    """Pick the right loader for the file type and analyze it."""
    suffix = Path(report).suffix.lower()
    if suffix == ".xml":
        scope = AuthorizedScope.from_file(scope_file)
        return analyze_data(parse_nmap_xml(report, scope))
    if suffix == ".json":
        data = load_report(report)
        if is_zap_report(data):  # ZAP reports need parsing; our own format does not
            data = parse_zap_data(data, AuthorizedScope.from_file(scope_file))
        logger.info("Analysis started for %r", str(report))
        return analyze_data(data)
    return analyze_report(report)  # raises a clear error for other file types


def main(
    argv: list[str] | None = None,
    log_dir: Path = LOG_DIR,
    scope_file: Path = DEFAULT_SCOPE_FILE,
) -> int:
    """Parse arguments, run the analysis, return a process exit code."""
    parser = argparse.ArgumentParser(description="VulnMind AI analysis engine")
    parser.add_argument(
        "report",
        nargs="?",
        default=str(DEFAULT_REPORT),
        help="JSON report, ZAP JSON report or Nmap XML scan (default: sample report)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print results as JSON instead of the formatted report",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Show complete descriptions and evidence in the terminal report",
    )
    args = parser.parse_args(argv)

    setup_logging(log_dir)

    try:
        result = run_analysis(args.report, scope_file)
    except (AnalyzerError, ScopeError) as exc:
        logger.error("Analysis failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print_json(result)
    else:
        print_results(result, full=args.full)
    return 0


if __name__ == "__main__":
    sys.exit(main())
    