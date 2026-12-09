"""VulnMind AI - command line entry point.

Usage:
    python main.py                              # uses the sample report
    python main.py path\\to\\your_report.json    # analyze another report
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from app.engines.analyzer import AnalysisResult, AnalyzerError, analyze_report

DEFAULT_REPORT = Path(__file__).resolve().parent / "sample_reports" / "sample_scan.json"
LINE = "=" * 64


def print_results(result: AnalysisResult) -> None:
    """Print the analysis to the terminal in a readable format."""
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
        print(f"   {vuln.description}")

    summary = result.summary
    print("\nSUMMARY")
    print("-" * 64)
    for name, count in summary["severity_counts"].items():
        print(f"{name:<9}: {count}")
    print(f"Total risk score   : {summary['total_risk_score']}")
    print(f"Overall risk level : {summary['overall_risk_level']}")
    print(f"\n{summary['text']}")
    print("\nNote: scores are internal prioritization values, not CVSS.")
    print(LINE)


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run the analysis, return a process exit code."""
    parser = argparse.ArgumentParser(description="VulnMind AI analysis engine")
    parser.add_argument(
        "report",
        nargs="?",
        default=str(DEFAULT_REPORT),
        help="Path to a JSON vulnerability report (default: sample report)",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")

    try:
        result = analyze_report(args.report)
    except AnalyzerError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print_results(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())