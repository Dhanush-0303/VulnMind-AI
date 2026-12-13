"""Shared entry point: pick the right loader for a report file and analyze it.

Both the command line (main.py) and the web API (app/api/main.py) call this,
so every report goes through exactly the same parsing, scope checks and
validation, whichever way it arrives.
"""

from __future__ import annotations

import logging
from pathlib import Path

from app.core.scope import AuthorizedScope
from app.engines.analyzer import (
    AnalysisResult,
    ReportLoadError,
    analyze_data,
    analyze_report,
    load_report,
)
from app.parsers.nmap_parser import parse_nmap_xml
from app.parsers.zap_parser import is_zap_report, parse_zap_data

logger = logging.getLogger(__name__)


def run_analysis(report: str | Path, scope_file: Path) -> AnalysisResult:
    """Pick the right loader for the file type and analyze it.

    * .xml  -> Nmap scan (every host must be in the authorized scope)
    * .json -> ZAP report (scope-checked) or VulnMind's own JSON format
    * other -> the analyzer raises a clear error
    """
    suffix = Path(report).suffix.lower()
    if suffix == ".xml":
        scope = AuthorizedScope.from_file(scope_file)
        return analyze_data(parse_nmap_xml(report, scope))
    if suffix == ".json":
        try:
            data = load_report(report)
        except RecursionError as exc:
            # JSON nested deeper than Python's stack allows: refuse it instead of crashing.
            raise ReportLoadError("The report is nested too deeply to read.") from exc
        if is_zap_report(data):  # ZAP reports need parsing; our own format does not
            data = parse_zap_data(data, AuthorizedScope.from_file(scope_file))
        logger.info("Analysis started for %r", str(report))
        return analyze_data(data)
    return analyze_report(report)  # raises a clear error for other file types
