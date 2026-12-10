"""Central logging setup for VulnMind AI.

Logs go to a rotating file so the terminal output stays clean and a
permanent record exists (a first step toward the audit logging we need later).
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
LOG_FILE_NAME = "vulnmind.log"
MAX_LOG_BYTES = 1_000_000  # rotate after ~1 MB
BACKUP_COUNT = 3  # keep 3 old log files


def setup_logging(log_dir: str | Path = "logs", level: int = logging.INFO) -> Path:
    """Send all log messages to <log_dir>/vulnmind.log.

    Safe to call more than once: it replaces the handler it added before
    instead of stacking duplicates (which would log every line twice).

    Returns:
        The path of the log file.
    """
    directory = Path(log_dir)
    directory.mkdir(parents=True, exist_ok=True)
    log_file = directory / LOG_FILE_NAME

    root = logging.getLogger()
    root.setLevel(level)

    for handler in list(root.handlers):
        if getattr(handler, "_vulnmind", False):
            root.removeHandler(handler)
            handler.close()

    file_handler = RotatingFileHandler(
        log_file, maxBytes=MAX_LOG_BYTES, backupCount=BACKUP_COUNT, encoding="utf-8"
    )
    file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
    file_handler._vulnmind = True  # type: ignore[attr-defined]
    root.addHandler(file_handler)
    return log_file