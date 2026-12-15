"""Logging configuration shared by the API, detection engine, agent and capture.

Logs go to the console and to a rotating file (``logs/wids-ai.log``). The setup is
idempotent so importing modules repeatedly does not duplicate handlers.
"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

from config.settings import get_settings

_CONFIGURED = False
_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"


def setup_logging(level: str | None = None, log_dir: Path | None = None) -> None:
    """Configure root logging once per process.

    Args:
        level: Optional level name overriding ``WIDS_LOG_LEVEL``.
        log_dir: Optional directory for the rotating log file.
    """
    global _CONFIGURED
    if _CONFIGURED:
        return

    settings = get_settings()
    settings.ensure_directories()
    resolved_level = (level or settings.log_level).upper()
    directory = log_dir or settings.logs_dir
    directory.mkdir(parents=True, exist_ok=True)

    formatter = logging.Formatter(_FORMAT)

    console = logging.StreamHandler(stream=sys.stdout)
    console.setFormatter(formatter)

    file_handler = RotatingFileHandler(
        directory / "wids-ai.log",
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)

    root = logging.getLogger()
    root.setLevel(resolved_level)
    root.handlers.clear()
    root.addHandler(console)
    root.addHandler(file_handler)

    # Third-party libraries are chatty at DEBUG level.
    for noisy in ("httpx", "httpcore", "asyncio", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    """Return a logger, configuring logging on first use."""
    setup_logging()
    return logging.getLogger(name)
