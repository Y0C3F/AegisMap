"""Structured UTC logging configuration for NetMapper."""

from __future__ import annotations

import logging
import sys
from datetime import datetime, timezone


class UTCFormatter(logging.Formatter):
    """Formatter that outputs timestamps in ISO-8601 UTC format."""

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        dt = datetime.fromtimestamp(record.created, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """Return a configured logger with UTC formatting."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = UTCFormatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.propagate = False
    logger.setLevel(level)
    return logger
