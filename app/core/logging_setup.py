"""Structured logging. Only domain names and error classes are logged - never page content."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from app.core.paths import data_dir

_configured = False


def setup_logging() -> None:
    global _configured
    if _configured:
        return
    logger = logging.getLogger("domainx")
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s | %(levelname)-7s | %(name)s | %(message)s")
    try:
        log_dir = data_dir() / "logs"
        log_dir.mkdir(exist_ok=True)
        handler = RotatingFileHandler(log_dir / "domainx.log", maxBytes=512_000, backupCount=3, encoding="utf-8")
        handler.setFormatter(fmt)
        logger.addHandler(handler)
    except OSError:
        pass
    _configured = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"domainx.{name}")
