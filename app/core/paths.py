"""Filesystem helpers that work both from source and from a PyInstaller bundle."""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "DomainX Pro"
APP_VERSION = "1.0.0"
TAGLINE = "Advanced Domain & Network Intelligence"


def resource_path(relative: str) -> Path:
    """Return the absolute path of a bundled resource (assets, icons, ...)."""
    base = getattr(sys, "_MEIPASS", None)
    root = Path(base) if base else Path(__file__).resolve().parents[2]
    return root / relative


def data_dir() -> Path:
    """Per-user writable application data directory."""
    root = os.environ.get("APPDATA") or os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    path = Path(root) / "DomainX-Pro"
    path.mkdir(parents=True, exist_ok=True)
    return path
