"""JSON-backed persistent settings."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from app.core.paths import data_dir

DEFAULTS: dict[str, Any] = {
    "theme": "dark",
    "resolver": "System Default",
    "custom_resolver": "",
    "connect_timeout": 5.0,
    "http_timeout": 10.0,
    "attempts": 4,
    "export_dir": str(Path.home() / "Documents"),
    "autosave_history": True,
    "dkim_selectors": "default,google,selector1,selector2",
}


class Settings:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else data_dir() / "settings.json"
        self.values: dict[str, Any] = dict(DEFAULTS)
        self.load()

    def load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        for key, default in DEFAULTS.items():
            if key not in raw:
                continue
            value = raw[key]
            if isinstance(default, bool):
                ok = isinstance(value, bool)
            elif isinstance(default, float):
                ok = isinstance(value, (int, float)) and not isinstance(value, bool)
                value = float(value) if ok else value
            elif isinstance(default, int):
                ok = isinstance(value, int) and not isinstance(value, bool)
            else:
                ok = isinstance(value, str)
            if ok:
                self.values[key] = value

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.values, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def get(self, key: str) -> Any:
        return self.values.get(key, DEFAULTS.get(key))

    def set(self, key: str, value: Any) -> None:
        if key in DEFAULTS:
            self.values[key] = value
