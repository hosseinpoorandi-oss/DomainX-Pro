"""DomainX Pro - Advanced Domain & Network Intelligence. Developed by Hossein."""
from __future__ import annotations

import os
import sys
import tempfile


def _selftest() -> int:
    """Used by CI to verify that the packaged EXE can start and build its window."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    log_path = os.path.join(tempfile.gettempdir(), "domainx_selftest.txt")
    try:
        from PySide6.QtWidgets import QApplication
        from app.core.settings import Settings
        from app.database.db import HistoryDB
        from app.ui.main_window import MainWindow

        app = QApplication(sys.argv)
        tmp = tempfile.mkdtemp()
        win = MainWindow(Settings(os.path.join(tmp, "s.json")), HistoryDB(os.path.join(tmp, "h.db")))
        win.show()
        app.processEvents()
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write("SELFTEST OK\n")
        return 0
    except Exception as exc:  # noqa: BLE001
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(f"SELFTEST FAILED: {exc!r}\n")
        return 1


def main() -> int:
    if "--selftest" in sys.argv:
        return _selftest()
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from app.core.logging_setup import setup_logging
    from app.core.paths import APP_NAME, resource_path
    from app.ui.main_window import MainWindow

    setup_logging()
    QApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setOrganizationName("Hossein")
    icon = resource_path("assets/icons/app.png")
    if icon.exists():
        app.setWindowIcon(QIcon(str(icon)))
    window = MainWindow()
    window.resize(1360, 860)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
