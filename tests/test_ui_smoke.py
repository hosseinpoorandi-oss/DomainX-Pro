import pytest

pytest.importorskip("PySide6")
from tests.test_logic import RESULT  # noqa: E402


def test_window_and_pages_render(tmp_path):
    from PySide6.QtWidgets import QApplication
    from app.core.settings import Settings
    from app.database.db import HistoryDB
    from app.ui.main_window import NAV, MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow(Settings(tmp_path / "s.json"), HistoryDB(tmp_path / "h.db"))
    assert NAV[-1][0] == "About Developer" and win.stack.count() == 12
    win.result = RESULT
    win._refresh_pages()
    win.toggle_theme()
    win.toggle_theme()
    app.processEvents()
    assert win.pages["Dashboard"].cards["ipv4"].value.text() == "1.2.3.4"
    win.db.add(RESULT)
    win.pages["History"].refresh()
    assert win.pages["History"].table.rowCount() == 1
    win.close()
