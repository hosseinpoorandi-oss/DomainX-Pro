import json

from app.core.settings import DEFAULTS, Settings
from app.database.db import HistoryDB

RESULT = {"domain": "example.com", "timestamp": "2026-01-01 10:00:00 UTC", "sections": {
    "page": {"status": 200, "total_ms": 123.4}, "ssl": {"status_text": "Valid"},
    "domain": {"expires_text": "2030-01-01 00:00 UTC", "registrant_org": "Secret Org", "abuse_email": "a@b.c"}}}


def test_settings_persist(tmp_path):
    p = tmp_path / "s.json"
    s = Settings(p)
    assert s.get("theme") == "dark"
    s.set("theme", "light"); s.set("attempts", 7); s.set("connect_timeout", 3); s.save()
    s2 = Settings(p)
    assert s2.get("theme") == "light" and s2.get("attempts") == 7 and s2.get("connect_timeout") == 3.0


def test_settings_ignore_bad_data(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps({"theme": 5, "attempts": "x", "unknown": 1, "autosave_history": False}))
    s = Settings(p)
    assert s.get("theme") == DEFAULTS["theme"] and s.get("attempts") == DEFAULTS["attempts"] and s.get("autosave_history") is False
    p.write_text("{not json")
    assert Settings(p).get("theme") == "dark"


def test_history_crud(tmp_path):
    db = HistoryDB(tmp_path / "h.db")
    i = db.add(RESULT)
    other = dict(RESULT, domain="other.org", sections={"page": {"status": None}})
    j = db.add(other)
    assert [r["domain"] for r in db.list()] == ["other.org", "example.com"]
    assert [r["domain"] for r in db.list("exam")] == ["example.com"]
    assert [r["domain"] for r in db.list(status="2xx")] == ["example.com"]
    assert [r["domain"] for r in db.list(status="No response")] == ["other.org"]
    stored = db.get(i)
    assert stored["sections"]["domain"]["registrant_org"] == "Not stored in history"
    assert RESULT["sections"]["domain"]["registrant_org"] == "Secret Org"  # original untouched
    db.delete([i]); assert len(db.list()) == 1
    db.clear(); assert db.list() == [] and db.get(j) is None
