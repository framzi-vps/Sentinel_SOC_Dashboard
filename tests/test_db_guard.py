"""The live DB guard (2026-12-21 incident: test fixtures created 27 fake alerts in data/soc.db).
Run: .venv/bin/python tests/test_db_guard.py"""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import db

def test_live_db_refused_under_test():
    db.close_thread(); old = db.DB_PATH; db.DB_PATH = db.LIVE_DB
    try:
        db.conn(); raise AssertionError("live DB was opened from test code")
    except RuntimeError as e:
        assert "refusing" in str(e)
    finally:
        db.DB_PATH = old; db.close_thread()

def test_temp_db_allowed():
    db.reset(os.path.join(tempfile.mkdtemp(), "t.db")); db.init()
    assert db.conn().execute("select count(*) from alerts").fetchone()[0] == 0; db.close_thread()

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
