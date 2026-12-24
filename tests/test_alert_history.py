"""A3-14: alert status/notes changes are kept in an append-only history. Run: .venv/bin/python tests/test_alert_history.py"""
import os, sqlite3, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import db
db.reset(os.path.join(tempfile.mkdtemp(), "t.db")); db.init()

def mk():
    c = db.conn(); cur = c.execute("INSERT INTO alerts(ts,updated,rule,severity,title,entity,status,notes) VALUES(?,?,?,?,?,?,?,?)",
                                   (time.time(), time.time(), "r", 2, "t", "e", "open", "")); c.commit(); return cur.lastrowid

def test_history_appended_not_overwritten():
    a = mk()
    db.update_alert(a, status="investigating"); db.update_alert(a, notes="checked host")
    db.update_alert(a, notes="checked host, rotated key"); db.update_alert(a, status="resolved")
    h = db.alert_history(a)
    assert [(x["field"], x["old"], x["new"]) for x in h] == [
        ("status", "open", "investigating"), ("notes", "", "checked host"),
        ("notes", "checked host", "checked host, rotated key"), ("status", "investigating", "resolved")]

def test_no_op_changes_not_logged():
    a = mk(); db.update_alert(a, status="open", notes=""); assert db.alert_history(a) == []

def test_history_is_append_only():
    a = mk(); db.update_alert(a, status="closed")
    try:
        db.conn().execute("UPDATE alert_history SET new='open' WHERE alert_id=?", (a,)); raise AssertionError("history was edited")
    except sqlite3.DatabaseError as e:
        assert "append-only" in str(e)

def test_prune_drops_history_with_alert():
    a = mk(); db.update_alert(a, status="resolved")
    db.conn().execute("UPDATE alerts SET updated=0 WHERE id=?", (a,)); db.conn().commit()
    db.prune(1); assert db.get_alert(a) is None and db.alert_history(a) == []

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
