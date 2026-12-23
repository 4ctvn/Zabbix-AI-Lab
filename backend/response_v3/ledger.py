"""Minimal immutable SQLite action & undo ledger for 3-level incident response."""
from contextlib import closing
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import sqlite3
import time
import uuid

from response_v3 import config

TZ_VN = timezone(timedelta(hours=7))

SCHEMA = """
CREATE TABLE IF NOT EXISTS response_actions (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id TEXT NOT NULL UNIQUE,
    event_id TEXT NOT NULL,
    related_events_json TEXT NOT NULL DEFAULT '[]',
    scenario TEXT NOT NULL CHECK(scenario IN ('dos','rdp','defender')),
    level INTEGER NOT NULL CHECK(level IN (1,2,3)),
    operation TEXT NOT NULL CHECK(operation IN ('apply','undo')),
    target_action_id TEXT,
    target_host TEXT NOT NULL,
    measure TEXT NOT NULL,
    subject TEXT NOT NULL,
    before_state_json TEXT NOT NULL DEFAULT '{}',
    executed_at TEXT NOT NULL,
    executed_ts INTEGER NOT NULL,
    actor TEXT NOT NULL,
    exec_status TEXT NOT NULL CHECK(exec_status IN ('success','rejected','failed','noop')),
    exec_details_json TEXT NOT NULL DEFAULT '{}',
    verify_status TEXT NOT NULL CHECK(verify_status IN ('verified','failed','pending','not_applicable')),
    verify_details_json TEXT NOT NULL DEFAULT '{}',
    reversible INTEGER NOT NULL CHECK(reversible IN (0,1)),
    expires_at INTEGER,
    undo_state TEXT NOT NULL CHECK(undo_state IN ('active','undone','expired','not_reversible','n/a')),
    suppressed_auto_until INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_actions_event ON response_actions(event_id, seq);
CREATE INDEX IF NOT EXISTS idx_actions_scenario_host ON response_actions(scenario, target_host, seq);
CREATE INDEX IF NOT EXISTS idx_actions_target ON response_actions(target_action_id);
"""


def now_iso(ts=None):
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=TZ_VN)
    return dt.isoformat(timespec="seconds")


def new_action_id(prefix="ACT"):
    stamp = datetime.now(TZ_VN).strftime("%H%M")
    short = uuid.uuid4().hex[:4].upper()
    return f"{prefix}-{stamp}-{short}"


def ensure_db(db_path: Path | None = None) -> Path:
    path = Path(db_path) if db_path else config.LEDGER_DB
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    with closing(sqlite3.connect(str(path), timeout=5)) as con:
        con.executescript(SCHEMA)
        con.commit()
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path


def connect(db_path: Path | None = None, *, readonly: bool = False):
    path = Path(db_path) if db_path else config.LEDGER_DB
    if readonly:
        if not path.is_file():
            return None
        con = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=3)
    else:
        ensure_db(path)
        con = sqlite3.connect(str(path), timeout=5)
    con.row_factory = sqlite3.Row
    return con


def _decode_row(row) -> dict:
    d = dict(row)
    for col, out in (
        ("related_events_json", "related_events"),
        ("before_state_json", "before_state"),
        ("exec_details_json", "exec_details"),
        ("verify_details_json", "verify_details"),
    ):
        try:
            d[out] = json.loads(d.pop(col) or "{}")
        except Exception:
            d[out] = {}
    return d


def record_action(
    *,
    event_id: str,
    scenario: str,
    level: int,
    operation: str,
    target_host: str,
    measure: str,
    subject: str,
    before_state: dict,
    actor: str,
    exec_status: str,
    exec_details: dict,
    verify_status: str,
    verify_details: dict,
    reversible: bool,
    expires_at: int | None = None,
    related_events: list[str] | None = None,
    target_action_id: str | None = None,
    suppressed_auto_until: int = 0,
    action_id: str | None = None,
    db_path: Path | None = None,
) -> dict:
    ts = int(time.time())
    aid = action_id or new_action_id("UNDO" if operation == "undo" else f"L{level}")
    if operation == "undo" or exec_status != "success":
        undo_state = "n/a"
    elif not reversible:
        undo_state = "not_reversible"
    else:
        undo_state = "active"

    with closing(connect(db_path)) as con:
        con.execute(
            """INSERT INTO response_actions (
                action_id, event_id, related_events_json, scenario, level, operation,
                target_action_id, target_host, measure, subject, before_state_json,
                executed_at, executed_ts, actor, exec_status, exec_details_json,
                verify_status, verify_details_json, reversible, expires_at, undo_state,
                suppressed_auto_until
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                aid, str(event_id), json.dumps(related_events or [], ensure_ascii=False),
                scenario, int(level), operation, target_action_id, target_host,
                measure, subject, json.dumps(before_state, ensure_ascii=False),
                now_iso(ts), ts, actor, exec_status,
                json.dumps(exec_details, ensure_ascii=False),
                verify_status, json.dumps(verify_details, ensure_ascii=False),
                1 if reversible else 0, expires_at, undo_state, int(suppressed_auto_until),
            ),
        )
        con.commit()
        row = con.execute("SELECT * FROM response_actions WHERE action_id=?", (aid,)).fetchone()
        return _decode_row(row)


def mark_undo_state(action_id: str, new_state: str, *, db_path: Path | None = None) -> None:
    with closing(connect(db_path)) as con:
        con.execute("UPDATE response_actions SET undo_state=? WHERE action_id=?", (new_state, action_id))
        con.commit()


def refresh_expired(now: int | None = None, *, db_path: Path | None = None) -> None:
    ts = int(now if now is not None else time.time())
    with closing(connect(db_path)) as con:
        con.execute(
            "UPDATE response_actions SET undo_state='expired' WHERE undo_state='active' AND expires_at IS NOT NULL AND expires_at<=?",
            (ts,),
        )
        con.commit()


def get_action(action_id: str, *, db_path: Path | None = None, readonly: bool = False) -> dict | None:
    con = connect(db_path, readonly=readonly)
    if con is None:
        return None
    with closing(con):
        row = con.execute("SELECT * FROM response_actions WHERE action_id=?", (action_id,)).fetchone()
        return _decode_row(row) if row else None


def list_for_event(event_id: str, *, db_path: Path | None = None, readonly: bool = False) -> list[dict]:
    con = connect(db_path, readonly=readonly)
    if con is None:
        return []
    now = int(time.time())
    with closing(con):
        rows = con.execute(
            """SELECT * FROM response_actions
               WHERE event_id=? OR related_events_json LIKE ?
               ORDER BY seq ASC""",
            (str(event_id), f'%"{event_id}"%'),
        ).fetchall()
    out = []
    for r in rows:
        d = _decode_row(r)
        if d["undo_state"] == "active" and d["expires_at"] and d["expires_at"] <= now:
            d["undo_state"] = "expired"
        out.append(d)
    return out


def list_for_host(target_host: str, limit: int = 25, *, db_path: Path | None = None, readonly: bool = True) -> list[dict]:
    con = connect(db_path, readonly=readonly)
    if con is None:
        return []
    now = int(time.time())
    with closing(con):
        rows = con.execute(
            "SELECT * FROM response_actions WHERE target_host=? ORDER BY seq DESC LIMIT ?",
            (str(target_host), limit),
        ).fetchall()
    out = []
    for r in rows:
        d = _decode_row(r)
        if d["undo_state"] == "active" and d["expires_at"] and d["expires_at"] <= now:
            d["undo_state"] = "expired"
        out.append(d)
    return out


def list_recent(limit: int = 25, *, scenario: str | None = None, db_path: Path | None = None, readonly: bool = True) -> list[dict]:
    con = connect(db_path, readonly=readonly)
    if con is None:
        return []
    now = int(time.time())
    with closing(con):
        if scenario:
            rows = con.execute("SELECT * FROM response_actions WHERE scenario=? ORDER BY seq DESC LIMIT ?", (scenario, limit)).fetchall()
        else:
            rows = con.execute("SELECT * FROM response_actions ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        d = _decode_row(r)
        if d["undo_state"] == "active" and d["expires_at"] and d["expires_at"] <= now:
            d["undo_state"] = "expired"
        out.append(d)
    return out


def has_successful_apply(event_id: str, level: int, measure: str | None = None, *, db_path: Path | None = None) -> bool:
    for row in list_for_event(event_id, db_path=db_path, readonly=True):
        if row["operation"] == "apply" and row["level"] == level and row["exec_status"] == "success":
            if measure is None or row["measure"] == measure:
                return True
    return False


def is_auto_suppressed(scenario: str, target_host: str, subject: str, now: int | None = None, *, db_path: Path | None = None) -> tuple[bool, int]:
    ts = int(now if now is not None else time.time())
    con = connect(db_path, readonly=True)
    if con is None:
        return False, 0
    with closing(con):
        row = con.execute(
            """SELECT max(suppressed_auto_until) FROM response_actions
               WHERE operation='undo' AND scenario=? AND target_host=? AND subject=? AND exec_status='success'""",
            (scenario, target_host, subject),
        ).fetchone()
    until = int(row[0] or 0) if row else 0
    return (until > ts), until


def active_actions_for_subject(scenario: str, target_host: str, subject: str, *, db_path: Path | None = None) -> list[dict]:
    now = int(time.time())
    con = connect(db_path, readonly=True)
    if con is None:
        return []
    with closing(con):
        rows = con.execute(
            """SELECT * FROM response_actions
               WHERE operation='apply' AND scenario=? AND target_host=? AND subject=? AND undo_state='active'
               ORDER BY seq DESC""",
            (scenario, target_host, subject),
        ).fetchall()
    return [
        _decode_row(r) for r in rows
        if not (r["expires_at"] and r["expires_at"] <= now)
    ]
