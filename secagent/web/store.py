"""SQLite storage for the web app: admin login, sessions, scans, scope and login profiles."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import uuid
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, expires TEXT);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, created TEXT, started TEXT, finished TEXT, status TEXT, target TEXT, target_type TEXT,
  kind TEXT, level TEXT, options TEXT, log TEXT DEFAULT '', score INTEGER, grade TEXT, counts TEXT, summary TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS scope (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT UNIQUE, max_level TEXT, expires TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS auth_profiles (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, config TEXT);
CREATE TABLE IF NOT EXISTS schedules (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, created TEXT, target_type TEXT, target TEXT, level TEXT, options TEXT,
  freq TEXT, every_hours INTEGER, at_time TEXT, weekday INTEGER, tz TEXT, alert TEXT, enabled INTEGER DEFAULT 1,
  keep_runs INTEGER DEFAULT 30, next_run TEXT, last_run TEXT, last_scan_id TEXT, last_new INTEGER, last_fixed INTEGER,
  last_alert TEXT, last_note TEXT);
CREATE TABLE IF NOT EXISTS github_repos (
  id INTEGER PRIMARY KEY AUTOINCREMENT, full_name TEXT UNIQUE, token_env TEXT, min_severity TEXT DEFAULT 'high',
  fail_on TEXT DEFAULT 'high', comment INTEGER DEFAULT 1, inline INTEGER DEFAULT 1, status INTEGER DEFAULT 1,
  enabled INTEGER DEFAULT 1, created TEXT);
CREATE TABLE IF NOT EXISTS deliveries (id TEXT PRIMARY KEY, received TEXT);
"""
MIGRATIONS = {"scans": {"schedule_id": "INTEGER", "diff": "TEXT"}, "github_repos": {"engines": "TEXT"}}
SCHEDULE_JSON = ("options", "alert")
SESSION_HOURS = 12


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, data_dir: str):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        self.db = sqlite3.connect(self.dir / "secagent.db", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)
            for table, cols in MIGRATIONS.items():
                have = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
                for col, typ in cols.items():
                    if col not in have:
                        self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
            self.db.execute("CREATE INDEX IF NOT EXISTS scans_schedule ON scans(schedule_id, created)")
            self.db.commit()

    def q(self, sql: str, args=(), one=False):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            rows = cur.fetchall()
        rows = [dict(r) for r in rows]
        return (rows[0] if rows else None) if one else rows

    # ---------- admin password ----------
    @staticmethod
    def _hash(password: str, salt: bytes) -> str:
        return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()

    def password_set(self) -> bool:
        return self.q("SELECT 1 FROM config WHERE key='pw'", one=True) is not None

    def set_password(self, password: str) -> None:
        if len(password) < 12:
            raise ValueError("use at least 12 characters")
        salt = secrets.token_bytes(16)
        self.q("INSERT OR REPLACE INTO config VALUES ('pw', ?)", (salt.hex() + ":" + self._hash(password, salt),))
        self.q("DELETE FROM sessions")

    def check_password(self, password: str) -> bool:
        row = self.q("SELECT value FROM config WHERE key='pw'", one=True)
        if not row:
            return False
        salt, digest = row["value"].split(":")
        return hmac.compare_digest(digest, self._hash(password, bytes.fromhex(salt)))

    # ---------- sessions ----------
    def new_session(self) -> str:
        tok = secrets.token_urlsafe(32)
        exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=SESSION_HOURS)).isoformat()
        self.q("INSERT INTO sessions VALUES (?, ?)", (hashlib.sha256(tok.encode()).hexdigest(), exp))
        return tok

    def session_ok(self, tok: str | None) -> bool:
        if not tok:
            return False
        row = self.q("SELECT expires FROM sessions WHERE token_hash=?", (hashlib.sha256(tok.encode()).hexdigest(),), one=True)
        return bool(row) and dt.datetime.fromisoformat(row["expires"]) > dt.datetime.now(dt.timezone.utc)

    def end_session(self, tok: str | None) -> None:
        if tok:
            self.q("DELETE FROM sessions WHERE token_hash=?", (hashlib.sha256(tok.encode()).hexdigest(),))

    # ---------- scans ----------
    def scan_dir(self, scan_id: str) -> Path:
        d = self.dir / "scans" / scan_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def create_scan(self, target: str, target_type: str, level: str, options: dict, schedule_id: int | None = None) -> str:
        sid = uuid.uuid4().hex[:12]
        self.q("INSERT INTO scans (id, created, status, target, target_type, level, options, schedule_id) VALUES (?,?,?,?,?,?,?,?)",
               (sid, now(), "queued", target, target_type, level, json.dumps(options), schedule_id))
        return sid

    def mark_interrupted(self) -> int:
        """Scans that were queued or running when the server stopped will never finish: say so instead of spinning forever."""
        rows = self.q("SELECT id FROM scans WHERE status IN ('queued','running')")
        for r in rows:
            self.update_scan(r["id"], status="failed", finished=now(), error="The server stopped before this scan finished. Run it again.")
        return len(rows)

    def append_log(self, scan_id: str, line: str) -> None:
        self.q("UPDATE scans SET log = substr(log || ? || char(10), -60000) WHERE id=?", (line[:500], scan_id))

    def update_scan(self, scan_id: str, **fields) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        self.q(f"UPDATE scans SET {cols} WHERE id=?", (*[json.dumps(v) if isinstance(v, (dict, list)) else v for v in fields.values()], scan_id))

    def get_scan(self, scan_id: str) -> dict | None:
        row = self.q("SELECT * FROM scans WHERE id=?", (scan_id,), one=True)
        if row:
            for k in ("options", "counts", "diff"):
                row[k] = json.loads(row[k]) if row.get(k) else None
        return row

    def list_scans(self, limit: int = 100) -> list[dict]:
        rows = self.q("SELECT id, created, finished, status, target, target_type, kind, level, score, grade, counts, error, "
                      "schedule_id, diff FROM scans ORDER BY created DESC, rowid DESC LIMIT ?", (limit,))
        for r in rows:
            r["counts"] = json.loads(r["counts"]) if r.get("counts") else None
            d = json.loads(r.pop("diff")) if r.get("diff") else None
            r["new"] = None if not d or d.get("baseline") else len(d.get("new", []))
            r["fixed"] = None if not d or d.get("baseline") else len(d.get("fixed", []))
        return rows

    def delete_scan(self, scan_id: str) -> None:
        import shutil
        self.q("DELETE FROM scans WHERE id=?", (scan_id,))
        d = self.dir / "scans" / scan_id
        if d.is_dir() and d.parent == self.dir / "scans":
            shutil.rmtree(d, ignore_errors=True)

    # ---------- schedules ----------
    def _sched(self, row: dict | None) -> dict | None:
        if row:
            for k in SCHEDULE_JSON:
                row[k] = json.loads(row[k]) if row.get(k) else {}
            row["enabled"] = bool(row["enabled"])
        return row

    def list_schedules(self) -> list[dict]:
        return [self._sched(r) for r in self.q("SELECT * FROM schedules ORDER BY name, id")]

    def get_schedule(self, schedule_id: int) -> dict | None:
        return self._sched(self.q("SELECT * FROM schedules WHERE id=?", (schedule_id,), one=True))

    def create_schedule(self, **f) -> int:
        f = {k: json.dumps(v) if k in SCHEDULE_JSON else v for k, v in f.items()}
        f.setdefault("created", now())
        cols = ", ".join(f)
        with self.lock:
            cur = self.db.execute(f"INSERT INTO schedules ({cols}) VALUES ({', '.join('?' * len(f))})", tuple(f.values()))
            self.db.commit()
            return cur.lastrowid

    def update_schedule(self, schedule_id: int, **f) -> None:
        if not f:
            return
        f = {k: json.dumps(v) if k in SCHEDULE_JSON else v for k, v in f.items()}
        self.q(f"UPDATE schedules SET {', '.join(f'{k}=?' for k in f)} WHERE id=?", (*f.values(), schedule_id))

    def delete_schedule(self, schedule_id: int, keep_scans: bool = True) -> None:
        if not keep_scans:
            for r in self.q("SELECT id FROM scans WHERE schedule_id=? AND status NOT IN ('queued','running')", (schedule_id,)):
                self.delete_scan(r["id"])
        self.q("UPDATE scans SET schedule_id=NULL WHERE schedule_id=? AND status NOT IN ('queued','running')", (schedule_id,))
        self.q("DELETE FROM schedules WHERE id=?", (schedule_id,))
