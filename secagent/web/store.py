"""MongoDB storage (pymongo) for the web app: admin login, sessions, scans, scope and login profiles.

Connection: SECAGENT_MONGO_URI (default mongodb://127.0.0.1:27017). Database name: SECAGENT_MONGO_DB, or else
"secagent_" + a short hash of the data directory, so each data directory keeps its own database next to its scan files.
Collections with integer ids (scope, auth_profiles, schedules, github_repos) draw them from a `counters` collection,
so the ids the web page and API already use keep working.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import uuid
from pathlib import Path

from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.collation import Collation
from pymongo.errors import DuplicateKeyError, PyMongoError

DEFAULT_URI = "mongodb://127.0.0.1:27017"
CI = Collation(locale="en", strength=2)     # case-insensitive match, like lower(a)=lower(b)

# collection -> unique key fields
INDEXES = {
    "config": ["key"], "sessions": ["token_hash"], "scans": ["id"], "scope": ["id", "host"], "auth_profiles": ["id", "name"],
    "schedules": ["id"], "github_repos": ["id", "full_name"], "deliveries": ["id"],
}
SCAN_FIELDS = ("started", "finished", "kind", "score", "grade", "counts", "summary", "error", "schedule_id", "diff")
SCHEDULE_DEFAULTS = {"name": None, "target_type": None, "target": None, "level": None, "options": None, "freq": None,
                     "every_hours": None, "at_time": None, "weekday": None, "tz": None, "alert": None, "enabled": 1, "keep_runs": 30,
                     "next_run": None, "last_run": None, "last_scan_id": None, "last_new": None, "last_fixed": None,
                     "last_alert": None, "last_note": None}
SCHEDULE_JSON = ("options", "alert")
SESSION_HOURS = 12
LOG_KEEP = 60000


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, data_dir: str, uri: str | None = None, db_name: str | None = None):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass
        uri = uri or os.environ.get("SECAGENT_MONGO_URI") or DEFAULT_URI
        db_name = db_name or os.environ.get("SECAGENT_MONGO_DB") or \
            "secagent_" + hashlib.sha1(str(self.dir.resolve()).encode()).hexdigest()[:10]
        self.client = MongoClient(uri, serverSelectionTimeoutMS=5000, tz_aware=True)
        try:
            self.client.admin.command("ping")
        except PyMongoError as e:
            raise RuntimeError(f"can't reach MongoDB at {uri}: start the MongoDB service or set SECAGENT_MONGO_URI ({e.__class__.__name__})") from e
        self.db = self.client[db_name]
        self.db_name = db_name
        for coll, keys in INDEXES.items():
            for k in keys:
                self.db[coll].create_index(k, unique=True)
        self.db.scans.create_index([("schedule_id", ASCENDING), ("created", DESCENDING)])

    # ---------- small generic helpers ----------
    def find(self, coll: str, filt: dict | None = None, sort: list | None = None, limit: int = 0, ci: bool = False,
             fields: list[str] | None = None) -> list[dict]:
        cur = self.db[coll].find(filt or {}, {"_id": 0, **{f: 1 for f in fields or []}}, collation=CI if ci else None)
        if sort:
            cur = cur.sort(sort)
        if limit:
            cur = cur.limit(limit)
        return list(cur)

    def find_one(self, coll: str, filt: dict, ci: bool = False) -> dict | None:
        rows = self.find(coll, filt, limit=1, ci=ci)
        return rows[0] if rows else None

    def exists(self, coll: str, filt: dict) -> bool:
        return self.db[coll].count_documents(filt, limit=1) > 0

    def next_id(self, coll: str) -> int:
        doc = self.db.counters.find_one_and_update({"_id": coll}, {"$inc": {"seq": 1}}, upsert=True, return_document=True)
        return int(doc["seq"])

    def insert(self, coll: str, doc: dict, auto_id: bool = False) -> int | None:
        if auto_id:
            doc = {"id": self.next_id(coll), **doc}
        self.db[coll].insert_one(doc)
        return doc.get("id") if auto_id else None

    def upsert(self, coll: str, key: dict, doc: dict, auto_id: bool = False) -> None:
        ops: dict = {"$set": doc}
        if auto_id:
            ops["$setOnInsert"] = {"id": self.next_id(coll)}
        self.db[coll].update_one(key, ops, upsert=True)

    def update(self, coll: str, filt: dict, fields: dict, many: bool = False) -> None:
        if fields:
            (self.db[coll].update_many if many else self.db[coll].update_one)(filt, {"$set": fields})

    def delete(self, coll: str, filt: dict) -> None:
        self.db[coll].delete_many(filt)

    def drop(self) -> None:
        self.client.drop_database(self.db_name)

    # ---------- admin password ----------
    @staticmethod
    def _hash(password: str, salt: bytes) -> str:
        return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1).hex()

    def password_set(self) -> bool:
        return self.exists("config", {"key": "pw"})

    def set_password(self, password: str) -> None:
        if len(password) < 12:
            raise ValueError("use at least 12 characters")
        salt = secrets.token_bytes(16)
        self.upsert("config", {"key": "pw"}, {"value": salt.hex() + ":" + self._hash(password, salt)})
        self.delete("sessions", {})

    def check_password(self, password: str) -> bool:
        row = self.find_one("config", {"key": "pw"})
        if not row:
            return False
        salt, digest = row["value"].split(":")
        return hmac.compare_digest(digest, self._hash(password, bytes.fromhex(salt)))

    # ---------- sessions ----------
    def new_session(self) -> str:
        tok = secrets.token_urlsafe(32)
        exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=SESSION_HOURS)).isoformat()
        self.insert("sessions", {"token_hash": hashlib.sha256(tok.encode()).hexdigest(), "expires": exp})
        return tok

    def session_ok(self, tok: str | None) -> bool:
        if not tok:
            return False
        row = self.find_one("sessions", {"token_hash": hashlib.sha256(tok.encode()).hexdigest()})
        return bool(row) and dt.datetime.fromisoformat(row["expires"]) > dt.datetime.now(dt.timezone.utc)

    def end_session(self, tok: str | None) -> None:
        if tok:
            self.delete("sessions", {"token_hash": hashlib.sha256(tok.encode()).hexdigest()})

    # ---------- GitHub webhook deliveries ----------
    def record_delivery(self, delivery: str, keep: int = 5000) -> bool:
        """False if this delivery id was already handled."""
        try:
            self.insert("deliveries", {"id": delivery, "received": now()})
        except DuplicateKeyError:
            return False
        old = [d["id"] for d in self.db.deliveries.find({}, {"_id": 0, "id": 1}).sort("received", DESCENDING).skip(keep)]
        if old:
            self.delete("deliveries", {"id": {"$in": old}})
        return True

    # ---------- scans ----------
    def scan_dir(self, scan_id: str) -> Path:
        d = self.dir / "scans" / scan_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def create_scan(self, target: str, target_type: str, level: str, options: dict, schedule_id: int | None = None) -> str:
        sid = uuid.uuid4().hex[:12]
        self.insert("scans", {"id": sid, "created": now(), "status": "queued", "target": target, "target_type": target_type,
                              "level": level, "options": json.dumps(options), "log": "",
                              **{k: None for k in SCAN_FIELDS}, "schedule_id": schedule_id})
        return sid

    def mark_interrupted(self) -> int:
        """Scans that were queued or running when the server stopped will never finish: say so instead of spinning forever."""
        rows = self.find("scans", {"status": {"$in": ["queued", "running"]}}, fields=["id"])
        for r in rows:
            self.update_scan(r["id"], status="failed", finished=now(), error="The server stopped before this scan finished. Run it again.")
        return len(rows)

    def append_log(self, scan_id: str, line: str) -> None:
        joined = {"$concat": [{"$ifNull": ["$log", ""]}, {"$literal": line[:500]}, "\n"]}
        tail = {"$let": {"vars": {"s": joined}, "in": {"$substrCP": [
            "$$s", {"$max": [0, {"$subtract": [{"$strLenCP": "$$s"}, LOG_KEEP]}]}, LOG_KEEP]}}}
        self.db.scans.update_one({"id": scan_id}, [{"$set": {"log": tail}}])

    def update_scan(self, scan_id: str, **fields) -> None:
        self.update("scans", {"id": scan_id}, {k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in fields.items()})

    def get_scan(self, scan_id: str) -> dict | None:
        row = self.find_one("scans", {"id": scan_id})
        if row:
            for k in ("options", "counts", "diff"):
                row[k] = json.loads(row[k]) if row.get(k) else None
        return row

    def list_scans(self, limit: int = 100) -> list[dict]:
        rows = self.find("scans", sort=[("created", DESCENDING), ("_id", DESCENDING)], limit=limit,
                         fields=["id", "created", "finished", "status", "target", "target_type", "kind", "level", "score", "grade",
                                 "counts", "error", "schedule_id", "diff"])
        for r in rows:
            r["counts"] = json.loads(r["counts"]) if r.get("counts") else None
            d = json.loads(r.pop("diff")) if r.get("diff") else None
            r["new"] = None if not d or d.get("baseline") else len(d.get("new", []))
            r["fixed"] = None if not d or d.get("baseline") else len(d.get("fixed", []))
        return rows

    def delete_scan(self, scan_id: str) -> None:
        import shutil
        self.delete("scans", {"id": scan_id})
        d = self.dir / "scans" / scan_id
        if d.is_dir() and d.parent == self.dir / "scans":
            shutil.rmtree(d, ignore_errors=True)

    def has_active_scan(self, schedule_id: int) -> bool:
        return self.exists("scans", {"schedule_id": schedule_id, "status": {"$in": ["queued", "running"]}})

    def previous_done_scan(self, schedule_id: int, scan_id: str, created: str) -> dict | None:
        rows = self.find("scans", {"schedule_id": schedule_id, "status": "done", "id": {"$ne": scan_id}, "created": {"$lte": created}},
                         sort=[("created", DESCENDING), ("_id", DESCENDING)], limit=1, fields=["id"])
        return rows[0] if rows else None

    def finished_scans_of(self, schedule_id: int) -> list[dict]:
        return self.find("scans", {"schedule_id": schedule_id, "status": {"$nin": ["queued", "running"]}},
                         sort=[("created", DESCENDING), ("_id", DESCENDING)], fields=["id"])

    # ---------- schedules ----------
    def _sched(self, row: dict | None) -> dict | None:
        if row:
            for k in SCHEDULE_JSON:
                row[k] = json.loads(row[k]) if row.get(k) else {}
            row["enabled"] = bool(row["enabled"])
        return row

    def list_schedules(self) -> list[dict]:
        return [self._sched(r) for r in self.find("schedules", sort=[("name", ASCENDING), ("id", ASCENDING)])]

    def get_schedule(self, schedule_id: int) -> dict | None:
        return self._sched(self.find_one("schedules", {"id": schedule_id}))

    def create_schedule(self, **f) -> int:
        f = {k: json.dumps(v) if k in SCHEDULE_JSON else v for k, v in f.items()}
        f.setdefault("created", now())
        return self.insert("schedules", {**SCHEDULE_DEFAULTS, **f}, auto_id=True)

    def update_schedule(self, schedule_id: int, **f) -> None:
        self.update("schedules", {"id": schedule_id}, {k: json.dumps(v) if k in SCHEDULE_JSON else v for k, v in f.items()})

    def delete_schedule(self, schedule_id: int, keep_scans: bool = True) -> None:
        idle = {"schedule_id": schedule_id, "status": {"$nin": ["queued", "running"]}}
        if not keep_scans:
            for r in self.find("scans", idle, fields=["id"]):
                self.delete_scan(r["id"])
        self.update("scans", idle, {"schedule_id": None}, many=True)
        self.delete("schedules", {"id": schedule_id})
