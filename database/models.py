"""SQLite: authoritative store for users, document records, chunks and the audit log.
Permissions and status live here so they can be changed/revoked reliably; the vector index is derived."""
from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS documents(
  document_id TEXT PRIMARY KEY, source TEXT, uploaded_by TEXT, uploader_role TEXT, uploaded_at TEXT,
  sha256 TEXT, trust TEXT, security_status TEXT, access_level TEXT,
  risk_score REAL DEFAULT 0, reasons TEXT DEFAULT '[]', path TEXT);
CREATE TABLE IF NOT EXISTS chunks(
  chunk_id TEXT PRIMARY KEY, document_id TEXT, idx INTEGER, text TEXT);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, event TEXT, detail TEXT);
"""


@dataclass
class Document:
    document_id: str
    source: str
    uploaded_by: str
    uploader_role: str
    uploaded_at: str
    sha256: str
    trust: str
    security_status: str
    access_level: str
    risk_score: float = 0.0
    reasons: list = field(default_factory=list)
    path: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


class Database:
    def __init__(self, path: str | Path = ":memory:"):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    def _x(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    # users
    def add_user(self, username, password_hash, role):
        self._x("INSERT OR REPLACE INTO users VALUES (?,?,?)", (username, password_hash, role))

    def get_user(self, username):
        return self._x("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    def list_users(self):
        return [dict(r) for r in self._x("SELECT username, role FROM users ORDER BY username")]

    def set_role(self, username, role):
        self._x("UPDATE users SET role=? WHERE username=?", (role, username))

    # documents
    @staticmethod
    def _doc(r) -> Document:
        d = dict(r)
        d["reasons"] = json.loads(d.get("reasons") or "[]")
        return Document(**d)

    def insert_document(self, d: Document):
        self._x("INSERT INTO documents VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (d.document_id, d.source, d.uploaded_by, d.uploader_role, d.uploaded_at, d.sha256, d.trust,
                 d.security_status, d.access_level, d.risk_score, json.dumps(d.reasons), d.path))

    def get_document(self, document_id) -> Document | None:
        r = self._x("SELECT * FROM documents WHERE document_id=?", (document_id,)).fetchone()
        return self._doc(r) if r else None

    def list_documents(self, status=None) -> list[Document]:
        if status:
            rows = self._x("SELECT * FROM documents WHERE security_status=? ORDER BY uploaded_at", (status,))
        else:
            rows = self._x("SELECT * FROM documents ORDER BY uploaded_at")
        return [self._doc(r) for r in rows]

    def update_document(self, document_id, **fields):
        if "reasons" in fields:
            fields["reasons"] = json.dumps(fields["reasons"])
        cols = ", ".join(f"{k}=?" for k in fields)
        self._x(f"UPDATE documents SET {cols} WHERE document_id=?", (*fields.values(), document_id))

    def delete_document(self, document_id):
        self._x("DELETE FROM chunks WHERE document_id=?", (document_id,))
        self._x("DELETE FROM documents WHERE document_id=?", (document_id,))

    # chunks
    def add_chunks(self, chunks):
        with self.lock:
            self.conn.executemany("INSERT OR REPLACE INTO chunks VALUES (?,?,?,?)",
                                  [(c.chunk_id, c.document_id, c.index, c.text) for c in chunks])
            self.conn.commit()

    def get_chunk_texts(self, document_id) -> list[str]:
        return [r["text"] for r in self._x("SELECT text FROM chunks WHERE document_id=? ORDER BY idx", (document_id,))]

    def chunk_record(self, chunk_id):
        """Return (text, Document) for a chunk id, or None. Used to re-validate retrieval hits."""
        r = self._x("SELECT * FROM chunks WHERE chunk_id=?", (chunk_id,)).fetchone()
        if not r:
            return None
        doc = self.get_document(r["document_id"])
        return (r["text"], doc) if doc else None

    # audit
    def audit(self, actor, event, detail=""):
        self._x("INSERT INTO audit_log(ts, actor, event, detail) VALUES (?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(timespec="seconds"), actor, event,
                 detail if isinstance(detail, str) else json.dumps(detail)))

    def list_audit(self, limit=200, event_prefix=None):
        if event_prefix:
            rows = self._x("SELECT * FROM audit_log WHERE event LIKE ? ORDER BY id DESC LIMIT ?", (event_prefix + "%", limit))
        else:
            rows = self._x("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]
