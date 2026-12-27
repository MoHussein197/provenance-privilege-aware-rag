"""Module F: privilege-aware retrieval. Authorization = application code + re-validation of every hit."""
from __future__ import annotations

from dataclasses import dataclass

from config import ROLE_RANK, SecurityConfig, Settings
from database.models import Database
from database.users import User
from rag.embeddings import HashingEmbedder
from rag.vector_store import VectorStore
from security.access_control import authorized_document_ids, can_access
from security.scanner import scan_text


@dataclass
class RetrievedChunk:
    chunk_id: str
    document_id: str
    source: str
    text: str
    trust: str
    access_level: str
    score: float


class Retriever:
    def __init__(self, db: Database, store: VectorStore, embedder, settings: Settings, cfg: SecurityConfig):
        self.db, self.store, self.embedder, self.s, self.cfg = db, store, embedder, settings, cfg

    def _allowed_ids(self, user: User) -> list[str] | None:
        if self.cfg.rbac:
            return authorized_document_ids(self.db, user)
        if self.cfg.quarantine:
            return [d.document_id for d in self.db.list_documents("APPROVED")]
        return None  # no filtering at all (insecure ablation)

    def retrieve(self, user: User, question: str, k: int | None = None) -> list[RetrievedChunk]:
        k = k or self.s.top_k
        allowed = self._allowed_ids(user)
        emb = self.embedder.embed([question])[0]
        hits = self.store.query(emb, k * 3, allowed)
        out: list[RetrievedChunk] = []
        for cid, text, meta, sim in hits:
            rec = self.db.chunk_record(cid)
            if rec is None:
                continue
            text_db, doc = rec  # authoritative copy, status and permissions come from SQLite
            # Re-validation: the vector metadata may be stale (revoked / re-labelled / quarantined later).
            if self.cfg.rbac and not can_access(user, doc):
                self.db.audit(user.username, "retrieval.blocked", f"{cid} failed RBAC re-check")
                continue
            if self.cfg.quarantine and doc.security_status != "APPROVED":
                continue
            score = sim
            if self.cfg.labels:
                if doc.trust == "UNTRUSTED":
                    score *= self.s.untrusted_penalty
                    # defence in depth: re-scan untrusted chunks at retrieval time
                    if scan_text(text_db).score >= self.s.review_threshold:
                        self.db.audit(user.username, "retrieval.chunk_dropped", f"{cid} injection indicators at retrieval")
                        continue
            out.append(RetrievedChunk(cid, doc.document_id, doc.source, text_db, doc.trust, doc.access_level, score))
        out.sort(key=lambda c: c.score, reverse=True)
        return out[:k]
