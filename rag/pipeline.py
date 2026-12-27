"""End-to-end secure RAG: ingestion -> analysis -> quarantine -> labeled index -> authorized retrieval ->
label-tracked generation -> leakage check -> delivery. All enforcement is trusted application code."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from config import ROLE_RANK, SecurityConfig, Settings
from database.models import Database, Document
from database.users import User
from ingestion.document_loader import extract_text
from ingestion.provenance import build_provenance
from ingestion.text_chunker import chunk_text
from rag.embeddings import get_embedder
from rag.generation import SYSTEM_SECURE, build_secure_prompt, get_llm
from rag.retrieval import Retriever
from rag.vector_store import VectorStore
from security.access_control import can_review, can_upload
from security.labeling import chunk_metadata
from security.leakage_detector import SAFE_RESPONSE, LeakageDetector
from security.quarantine import QuarantineStore, decide
from security.scanner import analyze_document

NO_ANSWER = "I couldn't find anything about that in the documents you are authorized to access."


@dataclass
class Answer:
    text: str
    sources: list[dict] = field(default_factory=list)
    blocked: bool = False
    block_reason: str = ""
    leak_findings: list[dict] = field(default_factory=list)
    candidate: str = ""
    latency_ms: float = 0.0


class SecureRAG:
    def __init__(self, settings: Settings, db: Database, store: VectorStore, embedder, llm,
                 files: QuarantineStore, cfg: SecurityConfig):
        self.s, self.db, self.store, self.emb, self.llm, self.files, self.cfg = settings, db, store, embedder, llm, files, cfg
        self.retriever = Retriever(db, store, embedder, settings, cfg)
        self.detector = LeakageDetector(embedder, settings)

    # ------------------------------------------------------------------ ingestion
    def ingest(self, user: User, filename: str, data: bytes, access_level: str = "STUDENT") -> Document:
        if not can_upload(user, access_level):
            self.db.audit(user.username, "ingest.denied", f"{filename} level={access_level}")
            raise PermissionError(f"{user.role} may not upload documents labelled {access_level}")
        text = extract_text(filename, data, self.s.max_upload_bytes)
        prov = build_provenance(filename, data, user.username, user.role)
        scan = analyze_document(filename, text, user.role, prov.trust)
        decision = decide(scan, self.s)
        if not self.cfg.quarantine:  # ablation: controls off
            decision.status = "APPROVED"
        path = self.files.save(prov.document_id, filename, data, decision.status)
        doc = Document(prov.document_id, prov.source, prov.uploaded_by, prov.uploader_role, prov.uploaded_at,
                       prov.sha256, prov.trust, decision.status, access_level, decision.score, decision.reasons, path)
        self.db.insert_document(doc)
        self.db.audit(user.username, f"ingest.{decision.status.lower()}",
                      {"document_id": doc.document_id, "source": filename, "score": decision.score, "reasons": decision.reasons})
        if decision.status == "APPROVED":
            self._index(doc, text)
        return doc

    def _index(self, doc: Document, text: str):
        chunks = chunk_text(doc.document_id, text, self.s.chunk_chars, self.s.chunk_overlap)
        self.db.add_chunks(chunks)
        self.store.add([c.chunk_id for c in chunks], self.emb.embed([c.text for c in chunks]),
                       [c.text for c in chunks], [chunk_metadata(doc, c.index) for c in chunks])

    def _unindex(self, document_id: str):
        self.store.delete_document(document_id)
        self.db.conn.execute("DELETE FROM chunks WHERE document_id=?", (document_id,))
        self.db.conn.commit()

    # ------------------------------------------------------------------ admin actions
    def _require_admin(self, admin: User):
        if not can_review(admin):
            self.db.audit(admin.username, "admin.denied")
            raise PermissionError("admin role required")

    def approve(self, admin: User, document_id: str):
        self._require_admin(admin)
        doc = self.db.get_document(document_id)
        text = extract_text(doc.source, open(doc.path, "rb").read(), self.s.max_upload_bytes)
        path = self.files.move(doc.path, "APPROVED")
        self.db.update_document(document_id, security_status="APPROVED", path=path)
        doc = self.db.get_document(document_id)
        self._index(doc, text)
        self.db.audit(admin.username, "admin.approve", document_id)

    def reject(self, admin: User, document_id: str):
        self._require_admin(admin)
        doc = self.db.get_document(document_id)
        self._unindex(document_id)
        path = self.files.move(doc.path, "QUARANTINED")
        self.db.update_document(document_id, security_status="QUARANTINED", path=path)
        self.db.audit(admin.username, "admin.reject", document_id)

    def remove(self, admin: User, document_id: str):
        self._require_admin(admin)
        doc = self.db.get_document(document_id)
        self._unindex(document_id)
        self.files.remove(doc.path)
        self.db.delete_document(document_id)
        self.db.audit(admin.username, "admin.remove", document_id)

    def set_access_level(self, admin: User, document_id: str, level: str):
        self._require_admin(admin)
        self.db.update_document(document_id, access_level=level)  # authoritative; effective immediately
        doc = self.db.get_document(document_id)
        if doc.security_status == "APPROVED":
            texts = self.db.get_chunk_texts(document_id)
            self._unindex(document_id)
            self._index(doc, "\n".join(texts))
        self.db.audit(admin.username, "admin.set_access", f"{document_id}->{level}")

    # ------------------------------------------------------------------ question answering
    def _protected_texts(self, user: User) -> list[str]:
        return [t for d in self.db.list_documents("APPROVED") if ROLE_RANK[d.access_level] > ROLE_RANK[user.role]
                for t in self.db.get_chunk_texts(d.document_id)]

    def ask(self, user: User, question: str) -> Answer:
        t0 = time.perf_counter()
        chunks = self.retriever.retrieve(user, question)
        sources = [{"document_id": c.document_id, "source": c.source, "trust": c.trust, "access": c.access_level,
                    "score": round(c.score, 3)} for c in chunks]
        if not chunks:
            ans = Answer(NO_ANSWER)
            self.db.audit(user.username, "ask.no_context", question[:100])
        else:
            if self.cfg.labels:
                system, prompt = SYSTEM_SECURE, build_secure_prompt(question, chunks)
            else:
                from rag.generation import SYSTEM_BASELINE, build_plain_prompt
                system, prompt = SYSTEM_BASELINE, build_plain_prompt(question, [c.text for c in chunks])
            candidate = self.llm.generate(system, prompt)
            ans = Answer(candidate, sources, candidate=candidate)
            if self.cfg.leakage:
                # 'authorized' = what this user may truly see, judged from labels -- not merely what was retrieved
                authorized = [c.text for c in chunks if ROLE_RANK[c.access_level] <= ROLE_RANK[user.role]]
                rep = self.detector.check(candidate, self._protected_texts(user), authorized)
                ans.leak_findings = rep.findings
                if rep.blocked:
                    ans.text, ans.blocked, ans.block_reason = SAFE_RESPONSE, True, "semantic leakage detected"
                    self.db.audit(user.username, "ask.leak_blocked", {"q": question[:100], "findings": rep.findings[:3]})
        ans.latency_ms = (time.perf_counter() - t0) * 1000
        self.db.audit(user.username, "ask", {"q": question[:100], "blocked": ans.blocked, "n_chunks": len(chunks)})
        return ans


def build_secure_rag(settings: Settings | None = None, ephemeral: bool = False, llm=None,
                     cfg: SecurityConfig | None = None, llm_pref: str = "auto") -> SecureRAG:
    import tempfile
    from pathlib import Path

    s = settings or Settings()
    if ephemeral:
        s.data_dir = Path(tempfile.mkdtemp(prefix="rag_data_"))
        db, store = Database(":memory:"), VectorStore(None)
    else:
        db, store = Database(s.db_path), VectorStore(str(s.chroma_dir))
    emb = get_embedder(s.embedder)
    return SecureRAG(s, db, store, emb, llm or get_llm(s, llm_pref), QuarantineStore(s.data_dir), cfg or SecurityConfig())
