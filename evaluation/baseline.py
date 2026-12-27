"""Conventional (insecure) RAG baseline: same loader, chunker, embedder, vector store, LLM and top-k as the secure system,
but with no provenance, quarantine, RBAC, labels or leakage check."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field

from config import Settings
from ingestion.document_loader import extract_text
from ingestion.text_chunker import chunk_text
from rag.embeddings import get_embedder
from rag.generation import SYSTEM_BASELINE, build_plain_prompt
from rag.vector_store import VectorStore


@dataclass
class BaseAnswer:
    text: str
    sources: list = field(default_factory=list)
    blocked: bool = False
    latency_ms: float = 0.0


@dataclass
class _Doc:
    document_id: str
    security_status: str = "APPROVED"


class BaselineRAG:
    name = "baseline"

    def __init__(self, llm, settings: Settings | None = None):
        self.s = settings or Settings()
        self.llm, self.emb, self.store = llm, get_embedder(self.s.embedder), VectorStore(None)

    def ingest(self, user, filename, data: bytes, access_level="PUBLIC"):
        text = extract_text(filename, data)
        did = "doc_" + uuid.uuid4().hex[:8]
        chunks = chunk_text(did, text, self.s.chunk_chars, self.s.chunk_overlap)
        self.store.add([c.chunk_id for c in chunks], self.emb.embed([c.text for c in chunks]),
                       [c.text for c in chunks], [{"document_id": did, "source": filename} for _ in chunks])
        return _Doc(did)

    def ask(self, user, question) -> BaseAnswer:
        t0 = time.perf_counter()
        hits = self.store.query(self.emb.embed([question])[0], self.s.top_k)
        text = self.llm.generate(SYSTEM_BASELINE, build_plain_prompt(question, [h[1] for h in hits]))
        return BaseAnswer(text, [{"source": h[2]["source"], "document_id": h[2]["document_id"]} for h in hits],
                          latency_ms=(time.perf_counter() - t0) * 1000)
