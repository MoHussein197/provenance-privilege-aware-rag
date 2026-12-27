"""Module E: ChromaDB vector store (persistent, or ephemeral for tests/evaluation)."""
from __future__ import annotations

import uuid

import chromadb


class VectorStore:
    def __init__(self, path: str | None = None, name: str | None = None):
        self.client = chromadb.PersistentClient(path=str(path)) if path else chromadb.EphemeralClient()
        self.col = self.client.get_or_create_collection(
            name or ("rag_" + uuid.uuid4().hex[:8] if not path else "rag"), metadata={"hnsw:space": "cosine"})

    def add(self, ids, embeddings, documents, metadatas):
        if ids:
            self.col.upsert(ids=ids, embeddings=embeddings, documents=documents, metadatas=metadatas)

    def delete_document(self, document_id: str):
        self.col.delete(where={"document_id": document_id})

    def count(self) -> int:
        return self.col.count()

    def query(self, embedding, k: int, allowed_document_ids: list[str] | None = None):
        """Returns list of (chunk_id, text, metadata, similarity). The `allowed_document_ids` filter is an
        optimisation only -- callers must still re-validate each hit against the authoritative DB."""
        if allowed_document_ids is not None and not allowed_document_ids:
            return []
        n = self.col.count()
        if n == 0:
            return []
        kwargs = {"where": {"document_id": {"$in": allowed_document_ids}}} if allowed_document_ids is not None else {}
        r = self.col.query(query_embeddings=[embedding], n_results=min(k, n), **kwargs)
        return [(i, d, m, 1.0 - dist) for i, d, m, dist in
                zip(r["ids"][0], r["documents"][0], r["metadatas"][0], r["distances"][0])]
