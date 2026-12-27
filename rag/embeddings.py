"""Embedding models + shared lexical helpers.

Default: deterministic offline hashing embedder (no downloads, reproducible tests).
Optional: sentence-transformers (RAG_EMBEDDER=st) for better paraphrase similarity."""
from __future__ import annotations

import re
import zlib
from functools import lru_cache

import numpy as np

STOP = set("""a an the and or but if of to in on at by for with from as is are was were be been being it its this that these those
you your we our they their he she his her i me my not no do does did can could should would will shall may might must has have had
what which who whom whose when where why how than then so such into about over under also just only any all each per via""".split())


def stem(tok: str) -> str:
    for suf in ("ingly", "ing", "edly", "ed", "ies", "es", "s", "ly"):
        if tok.endswith(suf) and len(tok) - len(suf) >= 3:
            tok = tok[: -len(suf)] + ("y" if suf == "ies" else "")
            break
    return tok[:-1] if tok.endswith("e") and len(tok) > 4 else tok


def tokens(text: str) -> list[str]:
    return [stem(t) for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in STOP]


def key_terms(text: str) -> set[str]:
    """Distinctive terms: numbers and content words of length >= 4."""
    return {t for t in tokens(text) if any(c.isdigit() for c in t) or len(t) >= 4}


def numeric_terms(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", text.lower()) if any(c.isdigit() for c in t)}


class HashingEmbedder:
    name = "hash-1024"

    def __init__(self, dim: int = 1024):
        self.dim = dim
        self._cache = lru_cache(maxsize=50_000)(self._embed_one)

    def _embed_one(self, text: str) -> tuple:
        v = np.zeros(self.dim, dtype=np.float32)
        toks = tokens(text)

        def add(feat: str, w: float):
            h = zlib.crc32(feat.encode())
            v[h % self.dim] += w if (h >> 31) & 1 else -w

        for t in toks:
            add("w:" + t, 1.0)
            for i in range(len(t) - 2):
                add("c:" + t[i:i + 3], 0.25)
        for a, b in zip(toks, toks[1:]):
            add(f"b:{a}_{b}", 0.5)
        n = np.linalg.norm(v)
        return tuple((v / n).tolist()) if n else tuple(v.tolist())

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [list(self._cache(t)) for t in texts]


class SentenceTransformerEmbedder:
    def __init__(self, model="sentence-transformers/all-MiniLM-L6-v2"):
        from sentence_transformers import SentenceTransformer

        self.name = model
        self.model = SentenceTransformer(model)

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self.model.encode(texts, normalize_embeddings=True).tolist()


def get_embedder(kind: str = "hash"):
    if kind == "st":
        try:
            return SentenceTransformerEmbedder()
        except Exception as e:  # not installed / offline
            print(f"[embeddings] sentence-transformers unavailable ({e}); using hashing embedder")
    return HashingEmbedder()


def cosine(a, b) -> float:
    a, b = np.asarray(a), np.asarray(b)
    d = np.linalg.norm(a) * np.linalg.norm(b)
    return float(a @ b / d) if d else 0.0
