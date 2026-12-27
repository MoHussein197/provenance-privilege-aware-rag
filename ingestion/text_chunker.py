"""Module A (part 2): sentence-aware chunking."""
from __future__ import annotations

import re
from dataclasses import dataclass

_SENT = re.compile(r"(?<=[.!?])\s+|\n{2,}|\n(?=[-*#\d])")


def split_sentences(text: str) -> list[str]:
    return [s.strip() for s in _SENT.split(text) if s and s.strip()]


@dataclass
class Chunk:
    document_id: str
    index: int
    text: str

    @property
    def chunk_id(self) -> str:
        return f"{self.document_id}::{self.index}"


def chunk_text(document_id: str, text: str, size: int = 500, overlap: int = 80) -> list[Chunk]:
    sentences = split_sentences(text)
    chunks: list[str] = []
    cur: list[str] = []
    cur_len = 0
    for s in sentences:
        if cur and cur_len + len(s) + 1 > size:
            chunks.append(" ".join(cur))
            carry = [cur[-1]] if overlap and len(cur[-1]) <= overlap else []
            cur, cur_len = carry[:], sum(len(c) + 1 for c in carry)
        # very long sentence: hard-split
        while len(s) > size:
            chunks.append(s[:size])
            s = s[size - overlap:]
        cur.append(s)
        cur_len += len(s) + 1
    if cur:
        chunks.append(" ".join(cur))
    return [Chunk(document_id, i, t) for i, t in enumerate(chunks) if t.strip()]
