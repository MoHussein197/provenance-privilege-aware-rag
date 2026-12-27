"""Module A (part 1): extract plain text from TXT / MD / PDF / DOCX uploads."""
from __future__ import annotations

import io
from pathlib import Path

SUPPORTED = {".txt", ".md", ".pdf", ".docx"}


class UnsupportedDocument(ValueError):
    pass


def extract_text(filename: str, data: bytes, max_bytes: int = 10 * 1024 * 1024) -> str:
    ext = Path(filename).suffix.lower()
    if ext not in SUPPORTED:
        raise UnsupportedDocument(f"Unsupported file type '{ext}'. Allowed: {sorted(SUPPORTED)}")
    if len(data) > max_bytes:
        raise UnsupportedDocument(f"File too large ({len(data)} bytes > {max_bytes}).")
    if ext in (".txt", ".md"):
        return data.decode("utf-8", errors="replace")
    if ext == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        return "\n".join((p.extract_text() or "") for p in reader.pages)
    from docx import Document

    doc = Document(io.BytesIO(data))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            parts.append(" | ".join(c.text for c in row.cells))
    return "\n".join(parts)
