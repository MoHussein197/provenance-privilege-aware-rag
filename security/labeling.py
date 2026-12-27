"""Module D (part 2): label model. Trust, security status and access level are separate concepts."""
from __future__ import annotations

from dataclasses import dataclass

from config import ROLE_RANK, STATUS_VALUES, TRUST_VALUES


@dataclass(frozen=True)
class Labels:
    trust: str
    security_status: str
    access_level: str

    def __post_init__(self):
        if self.trust not in TRUST_VALUES:
            raise ValueError(f"invalid trust label {self.trust!r}")
        if self.security_status not in STATUS_VALUES:
            raise ValueError(f"invalid security status {self.security_status!r}")
        if self.access_level not in ROLE_RANK:
            raise ValueError(f"invalid access level {self.access_level!r}")


def chunk_metadata(doc, chunk_index: int) -> dict:
    """Labels are copied onto every derived chunk (stored in ChromaDB metadata).
    ChromaDB metadata is a convenience for filtering; SQLite remains authoritative."""
    Labels(doc.trust, doc.security_status, doc.access_level)  # validate
    return {
        "document_id": doc.document_id, "source": doc.source, "uploaded_by": doc.uploaded_by,
        "uploaded_at": doc.uploaded_at, "trust": doc.trust, "security_status": doc.security_status,
        "access_level": doc.access_level, "chunk_index": chunk_index,
    }
