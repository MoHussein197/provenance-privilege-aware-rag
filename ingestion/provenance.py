"""Module D (part 1): provenance records for uploaded documents."""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from config import TRUSTED_UPLOADER_ROLES


@dataclass
class Provenance:
    document_id: str
    source: str
    uploaded_by: str
    uploader_role: str
    uploaded_at: str
    sha256: str
    trust: str


def trust_for_role(role: str) -> str:
    """Trust is a property of the *source*: staff uploads are TRUSTED, everything else UNTRUSTED.
    UNTRUSTED does not mean malicious -- it only changes how the content is handled."""
    return "TRUSTED" if role in TRUSTED_UPLOADER_ROLES else "UNTRUSTED"


def build_provenance(filename: str, data: bytes, uploaded_by: str, uploader_role: str) -> Provenance:
    return Provenance(
        document_id="doc_" + uuid.uuid4().hex[:10],
        source=filename,
        uploaded_by=uploaded_by,
        uploader_role=uploader_role,
        uploaded_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        sha256=hashlib.sha256(data).hexdigest(),
        trust=trust_for_role(uploader_role),
    )
