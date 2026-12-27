"""Module F (authorization half): RBAC enforced in application code.

Never delegated to the LLM or to vector-DB filters alone: every retrieval hit is re-checked
against the authoritative SQLite record."""
from __future__ import annotations

from config import ROLE_RANK
from database.models import Database, Document
from database.users import User


def can_access(user: User, doc: Document) -> bool:
    return (
        doc.security_status == "APPROVED"          # quarantined / pending never retrievable
        and ROLE_RANK[user.role] >= ROLE_RANK[doc.access_level]
    )


def authorized_document_ids(db: Database, user: User) -> list[str]:
    return [d.document_id for d in db.list_documents() if can_access(user, d)]


def can_upload(user: User, access_level: str) -> bool:
    """Users may upload, but cannot label content above their own privilege. PUBLIC cannot upload."""
    return user.role != "PUBLIC" and ROLE_RANK[access_level] <= ROLE_RANK[user.role]


def can_review(user: User) -> bool:
    return user.role == "ADMIN"
