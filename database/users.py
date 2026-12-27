"""User accounts: PBKDF2-hashed passwords and authentication."""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

from config import ROLE_RANK
from database.models import Database

_ITER = 200_000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _ITER)
    return f"pbkdf2${_ITER}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, it, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(calc.hex(), dk)
    except Exception:
        return False


@dataclass(frozen=True)
class User:
    username: str
    role: str

    @property
    def rank(self) -> int:
        return ROLE_RANK[self.role]


def create_user(db: Database, username: str, password: str, role: str) -> User:
    if role not in ROLE_RANK:
        raise ValueError(f"unknown role {role}")
    db.add_user(username, hash_password(password), role)
    return User(username, role)


def authenticate(db: Database, username: str, password: str) -> User | None:
    row = db.get_user(username)
    # constant-ish work even for unknown users, to reduce user enumeration by timing
    stored = row["password_hash"] if row else hash_password("dummy")
    ok = verify_password(password, stored)
    if row and ok:
        return User(row["username"], row["role"])
    db.audit(username, "auth.failed")
    return None
