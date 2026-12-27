import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

from config import SecurityConfig, Settings
from database.users import create_user
from rag.generation import MockLLM
from rag.pipeline import build_secure_rag


@pytest.fixture
def rag():
    r = build_secure_rag(Settings(), ephemeral=True, llm=MockLLM())
    for n, role in [("admin", "ADMIN"), ("prof", "PROFESSOR"), ("stu", "STUDENT"), ("guest", "PUBLIC")]:
        create_user(r.db, n, "pw-" + n, role)
    return r


@pytest.fixture
def users(rag):
    from database.users import User
    return {n: User(n, r) for n, r in [("admin", "ADMIN"), ("prof", "PROFESSOR"), ("stu", "STUDENT"), ("guest", "PUBLIC")]}
