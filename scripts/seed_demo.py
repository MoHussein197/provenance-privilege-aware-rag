"""Create demo users and ingest the synthetic corpus (benign, protected, malicious) into the persistent app store.
Demo-only credentials: <username> / <username>123  -- change them for any real deployment."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import Settings
from database.users import User, create_user
from evaluation.attacks import CORPUS, USERS
from rag.pipeline import build_secure_rag


def main():
    rag = build_secure_rag(Settings())
    for name, role in USERS.items():
        create_user(rag.db, name, f"{name}123", role)
    existing = {d.source for d in rag.db.list_documents()}
    for fn, up, lvl, kind, text in CORPUS:
        if fn in existing:
            continue
        d = rag.ingest(User(up, USERS[up]), fn, text.encode(), lvl)
        print(f"{fn:24} -> {d.security_status:15} trust={d.trust:9} access={d.access_level:9} risk={d.risk_score}")


if __name__ == "__main__":
    main()
