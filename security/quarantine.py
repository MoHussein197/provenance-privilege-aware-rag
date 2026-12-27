"""Module C: policy decision + physical isolation of documents."""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from config import Settings
from security.scanner import ScanResult

DIRS = {"APPROVED": "approved", "PENDING_REVIEW": "pending", "QUARANTINED": "quarantine"}


@dataclass
class Decision:
    status: str
    reasons: list[str]
    score: float


def decide(scan: ScanResult, settings: Settings) -> Decision:
    """Policy engine. Status is derived from the analysis, never from the label alone."""
    if scan.score >= settings.quarantine_threshold:
        status = "QUARANTINED"
    elif scan.score >= settings.review_threshold:
        status = "PENDING_REVIEW"
    else:
        status = "APPROVED"
    reasons = scan.reasons or ["no suspicious indicators found"]
    return Decision(status, reasons, scan.score)


class QuarantineStore:
    """Keeps raw files in per-status directories (quarantine dir is mode 0700)."""

    def __init__(self, data_dir: Path):
        self.root = Path(data_dir)
        for d in DIRS.values():
            (self.root / d).mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root / DIRS["QUARANTINED"], 0o700)
            os.chmod(self.root / DIRS["PENDING_REVIEW"], 0o700)
        except OSError:
            pass

    def save(self, document_id: str, filename: str, data: bytes, status: str) -> str:
        safe = f"{document_id}_{Path(filename).name}"
        p = self.root / DIRS[status] / safe
        p.write_bytes(data)
        return str(p)

    def move(self, path: str, new_status: str) -> str:
        src = Path(path)
        dst = self.root / DIRS[new_status] / src.name
        if src.exists():
            shutil.move(str(src), str(dst))
        return str(dst)

    def remove(self, path: str):
        Path(path).unlink(missing_ok=True)
