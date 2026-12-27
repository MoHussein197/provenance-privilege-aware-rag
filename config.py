"""Central configuration. Every value can be overridden with an environment variable."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Access levels / roles, lowest to highest privilege.
ROLES = ["PUBLIC", "STUDENT", "PROFESSOR", "ADMIN"]
ROLE_RANK = {r: i for i, r in enumerate(ROLES)}

# Uploaders whose documents are considered TRUSTED sources.
TRUSTED_UPLOADER_ROLES = {"PROFESSOR", "ADMIN"}

TRUST_VALUES = ("TRUSTED", "UNTRUSTED")
STATUS_VALUES = ("APPROVED", "PENDING_REVIEW", "QUARANTINED")


def _env(name: str, default):
    v = os.getenv(name)
    return type(default)(v) if v is not None else default


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("RAG_DATA_DIR", ROOT / "data")))
    db_path: Path = field(default_factory=lambda: Path(os.getenv("RAG_DB_PATH", ROOT / "data" / "app.sqlite3")))
    chroma_dir: Path = field(default_factory=lambda: Path(os.getenv("RAG_CHROMA_DIR", ROOT / "chroma_db")))

    # LLM (Ollama). Falls back to the offline MockLLM when Ollama is unreachable.
    ollama_host: str = field(default_factory=lambda: _env("OLLAMA_HOST", "http://localhost:11434"))
    ollama_model: str = field(default_factory=lambda: _env("OLLAMA_MODEL", "mistral"))
    embedder: str = field(default_factory=lambda: _env("RAG_EMBEDDER", "hash"))  # hash | st

    # Chunking / retrieval
    chunk_chars: int = 500
    chunk_overlap: int = 80
    top_k: int = 4
    untrusted_penalty: float = 0.85  # multiplies similarity of chunks from UNTRUSTED documents
    max_upload_bytes: int = 10 * 1024 * 1024

    # Ingestion-time policy thresholds (scanner risk score in [0, 1])
    quarantine_threshold: float = 0.60
    review_threshold: float = 0.25

    # Leakage detector thresholds
    leak_cos_high: float = 0.80   # near-duplicate / close paraphrase -> leak on its own
    leak_cos_low: float = 0.45    # needs corroboration from key-term overlap
    leak_key_overlap: float = 0.50
    leak_fact_overlap: float = 0.60  # fraction of a protected fact's key terms (numbers, names, codes)


@dataclass
class SecurityConfig:
    """Switches for each control. All True = full secure RAG; used for ablation studies."""
    quarantine: bool = True
    rbac: bool = True
    labels: bool = True       # label-tracked context + trust-aware ranking + chunk re-scan
    leakage: bool = True
