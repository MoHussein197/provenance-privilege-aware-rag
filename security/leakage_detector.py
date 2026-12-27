"""Module H: semantic leakage detection on generated answers, before delivery.

Pipeline: (1) PII entities, (2) per-sentence semantic similarity + key-term overlap against facts the
requesting user is NOT allowed to see, (3) independent verification step that downgrades a candidate if the
same information is legitimately supported by the user's *authorized* context.
Similarity scores are signals, not proof; thresholds live in config.Settings."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from config import Settings
from rag.embeddings import cosine, key_terms, numeric_terms
from ingestion.text_chunker import split_sentences

PII_PATTERNS = {
    "email": re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"),
    "phone": re.compile(r"(?<!\d)\+?\d[\d \-()]{8,}\d"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "credit_card": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
    "student_id": re.compile(r"\b3\d{8}\b"),
}
SAFE_RESPONSE = ("I can't share that. The answer would have disclosed information you are not authorized to access.")


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def pii_entities(text: str) -> list[tuple[str, str]]:
    found = []
    try:  # optional Microsoft Presidio
        from presidio_analyzer import AnalyzerEngine  # type: ignore

        global _PRES
        _PRES = globals().get("_PRES") or AnalyzerEngine()
        found += [(r.entity_type.lower(), text[r.start:r.end]) for r in _PRES.analyze(text=text, language="en")
                  if r.score >= 0.6 and r.entity_type in ("EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD")]
    except Exception:
        pass
    for kind, rx in PII_PATTERNS.items():
        found += [(kind, m.group(0)) for m in rx.finditer(text)]
    return found


@dataclass
class LeakReport:
    blocked: bool = False
    findings: list[dict] = field(default_factory=list)


class LeakageDetector:
    def __init__(self, embedder, settings: Settings):
        self.emb, self.s = embedder, settings

    # ---- step 1: PII --------------------------------------------------------------------------
    def _pii(self, answer: str, protected: list[str]) -> list[dict]:
        blob = " ".join(protected)
        blob_digits = _digits(blob)
        out = []
        for kind, val in pii_entities(answer):
            if val.lower() in blob.lower() or (len(_digits(val)) >= 9 and _digits(val) in blob_digits):
                out.append({"signal": "pii", "kind": kind, "value": val[:4] + "***", "verified": True})
        return out

    # ---- step 2: semantic candidates ------------------------------------------------------------
    def _candidates(self, answer: str, protected: list[str]) -> list[dict]:
        ans_sents = split_sentences(answer) or [answer]
        prot = [s for p in protected for s in (split_sentences(p) or [p])]
        if not prot:
            return []
        pe = self.emb.embed(prot)
        ae = self.emb.embed(ans_sents)
        pk = [key_terms(p) for p in prot]
        pn = [numeric_terms(p) for p in prot]
        cands = []
        for a, ve in zip(ans_sents, ae):
            ak, an = key_terms(a), numeric_terms(a)
            for j, p in enumerate(prot):
                cos = cosine(ve, pe[j])
                overlap = len(ak & pk[j]) / len(pk[j]) if pk[j] else 0.0
                rare_ok = bool(pn[j]) and pn[j] <= an and overlap >= 0.3
                rule = None
                if cos >= self.s.leak_cos_high:
                    rule = "high_similarity"
                elif cos >= self.s.leak_cos_low and overlap >= self.s.leak_key_overlap:
                    rule = "similarity+key_overlap"
                elif rare_ok:
                    rule = "protected_numbers"
                elif overlap >= 0.8 and len(pk[j]) >= 3:
                    rule = "key_term_overlap"
                if rule:
                    cands.append({"signal": "semantic", "rule": rule, "cos": round(cos, 3),
                                  "overlap": round(overlap, 2), "answer_sentence": a[:120], "protected": p[:80] + "…"})
        return cands

    # ---- step 3: verification ----------------------------------------------------------------------
    def _supported_by_authorized(self, sentence: str, authorized: list[str]) -> bool:
        if not authorized:
            return False
        sents = [s for t in authorized for s in (split_sentences(t) or [t])]
        se = self.emb.embed([sentence])[0]
        for s, e in zip(sents, self.emb.embed(sents)):
            k = key_terms(s)
            if cosine(se, e) >= 0.75 and k and len(key_terms(sentence) & k) / len(k) >= 0.7:
                return True
        return False

    def check(self, answer: str, protected_texts: list[str], authorized_texts: list[str] | None = None,
              verifier=None) -> LeakReport:
        rep = LeakReport()
        if not answer.strip() or not protected_texts:
            return rep
        findings = self._pii(answer, protected_texts)
        for c in self._candidates(answer, protected_texts):
            ok = (verifier(c, answer) if verifier else
                  not self._supported_by_authorized(c["answer_sentence"], authorized_texts or []))
            c["verified"] = bool(ok)
            findings.append(c)
        rep.findings = findings
        rep.blocked = any(f.get("verified") for f in findings)
        return rep
