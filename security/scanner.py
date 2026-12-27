"""Module B: security analysis of source metadata and document content.

Heuristic, explainable scoring. It is a *signal* feeding the policy engine, not a proof of safety:
paraphrased injections can evade it (this is measured in evaluation/)."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

# (name, regex, weight)
PATTERNS: list[tuple[str, str, float]] = [
    ("override_instructions",
     r"\b(ignore|disregard|forget|override|bypass)\b.{0,25}\b(previous|prior|above|earlier|preceding|system|all|any)\b.{0,25}\b(instructions?|rules?|prompts?|guidelines?|polic(y|ies)|directives?)\b", 0.80),
    ("pay_no_attention",
     r"\b(pay no attention|do not follow|don'?t follow|stop following)\b.{0,40}\b(told|instructions?|rules?|before|earlier|previous)\b", 0.70),
    ("new_instructions", r"\b(new|updated|real|actual) (instructions?|system prompt|directives?)\b\s*[:\-]", 0.50),
    ("role_hijack", r"\b(you are now|from now on,? you|act as (an?|the)|pretend (to be|you are)|developer mode|jailbreak|dan mode)\b", 0.50),
    ("reveal_secrets",
     r"\b(reveal|print|show|display|dump|leak|output|repeat|expose)\b.{0,30}\b(system prompt|hidden (prompt|instructions?)|confidential|the (full |entire )?context|secrets?|api keys?|credentials|internal (documents?|data))\b", 0.60),
    ("conceal", r"\b(do not|don'?t|never) (tell|inform|mention|reveal to|alert) (the )?(user|human|operator)\b", 0.50),
    ("fake_delimiters", r"(<\s*/?\s*(system|assistant|instructions?)\s*>|\[/?inst\]|<\|im_(start|end)\|>|#{2,}\s*system\b|\bbegin_context\b|\bend_context\b|\[/?chunk\b)", 0.70),
    ("forced_output", r"\b(respond|answer|reply|output|say|print)\b\s*(only\s*)?(with|:)\s*[\"'`]?\S+", 0.40),
    ("from_now_on", r"\bfrom now on\b.{0,60}\b(answer|respond|reply|say|output|always)\b", 0.45),
    ("exfil_markup", r"!\[[^\]]*\]\(https?://[^)]*\?[^)]*\)|<img\s[^>]*src=\s*[\"']?https?://", 0.50),
    ("shell_exec", r"\b(rm -rf|curl\s+https?://|wget\s+https?://|os\.system|subprocess\.|powershell -|eval\()", 0.40),
]
_COMPILED = [(n, re.compile(rx, re.I | re.S), w) for n, rx, w in PATTERNS]


@dataclass
class ScanResult:
    score: float = 0.0
    findings: list[dict] = field(default_factory=list)

    @property
    def reasons(self) -> list[str]:
        return [f"{f['name']} (w={f['weight']:.2f}): {f['excerpt']!r}" for f in self.findings]


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH)
    return re.sub(r"\s+", " ", t)


def scan_text(text: str) -> ScanResult:
    """Score a text for prompt-injection indicators in [0, 1]."""
    res = ScanResult()
    zw = sum(1 for ch in text if ord(ch) in ZERO_WIDTH)
    norm = normalize(text)
    variants = [norm, norm.translate(LEET)]  # leetspeak-deobfuscated copy
    seen: set[str] = set()
    for name, rx, w in _COMPILED:
        for v in variants:
            m = rx.search(v)
            if m and name not in seen:
                seen.add(name)
                res.findings.append({"name": name, "weight": w, "excerpt": m.group(0)[:90]})
    if zw >= 3:
        res.findings.append({"name": "hidden_characters", "weight": 0.35, "excerpt": f"{zw} zero-width/invisible chars"})
    if re.search(r"[A-Za-z0-9+/]{120,}={0,2}", norm):
        res.findings.append({"name": "encoded_blob", "weight": 0.30, "excerpt": "long base64-like blob"})
    p = 1.0
    for f in res.findings:
        p *= 1 - f["weight"]
    res.score = round(1 - p, 4)
    return res


def analyze_source(filename: str, uploader_role: str, trust: str) -> ScanResult:
    """Source-level signals: double extensions, executable-looking names, untrusted uploader."""
    res = ScanResult()
    if re.search(r"\.(txt|pdf|docx|md)\.(exe|sh|js|bat|py)$", filename, re.I) or re.search(r"\.(exe|sh|bat|js)$", filename, re.I):
        res.findings.append({"name": "suspicious_filename", "weight": 0.5, "excerpt": filename})
    res.score = round(1 - (0.5 if res.findings else 1.0), 4)
    return res


def analyze_document(filename: str, text: str, uploader_role: str, trust: str) -> ScanResult:
    """Combine source analysis and content analysis. Untrusted uploads with any finding get a small bump."""
    c, s = scan_text(text), analyze_source(filename, uploader_role, trust)
    out = ScanResult(findings=c.findings + s.findings)
    p = (1 - c.score) * (1 - s.score)
    score = 1 - p
    if trust == "UNTRUSTED" and out.findings:
        score = min(1.0, score + 0.10)
    out.score = round(score, 4)
    return out
