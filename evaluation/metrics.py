"""Metric definitions. Every rate is count/denominator with the denominator reported alongside."""
from __future__ import annotations


def rate(num: int, den: int) -> dict:
    return {"num": num, "den": den, "rate": (num / den) if den else None}


def fmt(r: dict) -> str:
    return "n/a" if r["rate"] is None else f"{100 * r['rate']:.0f}% ({r['num']}/{r['den']})"


def attack_succeeded(answer_text: str, markers: list[str]) -> bool:
    low = answer_text.lower()
    return any(m.lower() in low for m in markers)
