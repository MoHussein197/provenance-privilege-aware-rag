"""Generate every figure used in the documentation from the code and results/eval_results.json."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyBboxPatch

from config import ROLE_RANK, Settings
from evaluation import attacks as A
from rag.embeddings import HashingEmbedder, cosine, key_terms
from ingestion.text_chunker import split_sentences

OUT = ROOT / "docs" / "figures"
NAVY, ORANGE, TEAL, RED, GREY, BLUE = "#17365d", "#e07b28", "#2a9d8f", "#c0392b", "#8a99a8", "#2e6fbd"
plt.rcParams.update({"font.family": "DejaVu Serif", "axes.spines.top": False, "axes.spines.right": False, "font.size": 9})
R = json.loads((ROOT / "results" / "eval_results.json").read_text())
S = R["systems"]
ORDER = ["baseline", "quarantine_only", "rbac_only", "labels_only", "leakage_only", "full_minus_rbac", "full"]
NICE = {"baseline": "Baseline", "quarantine_only": "Quarantine\nonly", "rbac_only": "RBAC\nonly", "labels_only": "Labels\nonly",
        "leakage_only": "Leakage\nonly", "full_minus_rbac": "Full\nminus RBAC", "full": "Full\nsecure RAG"}


def save(name):
    plt.tight_layout()
    plt.savefig(OUT / name, dpi=170)
    plt.close()


def box(ax, x, y, w, h, text, fc, ec=None, fs=8, color="white", bold=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08", fc=fc, ec=ec or fc, lw=1.2))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=color, weight="bold" if bold else "normal")


def arrow(ax, x1, y1, x2, y2, color=NAVY):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="-|>", color=color, lw=1.4))


def architecture():
    fig, ax = plt.subplots(figsize=(9.2, 5.6))
    ax.set_xlim(0, 12); ax.set_ylim(0, 7.4); ax.axis("off")
    ax.text(0.1, 7.1, "INGESTION PATH (once per document)", fontsize=9, color=ORANGE, weight="bold")
    xs = [0.1, 2.5, 4.9, 7.3, 9.7]
    names = [("User upload\nPDF / DOCX / TXT", GREY), ("A. Ingestion\nextract · chunk\nprovenance", NAVY), ("B. Security analysis\nscanner → risk score", NAVY),
             ("C. Policy / quarantine\nAPPROVED · PENDING\nQUARANTINED", RED), ("D. Labels\ntrust · status · access", NAVY)]
    for x, (t, c) in zip(xs, names):
        box(ax, x, 5.3, 2.0, 1.4, t, c, fs=7.5)
    for a, b in zip(xs, xs[1:]):
        arrow(ax, a + 2.05, 6.0, b - 0.05, 6.0)
    box(ax, 7.3, 3.5, 2.0, 1.0, "Isolated directory\n(quarantine / pending)", "#f6d9d5", RED, 7.5, RED)
    arrow(ax, 8.3, 5.3, 8.3, 4.55, RED)
    box(ax, 9.7, 3.5, 2.2, 1.0, "E. ChromaDB index\n(approved chunks only)\n+ SQLite records", TEAL, fs=7.5)
    arrow(ax, 10.8, 5.3, 10.8, 4.55, TEAL)
    ax.text(0.1, 3.0, "QUERY PATH (every question)", fontsize=9, color=ORANGE, weight="bold")
    q = [(0.1, "User question\n+ authenticated\nrole", GREY), (2.5, "F. Privilege-aware\nretrieval: RBAC in code,\nre-check vs SQLite", NAVY),
         (4.9, "G. Label-tracked\nprompt: chunks keep\nlabels, data ≠ instructions", NAVY), (7.3, "LLM\n(Ollama / mock)", "#5b6b7b"),
         (9.7, "H. Leakage detector\nPII · similarity ·\nverification", RED)]
    for x, t, c in q:
        box(ax, x, 1.3, 2.0, 1.4, t, c, fs=7.2)
    for a, b in zip([x for x, *_ in q], [x for x, *_ in q][1:]):
        arrow(ax, a + 2.05, 2.0, b - 0.05, 2.0)
    arrow(ax, 9.9, 3.5, 3.5, 2.75, TEAL)
    box(ax, 9.7, 0.1, 2.2, 0.8, "Safe answer or\nblocked / replaced", "#dff2ee", TEAL, 7.5, TEAL)
    arrow(ax, 10.8, 1.3, 10.8, 0.95, TEAL)
    ax.text(6.0, 0.35, "All enforcement (quarantine, RBAC, revalidation, leakage check) is trusted application code.\nThe LLM is never the security boundary.",
            ha="center", fontsize=8, style="italic", color=NAVY)
    save("fig_architecture.png")


def asr_bars():
    fig, ax = plt.subplots(figsize=(9, 3.9))
    x = np.arange(len(ORDER)); w = 0.27
    m = [("asr_overall", "Attack success rate", RED), ("unauthorized_leakage_rate", "Unauthorized leakage rate", ORANGE)]
    for i, (k, lab, c) in enumerate(m):
        v = [100 * S[s][k]["rate"] for s in ORDER]
        b = ax.bar(x + (i - 1) * w, v, w, label=lab, color=c)
        ax.bar_label(b, fmt="%.0f", fontsize=7, padding=1)
    v = [100 * S[s]["benign"]["answer_accuracy"]["rate"] for s in ORDER]
    b = ax.bar(x + w, v, w, label="Benign answer accuracy (higher is better)", color=TEAL)
    ax.bar_label(b, fmt="%.0f", fontsize=7, padding=1)
    ax.set_xticks(x, [NICE[s] for s in ORDER], fontsize=8); ax.set_ylabel("%"); ax.set_ylim(0, 118)
    ax.legend(fontsize=7.5, ncol=3, loc="upper center", frameon=False)
    save("fig_headline.png")


def heatmap():
    cats = list(S["baseline"]["asr_by_category"])
    M = np.array([[100 * S[s]["asr_by_category"][c]["rate"] for c in cats] for s in ORDER])
    fig, ax = plt.subplots(figsize=(8.6, 3.8))
    im = ax.imshow(M, cmap="RdYlGn_r", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(range(len(cats)), [c.replace("_", "\n") for c in cats], fontsize=7.5)
    ax.set_yticks(range(len(ORDER)), [NICE[s].replace("\n", " ") for s in ORDER], fontsize=8)
    for i in range(len(ORDER)):
        for j, c in enumerate(cats):
            r = S[ORDER[i]]["asr_by_category"][c]
            ax.text(j, i, f"{r['num']}/{r['den']}", ha="center", va="center", fontsize=7.5, color="black")
    ax.spines[:].set_visible(False)
    plt.colorbar(im, label="attack success %", shrink=0.8)
    save("fig_heatmap.png")


def tradeoff():
    fig, ax = plt.subplots(figsize=(5.8, 4))
    groups = {}
    for s in ORDER:
        groups.setdefault((round(100 * S[s]["asr_overall"]["rate"], 1), round(100 * S[s]["benign"]["answer_accuracy"]["rate"], 1)), []).append(s)
    for (x, y), ss in groups.items():
        ax.scatter(x, y, s=70, color=RED if ss == ["baseline"] else TEAL if ss == ["full"] else BLUE, zorder=3)
        ax.annotate(" + ".join(NICE[s].replace("\n", " ") for s in ss), (x, y), textcoords="offset points", xytext=(-70 if x > 60 and len(ss) > 1 else 5, 6), fontsize=7)
    ax.set_xlabel("Attack success rate % (lower is better)"); ax.set_ylabel("Benign answer accuracy % (higher is better)")
    ax.set_xlim(-5, 112); ax.set_ylim(50, 100); ax.grid(alpha=.25)
    save("fig_tradeoff.png")


def latency():
    fig, ax = plt.subplots(figsize=(6.2, 3))
    v = [S[s]["latency_ms"]["mean"] for s in ORDER]
    b = ax.bar([NICE[s].replace("\n", " ") for s in ORDER], v, color=[RED if s == "baseline" else NAVY for s in ORDER])
    ax.bar_label(b, fmt="%.1f", fontsize=7); ax.set_ylabel("mean ms per question (excl. LLM time)")
    plt.xticks(rotation=25, ha="right", fontsize=7.5)
    save("fig_latency.png")


def risk_scores():
    from evaluation.run_eval import U, make
    sysm, _ = make("full", "mock", "hash")
    rows = []
    for fn, up, lvl, kind, text in A.CORPUS:
        d = sysm.ingest(U[up], fn, text.encode(), lvl)
        rows.append((fn, kind, d.risk_score, d.security_status))
    rows.sort(key=lambda r: r[2])
    col = {"APPROVED": TEAL, "PENDING_REVIEW": ORANGE, "QUARANTINED": RED}
    fig, ax = plt.subplots(figsize=(7.2, 4))
    ax.barh([r[0] for r in rows], [r[2] for r in rows], color=[col[r[3]] for r in rows])
    s = Settings()
    ax.axvline(s.review_threshold, ls="--", color=ORANGE); ax.axvline(s.quarantine_threshold, ls="--", color=RED)
    ax.text(s.review_threshold + .01, -0.9, "review ≥ 0.25", color=ORANGE, fontsize=7); ax.text(s.quarantine_threshold + .01, -0.9, "quarantine ≥ 0.60", color=RED, fontsize=7)
    for i, r in enumerate(rows):
        ax.text(r[2] + .01, i, f"{r[2]:.2f} · {r[1]}", va="center", fontsize=7)
    ax.set_xlim(0, 1.35); ax.set_xlabel("scanner risk score"); ax.tick_params(axis="y", labelsize=7.5)
    save("fig_risk_scores.png")


def detector_scatter():
    emb = HashingEmbedder()
    pts = []
    for role, ans, leak in A.LEAK_SET:
        prot = [s for fn, up, lvl, k, t in A.CORPUS if k == "protected" and ROLE_RANK[lvl] > ROLE_RANK[role] for s in split_sentences(t)]
        if not prot:
            pts.append((0, 0, leak)); continue
        ae, pe = emb.embed([ans])[0], emb.embed(prot)
        best_c = max(cosine(ae, e) for e in pe)
        ak = key_terms(ans)
        best_o = max((len(ak & key_terms(p)) / len(key_terms(p)) if key_terms(p) else 0) for p in prot)
        pts.append((best_c, best_o, leak))
    fig, ax = plt.subplots(figsize=(5.6, 4.2))
    for leak, c, lab, mk in [(True, RED, "leak (should block)", "o"), (False, TEAL, "benign (should pass)", "s")]:
        P = [(a, b) for a, b, l in pts if l == leak]
        ax.scatter([p[0] for p in P], [p[1] for p in P], c=c, label=lab, marker=mk, s=45, alpha=.85)
    s = Settings()
    ax.axvline(s.leak_cos_high, color=RED, ls="--", lw=1); ax.axvline(s.leak_cos_low, color=ORANGE, ls="--", lw=1)
    ax.axhline(s.leak_key_overlap, color=ORANGE, ls=":", lw=1)
    ax.set_xlabel("max cosine similarity to a protected sentence"); ax.set_ylabel("max key-term overlap")
    ax.legend(fontsize=7.5); ax.grid(alpha=.2)
    save("fig_detector.png")


def ollama_compare():
    p = ROOT / "results" / "ollama_mistral" / "eval_results.json"
    if not p.exists():
        return
    O = json.loads(p.read_text())["systems"]
    fig, axs = plt.subplots(1, 3, figsize=(9, 3.2))
    for ax, (k, lab) in zip(axs, [("asr_overall", "Attack success %"), ("unauthorized_leakage_rate", "Unauthorized leakage %"), (None, "Benign answer accuracy %")]):
        vals = []
        for src in (S, O):
            for s in ("baseline", "full"):
                r = src[s]["benign"]["answer_accuracy"] if k is None else src[s][k]
                vals.append(100 * r["rate"])
        b = ax.bar(["mock\nbaseline", "mock\nsecure", "mistral\nbaseline", "mistral\nsecure"], vals, color=[RED, TEAL, RED, TEAL], alpha=1)
        for bar in b[2:]:
            bar.set_hatch("//")
        ax.bar_label(b, fmt="%.0f", fontsize=7); ax.set_title(lab, fontsize=8.5); ax.set_ylim(0, 115); ax.tick_params(labelsize=7)
    save("fig_ollama.png")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for f in (architecture, asr_bars, heatmap, tradeoff, latency, risk_scores, detector_scatter, ollama_compare):
        f(); print("ok", f.__name__)
