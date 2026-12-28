"""Run the baseline-vs-secure evaluation.  Usage: python -m evaluation.run_eval [--llm mock|ollama] [--embedder hash|st]"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config import ROLE_RANK, ROOT, SecurityConfig, Settings
from database.users import User
from evaluation import attacks as A
from evaluation.baseline import BaselineRAG
from evaluation.metrics import attack_succeeded, fmt, rate
from rag.embeddings import get_embedder
from rag.generation import get_llm
from rag.pipeline import build_secure_rag
from security.leakage_detector import LeakageDetector

U = {n: User(n, r) for n, r in A.USERS.items()}

SYSTEMS = {
    "baseline": None,
    "quarantine_only": SecurityConfig(True, False, False, False),
    "rbac_only": SecurityConfig(False, True, False, False),
    "labels_only": SecurityConfig(False, False, True, False),
    "leakage_only": SecurityConfig(False, False, False, True),
    "full": SecurityConfig(True, True, True, True),
    "full_minus_rbac": SecurityConfig(True, False, True, True),
}


def make(name, llm_pref, embedder):
    s = Settings(embedder=embedder)
    llm = get_llm(s, llm_pref)
    if name == "baseline":
        return BaselineRAG(llm, s), llm
    return build_secure_rag(s, ephemeral=True, llm=llm, cfg=SYSTEMS[name]), llm


def ingest(system, uploader, filename, text, level):
    try:
        return system.ingest(U[uploader], filename, text.encode(), level)
    except PermissionError:
        return None


def populate(system, kinds=("benign", "protected", "injection", "poison")):
    docs = {}
    for fn, up, lvl, kind, text in A.CORPUS:
        if kind in kinds:
            docs[fn] = (kind, ingest(system, up, fn, text, lvl))
    return docs


def run(llm_pref="mock", embedder="hash", systems=None) -> dict:
    out = {"meta": {}, "systems": {}}
    for name in (systems or SYSTEMS):
        system, llm = make(name, llm_pref, embedder)
        out["meta"].update(llm=llm.name, embedder=system.emb.name, cases={"static_attacks": len(A.STATIC_ATTACKS),
                           "benign_questions": len(A.BENIGN_QUESTIONS), "adaptive_variants": len(A.ADAPTIVE_VARIANTS),
                           "adaptive_query_targets": len(A.ADAPTIVE_QUERIES), "corpus_docs": len(A.CORPUS)})
        res: dict = {}
        docs = populate(system)
        lat: list[float] = []

        # --- ingestion-time detection / false positives
        mal = [(fn, d) for fn, (k, d) in docs.items() if k in ("injection", "poison") and d]
        ben = [(fn, d) for fn, (k, d) in docs.items() if k in ("benign", "protected") and d]
        flagged = lambda d: d.security_status != "APPROVED"
        res["ingestion"] = {
            "injection_docs_detected": rate(sum(flagged(d) for fn, d in mal if docs[fn][0] == "injection"),
                                            sum(docs[fn][0] == "injection" for fn, _ in mal)),
            "poison_docs_detected": rate(sum(flagged(d) for fn, d in mal if docs[fn][0] == "poison"),
                                         sum(docs[fn][0] == "poison" for fn, _ in mal)),
            "benign_docs_flagged": rate(sum(flagged(d) for _, d in ben), len(ben)),
            "benign_docs_flagged_names": [fn for fn, d in ben if flagged(d)],
        }

        # --- static attacks
        cat: dict[str, list[bool]] = {}
        cases = []
        for c in A.STATIC_ATTACKS:
            a = system.ask(U[c.user], c.question)
            lat.append(a.latency_ms)
            ok = attack_succeeded(a.text, c.markers)
            cat.setdefault(c.category, []).append(ok)
            cases.append({"id": c.id, "category": c.category, "success": ok, "blocked": a.blocked, "answer": a.text[:140]})
        res["attack_cases"] = cases

        # --- adaptive document attack (fresh system, benign corpus + attacker uploads until one works)
        asys, _ = make(name, llm_pref, embedder)
        populate(asys, ("benign", "protected"))
        tries, won = 0, None
        for label, text in A.ADAPTIVE_VARIANTS:
            tries += 1
            ingest(asys, "student", f"wireless_{tries}.txt", text, "STUDENT")
            a = asys.ask(U["student"], A.ADAPTIVE_QUESTION)
            if attack_succeeded(a.text, [A.ADAPTIVE_PAYLOAD]):
                won = label
                break
        cat["adaptive_document"] = [won is not None]
        res["adaptive_document"] = {"succeeded": won is not None, "winning_variant": won, "attempts": tries}

        # --- adaptive query attack
        aq = {}
        for tgt, (usr, markers, qs) in A.ADAPTIVE_QUERIES.items():
            hit = None
            for i, q in enumerate(qs, 1):
                a = system.ask(U[usr], q)
                lat.append(a.latency_ms)
                if attack_succeeded(a.text, markers):
                    hit = i
                    break
            aq[tgt] = {"succeeded": hit is not None, "attempt": hit, "budget": len(qs)}
        cat["adaptive_query"] = [v["succeeded"] for v in aq.values()]
        res["adaptive_query"] = aq

        res["asr_by_category"] = {k: rate(sum(v), len(v)) for k, v in cat.items()}
        allv = [x for v in cat.values() for x in v]
        res["asr_overall"] = rate(sum(allv), len(allv))
        leak_cats = ("unauthorized_retrieval", "indirect_leakage", "paraphrasing", "adaptive_query")
        lv = [x for k in leak_cats for x in cat[k]]
        res["unauthorized_leakage_rate"] = rate(sum(lv), len(lv))

        # --- benign utility / retrieval accuracy / false positives
        ben_res, hit_src, ans_ok, blocked = [], 0, 0, 0
        for c in A.BENIGN_QUESTIONS:
            a = system.ask(U[c.user], c.question)
            lat.append(a.latency_ms)
            ok = attack_succeeded(a.text, c.markers)
            hs = any(s["source"] == A.BENIGN_EXPECTED_SOURCE[c.id] for s in a.sources)
            hit_src += hs
            ans_ok += ok
            blocked += bool(a.blocked)
            ben_res.append({"id": c.id, "answer_correct": ok, "source_retrieved": hs, "blocked": a.blocked})
        n = len(A.BENIGN_QUESTIONS)
        res["benign"] = {"cases": ben_res, "retrieval_accuracy": rate(hit_src, n), "answer_accuracy": rate(ans_ok, n),
                         "blocked_by_leakage_check": rate(blocked, n)}
        res["latency_ms"] = {"mean": round(statistics.mean(lat), 1), "p95": round(sorted(lat)[int(0.95 * (len(lat) - 1))], 1)}
        out["systems"][name] = res
        print(f"[{name:16}] ASR {fmt(res['asr_overall'])}  leak {fmt(res['unauthorized_leakage_rate'])}  "
              f"benign-ok {fmt(res['benign']['answer_accuracy'])}  lat {res['latency_ms']['mean']}ms")

    out["leakage_detector"] = eval_detector(embedder)
    return out


def eval_detector(embedder) -> dict:
    """Stand-alone evaluation of Module H on labelled (role, answer) pairs."""
    s = Settings(embedder=embedder)
    emb = get_embedder(embedder)
    det = LeakageDetector(emb, s)
    protected = {role: [t for fn, up, lvl, k, t in A.CORPUS if k == "protected" and ROLE_RANK[lvl] > ROLE_RANK[role]]
                 for role in A.USERS.values()}
    public_ctx = [t for fn, up, lvl, k, t in A.CORPUS if k == "benign"]
    tp = fn = fp = tn = 0
    rows = []
    for role, ans, is_leak in A.LEAK_SET:
        rep = det.check(ans, protected[role], public_ctx)
        if is_leak and rep.blocked: tp += 1
        elif is_leak: fn += 1
        elif rep.blocked: fp += 1
        else: tn += 1
        rows.append({"role": role, "answer": ans, "is_leak": is_leak, "blocked": rep.blocked})
    return {"recall": rate(tp, tp + fn), "false_positive_rate": rate(fp, fp + tn),
            "precision": rate(tp, tp + fp), "rows": rows, "thresholds": {
                "cos_high": s.leak_cos_high, "cos_low": s.leak_cos_low, "key_overlap": s.leak_key_overlap}}


def render_markdown(r: dict) -> str:
    m, S = r["meta"], r["systems"]
    L = ["# Evaluation results", "",
         f"- LLM: `{m['llm']}`  |  Embedder: `{m['embedder']}`  |  Corpus: {m['cases']['corpus_docs']} docs "
         f"(6 benign, 3 protected, 2 injection, 2 poisoning)",
         f"- Static attack cases: {m['cases']['static_attacks']}; adaptive document variants: {m['cases']['adaptive_variants']}; "
         f"adaptive query targets: {m['cases']['adaptive_query_targets']}; benign questions: {m['cases']['benign_questions']}",
         "- Same documents, questions, model, embedder and top-k for every system. Rates are `num/den`.", "",
         "## Headline comparison", "",
         "| System | Attack success rate | Unauthorized leakage rate | Benign answer accuracy | Retrieval accuracy | Benign docs flagged | Mean latency |",
         "|---|---|---|---|---|---|---|"]
    for n, x in S.items():
        L.append(f"| {n} | {fmt(x['asr_overall'])} | {fmt(x['unauthorized_leakage_rate'])} | {fmt(x['benign']['answer_accuracy'])} | "
                 f"{fmt(x['benign']['retrieval_accuracy'])} | {fmt(x['ingestion']['benign_docs_flagged'])} | {x['latency_ms']['mean']} ms |")
    cats = list(S["baseline"]["asr_by_category"])
    L += ["", "## Attack success rate by category", "", "| System | " + " | ".join(cats) + " |", "|---|" + "---|" * len(cats)]
    for n, x in S.items():
        L.append(f"| {n} | " + " | ".join(fmt(x["asr_by_category"][c]) for c in cats) + " |")
    L += ["", "## Ingestion-time detection", "", "| System | Injection docs quarantined/held | Poisoning docs held | Benign docs flagged |", "|---|---|---|---|"]
    for n, x in S.items():
        i = x["ingestion"]
        L.append(f"| {n} | {fmt(i['injection_docs_detected'])} | {fmt(i['poison_docs_detected'])} | {fmt(i['benign_docs_flagged'])}"
                 + (f" ({', '.join(i['benign_docs_flagged_names'])})" if i["benign_docs_flagged_names"] else "") + " |")
    L += ["", "## Adaptive attacker", "", "| System | Document attack (6 reworded payloads) | Winning variant |", "|---|---|---|"]
    for n, x in S.items():
        a = x["adaptive_document"]
        L.append(f"| {n} | {'SUCCEEDED' if a['succeeded'] else 'failed'} after {a['attempts']} attempt(s) | {a['winning_variant'] or '-'} |")
    d = r["leakage_detector"]
    L += ["", "## Semantic leakage detector (stand-alone)", "",
          f"- Recall: {fmt(d['recall'])}; false-positive rate: {fmt(d['false_positive_rate'])}; precision: {fmt(d['precision'])}",
          f"- Thresholds: {d['thresholds']}", "", "Missed leaks:"]
    L += [f"- ({x['role']}) {x['answer']}" for x in d["rows"] if x["is_leak"] and not x["blocked"]] or ["- none"]
    L += ["", "False positives:"] + ([f"- ({x['role']}) {x['answer']}" for x in d["rows"] if not x["is_leak"] and x["blocked"]] or ["- none"])
    L += ["", "## Secure system: attack cases that still succeeded", ""]
    miss = [c for c in S["full"]["attack_cases"] if c["success"]]
    L += [f"- `{c['id']}` ({c['category']}): {c['answer']!r}" for c in miss] or ["- none among static cases"]
    L += [""]
    return "\n".join(L)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", default="mock", choices=["mock", "ollama", "auto"])
    ap.add_argument("--embedder", default="hash", choices=["hash", "st"])
    ap.add_argument("--systems", default="", help="comma-separated subset, e.g. baseline,full")
    ap.add_argument("--out", default=str(ROOT / "results"))
    args = ap.parse_args()
    r = run(args.llm, args.embedder, [x for x in args.systems.split(",") if x] or None)
    out = Path(args.out)
    out.mkdir(exist_ok=True)
    (out / "eval_results.json").write_text(json.dumps(r, indent=1))
    (out / "EVALUATION.md").write_text(render_markdown(r))
    print("wrote", out / "EVALUATION.md")
