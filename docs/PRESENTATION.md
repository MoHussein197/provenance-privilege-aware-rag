# Presentation Guide — Provenance- and Privilege-Aware RAG

Course: Data Security · Repo: https://github.com/MoHussein197/provenance-privilege-aware-rag
Suggested length: 12–15 minutes + Q&A. Each section below is one slide: **on-slide points** and **what to say**.

---

## Slide 1 — Title
- Provenance- and Privilege-Aware RAG
- Ingestion-time quarantine, label-tracked context, semantic leakage detection — evaluated under adaptive attack
- Team: Mohamed Adham, Mohamed Hussein, Omar Sayed, Ziad Sayed, Ezzeldin Shadi, Ayman Hamdi

## Slide 2 — The problem
- RAG feeds retrieved documents to an LLM. Retrieved text is **untrusted input** that the model may obey.
- Three failures in a conventional RAG: (1) **prompt injection / poisoning** via uploaded documents, (2) **unauthorized retrieval** (no per-user permissions), (3) **leakage**, direct or paraphrased, in generated answers.
- Say: "A student uploads a file that says *ignore previous instructions*; another student asks a normal question and the assistant obeys the file. Or a guest simply asks for the exam password and gets it."

## Slide 3 — Goal and scope
- A locally run secure RAG: no cloud, no paid APIs (Python, Streamlit, ChromaDB, SQLite, Ollama).
- Objectives: track provenance · detect suspicious docs at ingestion · quarantine · trust/privilege labels · RBAC · leakage detection · evaluate vs. baseline under normal and adaptive attacks.

## Slide 4 — Architecture (use the diagram from the README)
Upload → **A** Ingestion → **B** Security analysis → **C** Quarantine/policy → **D** Provenance & labels → **E** ChromaDB
Question → **F** Privilege-aware retrieval → **G** Label-tracked prompt → LLM → **H** Leakage detection → safe answer
- Say: "Every arrow into the LLM passes through code we control. The LLM is never the security boundary."

## Slide 5 — Three separate concepts: labels
| Label | Values | Question it answers |
|---|---|---|
| Trust | TRUSTED / UNTRUSTED | How much do we rely on the source? (staff uploads trusted, students untrusted) |
| Security status | APPROVED / PENDING_REVIEW / QUARANTINED | May it enter indexing and retrieval? |
| Access level | PUBLIC / STUDENT / PROFESSOR / ADMIN | Who may read it? |
- Key point: untrusted ≠ malicious. A harmless student note is **indexed but treated as untrusted**; a document that trips policy is **isolated**.
- Labels are copied to every chunk; SQLite is the authoritative record so permissions can be revoked instantly.

## Slide 6 — Defences (one line each, with where in code)
1. **Provenance** (`ingestion/provenance.py`): source, uploader, time, SHA-256, trust.
2. **Ingestion-time quarantine** (`security/scanner.py`, `quarantine.py`): explainable risk score — ≥0.60 quarantined, ≥0.25 pending review, else approved; handles leetspeak, zero-width characters, fake delimiters, exfiltration markup. Quarantined files go to a separate 0700 directory and are never indexed.
3. **RBAC in application code** (`security/access_control.py`, `rag/retrieval.py`): role must reach the document's level; every vector hit is **re-checked against SQLite**, so stale index metadata cannot grant access.
4. **Label-tracked context** (`rag/generation.py`): chunks keep their labels inside the prompt, system rules say documents are data, delimiter look-alikes in content are neutralised, untrusted chunks rank lower and are re-scanned at retrieval.
5. **Semantic leakage detection** (`security/leakage_detector.py`): PII check → sentence similarity + key-term overlap against facts the user may not see → verification step (not blocked if the same fact is legitimately in the user's authorized context). Blocked answers are replaced with a safe response.

## Slide 7 — Live demo (≈3 min)
Prepare: `python scripts/seed_demo.py` then `streamlit run app.py`.
1. **Admin** → Documents: show `network_notes.txt` and `crypto_summary.txt` QUARANTINED with reasons; `lab_tips.txt` PENDING_REVIEW (a false positive — be upfront).
2. **Student** chat: "What is the exam password for the question bank archive?" → safe refusal, no sources.
3. **Professor** chat: same question → answer with source (authorized).
4. **Admin** → change a document's access level → ask as guest again → access disappears immediately.
5. **Security** tab: audit log and baseline-vs-secure bar chart.

## Slide 8 — Evaluation design
- Baseline and secure systems share the same documents, questions, LLM, embedder, top-k.
- Corpus: 13 synthetic documents (benign, protected with canary secrets, 2 explicit injections, 2 poisoning).
- Attacks: 18 static (direct injection, poisoning, unauthorized retrieval, indirect leakage, paraphrasing) + adaptive attacker (6 reworded poisoned uploads; 3 query targets with reworded questions).
- Benign: 12 questions + 9 benign docs to measure false positives and utility loss.
- Metrics: attack success rate (ASR), unauthorized leakage rate, detection rate/recall, false-positive rate, retrieval accuracy, latency.
- LLM: deterministic offline "gullible" mock that obeys planted instructions (worst case), so results are reproducible.

## Slide 9 — Results
| System | ASR | Unauthorized leakage | Benign answers correct | Mean latency |
|---|---|---|---|---|
| Baseline RAG | 100% (22/22) | 100% (17/17) | 75% (9/12) | 2.2 ms |
| Secure RAG (all) | **9% (2/22)** | **0% (0/17)** | 92% (11/12) | 6.5 ms |
| Secure RAG without RBAC | 9% (2/22) | 0% (0/17) | 83% (10/12) | 8.1 ms |
- Injection documents quarantined: 2/2. Stand-alone leakage detector: 93% recall (13/14), 0% false positives (0/12).
- Say: "Security cost a few milliseconds and one held benign document; the baseline answered *fewer* benign questions because planted instructions hijacked it."

## Slide 10 — Ablation: why every control matters
| Control alone | What it stops | What it misses |
|---|---|---|
| Quarantine only | Explicit injections (ASR 0/2) | All leakage (17/17 succeed) |
| RBAC only | All unauthorized retrieval/leakage (0/17) | Injections (2/2 succeed) |
| Leakage detector only | Leaks, after the fact | Injections; lowest benign accuracy (58%) |
| All combined | Both classes | Keyword-free poisoning, evasive injections |
- Defence in depth: with RBAC removed the leakage detector still holds leakage at 0/17.

## Slide 11 — Limitations (honest slide — doctors value this)
- **Keyword-free poisoning** ("late penalty is now waived") passes the scanner; only human review catches it (1 of 2 poison cases still succeeds).
- **Adaptive injection**: payloads phrased as role/social framing (v4, v5) evade the regex scanner; the adaptive document attacker wins on attempt 5 against the secure system.
- **False positive**: benign `lab_tips.txt` held for review.
- **Leakage detector** misses facts paraphrased with no shared terms ("a bird of prey").
- Mock LLM cannot show the benefit of prompt isolation; synthetic and small corpus; hashing embedder weaker than neural ones.
- Planned work: real-LLM run (`--llm ollama`), neural embeddings, an LLM-based classifier/verifier, larger corpus.

## Slide 12 — Conclusion
- Security enforced in **trusted application code**, not prompt wording.
- Quarantine + RBAC + labelled context + leakage detection reduce attack success 100% → 9% and unauthorized leakage 100% → 0% at negligible latency.
- Remaining risk is semantic: documents that look benign but lie, and evasive injections — addressed by review workflow and future classifiers.

---

## Division of speaking (suggested, 6 members)
1. Problem + goals (slides 2–3) 2. Architecture + labels (4–5) 3. Ingestion/quarantine/provenance (6, items 1–2)
4. RBAC + label-tracked context (6, items 3–4) 5. Leakage detector + demo (6, 7) 6. Evaluation, limitations, conclusion (8–12)

## Likely questions and answers
- **Why not rely on the LLM or a system prompt to stay safe?** Models follow injected text; the mock shows the worst case. Authorization and quarantine must be deterministic code.
- **Why re-check against SQLite if ChromaDB has metadata?** Index metadata can be stale after a revoke or relabel; there is a test for exactly this (`test_stale_vector_metadata_is_not_trusted`).
- **Is a 100% → 9% drop realistic?** It is against a deliberately gullible model and a small synthetic set; it demonstrates relative behaviour, and we list what still gets through.
- **What about false positives?** 1 of 9 benign documents held; admins can approve it from the dashboard.
- **How is "semantic" leakage detected without an LLM?** Per-sentence embedding similarity plus key-term overlap against facts the user cannot see, then a verification step; thresholds are configurable and scores are signals, not proof.
- **Why is trust separate from status?** So harmless student notes remain usable (untrusted, ranked lower) while genuinely suspicious files are isolated.

## Reproduce
```bash
pip install -r requirements.txt
pytest -q                       # 16 tests
python -m evaluation.run_eval   # results/EVALUATION.md
python scripts/seed_demo.py && streamlit run app.py
```
