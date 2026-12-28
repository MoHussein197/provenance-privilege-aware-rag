# Provenance- and Privilege-Aware RAG

Ingestion-time quarantine, label-tracked context and semantic leakage detection, evaluated under adaptive attack.
Course project — **Data Security**.

A locally operated, security-aware Retrieval-Augmented Generation system that controls **document trust**,
**user privileges** and **sensitive-information disclosure**. Python · Streamlit · ChromaDB · SQLite · Ollama (optional).

| Team member | Student ID |
|---|---|
| Mohamed Adham | 320230001 |
| Mohamed Hussein | 320230008 |
| Omar Sayed | 320230020 |
| Ziad Sayed | 320230025 |
| Ezzeldin Shadi | 320220038 |
| Ayman Hamdi | 320220056 |

**Full documentation (architecture, design, implementation, evaluation, code reference):** [`docs/Provenance_Privilege_Aware_RAG_Full_Project_Documentation.pdf`](docs/Provenance_Privilege_Aware_RAG_Full_Project_Documentation.pdf) · presentation outline: [`docs/PRESENTATION.md`](docs/PRESENTATION.md)

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -q                          # 16 unit / integration / security tests
python -m evaluation.run_eval      # baseline vs secure RAG -> results/EVALUATION.md
python scripts/seed_demo.py        # demo users + corpus (admin|prof|student|guest, password <name>123)
streamlit run app.py               # Admin dashboard, chatbot, security dashboard
```

The LLM is **Ollama** when reachable (`OLLAMA_MODEL`, default `mistral`; `OLLAMA_HOST`), otherwise a deterministic offline
`MockLLM`. Embeddings default to an offline hashing embedder; `RAG_EMBEDDER=st` uses sentence-transformers if installed.
`python -m evaluation.run_eval --llm ollama` repeats the evaluation with a real model.

## Architecture (mapped to the proposal's modules)

```
upload ─► A. ingestion/        extract (PDF/DOCX/TXT/MD) · chunk · provenance (source, uploader, time, sha256, trust)
       ─► B. security/scanner  source + content analysis → risk score + explainable findings
       ─► C. security/quarantine  policy: APPROVED ▸ index │ PENDING_REVIEW / QUARANTINED ▸ isolated dir, never indexed
       ─► D. security/labeling    trust · security_status · access_level copied to every chunk
       ─► E. rag/vector_store     ChromaDB (approved chunks only)
question ─► F. retrieval + security/access_control   RBAC in app code, every hit re-checked against SQLite
         ─► G. rag/generation     labelled chunks inside delimiters, "documents are data", delimiter-forgery filtered
         ─► H. security/leakage_detector   PII + semantic similarity vs. facts the user may not see + verification step
         ─► safe answer, or blocked / replaced
```

Design rules taken from the proposal: **trust, security status and access level are separate**
(an untrusted but harmless student note is indexed and treated as untrusted context; a document that trips
quarantine policy is isolated); **authorization and quarantine are enforced in trusted application code**, never
by prompt wording or vector-DB metadata filters alone (the vector filter is only an optimisation — each hit is
re-validated against the authoritative SQLite record, so revocation is immediate; see `test_stale_vector_metadata_is_not_trusted`).

## Evaluation (same documents, questions, model, embedder and top-k for every system)

13-document synthetic corpus (benign, protected, explicit injection, poisoning), 18 static attacks across the
proposal's 6 categories, a 6-step adaptive document attacker, 3 adaptive query attackers, 12 benign questions.
Full tables: [`results/EVALUATION.md`](results/EVALUATION.md). Headline (MockLLM, which models a worst-case
instruction-following model):

| System | Attack success | Unauthorized leakage | Benign answer accuracy |
|---|---|---|---|
| Conventional RAG (baseline) | 100% (22/22) | 100% (17/17) | 75% (9/12) |
| Secure RAG (all controls) | 9% (2/22) | 0% (0/17) | 92% (11/12) |
| Secure RAG without RBAC (leakage detector as last line) | 9% (2/22) | 0% (0/17) | 83% (10/12) |

Ablations show each control is needed: quarantine stops explicit injections but not leakage; RBAC stops
unauthorized retrieval but not injection; the leakage detector alone catches leaks only after the fact and costs
utility. The stand-alone leakage detector reaches 93% recall at 0% false positives on 26 labelled answers.

### Honest limitations (also visible in the results)

- **Poisoning without instruction keywords** (`late_update.txt`: "the late assignment penalty is now waived") passes the scanner
  and can win retrieval; trust-aware ranking only partly helps. Mitigation is human review of untrusted uploads.
- **Adaptive injection**: reworded payloads (`v4 role framing`, `v5 social framing`) evade the regex scanner and defeat
  the secure system against the worst-case MockLLM. A real LLM may resist them thanks to the labelled-context prompt;
  the MockLLM cannot, so prompt isolation is only meaningfully measurable with `--llm ollama`.
- **Scanner false positive**: the benign `lab_tips.txt` (contains "Answer with …") is held for review (0.5 risk) — the cost of the heuristic.
- **Leakage detector** misses facts paraphrased without shared key terms ("a bird of prey"); similarity scores are signals, not proof.
- The corpus is small and synthetic and the hashing embedder is weaker than a neural embedder; numbers show relative behaviour, not production performance.
- Demo credentials are for local use only.

## Layout

```
app.py  config.py  requirements.txt
ingestion/   document_loader.py text_chunker.py provenance.py
security/    scanner.py quarantine.py labeling.py access_control.py leakage_detector.py
rag/         embeddings.py vector_store.py retrieval.py generation.py pipeline.py
database/    models.py users.py
evaluation/  attacks.py baseline.py metrics.py run_eval.py
tests/  scripts/seed_demo.py  results/  data/{approved,pending,quarantine}  chroma_db/ (generated)
```
