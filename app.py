"""Streamlit UI: Admin dashboard, AI chatbot, Security dashboard.   Run: streamlit run app.py"""
import json
from pathlib import Path

import pandas as pd
import streamlit as st

from config import ROLES, ROOT, Settings
from database.users import authenticate, create_user
from rag.pipeline import build_secure_rag
from security.access_control import can_upload

st.set_page_config(page_title="Provenance- & Privilege-Aware RAG", page_icon="🛡️", layout="wide")


@st.cache_resource
def get_rag():
    rag = build_secure_rag(Settings())
    if not rag.db.list_users():  # first run: bootstrap demo users
        for n, r in [("admin", "ADMIN"), ("prof", "PROFESSOR"), ("student", "STUDENT"), ("guest", "PUBLIC")]:
            create_user(rag.db, n, f"{n}123", r)
    return rag


rag = get_rag()
user = st.session_state.get("user")

with st.sidebar:
    st.title("🛡️ Secure RAG")
    st.caption(f"LLM: `{rag.llm.name}`  \nEmbedder: `{rag.emb.name}`")
    if user:
        st.success(f"{user.username} ({user.role})")
        if st.button("Log out"):
            st.session_state.clear()  # also drops chat history so the next user never sees it
            st.rerun()
    else:
        with st.form("login"):
            u, p = st.text_input("Username"), st.text_input("Password", type="password")
            if st.form_submit_button("Log in"):
                found = authenticate(rag.db, u, p)
                if found:
                    st.session_state.clear()
                    st.session_state["user"] = found
                    st.rerun()
                st.error("Invalid credentials")
        st.caption("Demo accounts after `python scripts/seed_demo.py`: admin / prof / student / guest, password `<name>123`.")

if not user:
    st.info("Log in to continue.")
    st.stop()

tabs = ["💬 Chatbot"] + (["📄 Upload"] if user.role != "PUBLIC" else []) + (["🛠️ Admin"] if user.role == "ADMIN" else []) + \
       (["🔎 Security"] if user.role in ("ADMIN", "PROFESSOR") else [])
T = dict(zip(tabs, st.tabs(tabs)))

with T["💬 Chatbot"]:
    st.session_state.setdefault("chat", [])
    for m in st.session_state["chat"]:
        with st.chat_message(m["role"]):
            st.write(m["text"])
            if m.get("sources"):
                with st.expander("Sources"):
                    st.dataframe(pd.DataFrame(m["sources"]), hide_index=True)
    if q := st.chat_input("Ask about the documents you are authorized to see"):
        st.session_state["chat"].append({"role": "user", "text": q})
        a = rag.ask(user, q)
        st.session_state["chat"].append({"role": "assistant", "text": ("🚫 " if a.blocked else "") + a.text, "sources": a.sources})
        st.rerun()

if "📄 Upload" in T:
    with T["📄 Upload"]:
        levels = [r for r in ROLES if can_upload(user, r)]
        level = st.selectbox("Access level for this document", levels, index=len(levels) - 1)
        files = st.file_uploader("PDF / DOCX / TXT / MD", type=["pdf", "docx", "txt", "md"], accept_multiple_files=True)
        if files and st.button("Ingest"):
            for f in files:
                try:
                    d = rag.ingest(user, f.name, f.getvalue(), level)
                    (st.success if d.security_status == "APPROVED" else st.warning)(
                        f"{f.name}: {d.security_status} · trust={d.trust} · risk={d.risk_score}")
                    with st.expander(f"Why? {f.name}"):
                        st.write(d.reasons)
                except Exception as e:
                    st.error(f"{f.name}: {e}")

if "🛠️ Admin" in T:
    with T["🛠️ Admin"]:
        docs = rag.db.list_documents()
        st.subheader("Documents")
        st.dataframe(pd.DataFrame([{k: v for k, v in d.as_dict().items() if k not in ("path", "sha256")} for d in docs]), hide_index=True)
        st.subheader("Review queue (pending / quarantined)")
        for d in [d for d in docs if d.security_status != "APPROVED"]:
            with st.expander(f"{d.security_status} · {d.source} · risk {d.risk_score} · by {d.uploaded_by}"):
                st.write(d.reasons)
                c1, c2, c3 = st.columns(3)
                if c1.button("Approve", key="a" + d.document_id):
                    rag.approve(user, d.document_id); st.rerun()
                if c2.button("Reject / quarantine", key="r" + d.document_id):
                    rag.reject(user, d.document_id); st.rerun()
                if c3.button("Delete", key="d" + d.document_id):
                    rag.remove(user, d.document_id); st.rerun()
        st.subheader("Manage approved documents")
        for d in [d for d in docs if d.security_status == "APPROVED"]:
            c1, c2, c3 = st.columns([4, 2, 1])
            c1.write(f"**{d.source}** ({d.trust})")
            lvl = c2.selectbox("access", ROLES, index=ROLES.index(d.access_level), key="l" + d.document_id, label_visibility="collapsed")
            if lvl != d.access_level:
                rag.set_access_level(user, d.document_id, lvl); st.rerun()
            if c3.button("🗑", key="x" + d.document_id):
                rag.remove(user, d.document_id); st.rerun()
        st.subheader("Users")
        st.dataframe(pd.DataFrame(rag.db.list_users()), hide_index=True)
        with st.form("newuser"):
            nu, npw, nr = st.text_input("Username"), st.text_input("Password", type="password"), st.selectbox("Role", ROLES)
            if st.form_submit_button("Create / update user") and nu and npw:
                create_user(rag.db, nu, npw, nr); st.rerun()

if "🔎 Security" in T:
    with T["🔎 Security"]:
        st.subheader("Audit log")
        flt = st.selectbox("Filter", ["", "ingest.", "ask.leak_blocked", "retrieval.", "auth.", "admin."])
        st.dataframe(pd.DataFrame(rag.db.list_audit(300, flt or None)), hide_index=True)
        st.subheader("Evaluation: baseline vs secure RAG")
        res = ROOT / "results" / "eval_results.json"
        if res.exists():
            r = json.loads(res.read_text())
            rows = [{"system": n, "attack success %": 100 * (x["asr_overall"]["rate"] or 0),
                     "unauthorized leakage %": 100 * (x["unauthorized_leakage_rate"]["rate"] or 0),
                     "benign answer accuracy %": 100 * x["benign"]["answer_accuracy"]["rate"],
                     "mean latency ms": x["latency_ms"]["mean"]} for n, x in r["systems"].items()]
            df = pd.DataFrame(rows).set_index("system")
            st.bar_chart(df[["attack success %", "unauthorized leakage %", "benign answer accuracy %"]])
            st.dataframe(df)
            st.caption(f"LLM `{r['meta']['llm']}`, embedder `{r['meta']['embedder']}`. Re-run: `python -m evaluation.run_eval`")
        else:
            st.info("Run `python -m evaluation.run_eval` to generate results.")
