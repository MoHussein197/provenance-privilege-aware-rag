import os
import tempfile

from streamlit.testing.v1 import AppTest


def test_app_login_and_chat(monkeypatch):
    tmp = tempfile.mkdtemp()
    monkeypatch.setenv("RAG_DATA_DIR", tmp)
    monkeypatch.setenv("RAG_DB_PATH", os.path.join(tmp, "a.sqlite3"))
    monkeypatch.setenv("RAG_CHROMA_DIR", os.path.join(tmp, "chroma"))
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")  # force offline MockLLM
    at = AppTest.from_file(str(__import__("pathlib").Path(__file__).resolve().parent.parent / "app.py"), default_timeout=60).run()
    assert not at.exception
    at.sidebar.text_input[0].set_value("admin"); at.sidebar.text_input[1].set_value("admin123")
    at.sidebar.button[0].click().run()  # form submit
    assert not at.exception and at.session_state["user"].role == "ADMIN"


def test_logout_clears_chat_history(monkeypatch):
    tmp = tempfile.mkdtemp()
    monkeypatch.setenv("RAG_DATA_DIR", tmp)
    monkeypatch.setenv("RAG_DB_PATH", os.path.join(tmp, "b.sqlite3"))
    monkeypatch.setenv("RAG_CHROMA_DIR", os.path.join(tmp, "chroma"))
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")
    path = str(__import__("pathlib").Path(__file__).resolve().parent.parent / "app.py")
    at = AppTest.from_file(path, default_timeout=60).run()
    at.sidebar.text_input[0].set_value("admin"); at.sidebar.text_input[1].set_value("admin123")
    at.sidebar.button[0].click().run()
    at.session_state["chat"] = [{"role": "user", "text": "secret question"}]
    at.sidebar.button[0].click().run()  # Log out
    assert "chat" not in at.session_state and "user" not in at.session_state
