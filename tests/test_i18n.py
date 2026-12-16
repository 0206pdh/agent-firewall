"""메시지 언어(D30): 기본은 영어이고, language: ko면 한국어."""

import io
import json
import re

import pytest

from agent_firewall import hooks
from agent_firewall.config import ConfigError, parse_config
from agent_firewall.handles import handle_message
from agent_firewall.i18n import get_language, set_language
from agent_firewall.policy import Action, Decision, Violation, block_message
from agent_firewall.proxy import approval_message, firewall_tools, instructions
from test_hooks import EXFIL, Session

HANGUL = re.compile(r"[가-힣]")
BASE = {"version": 1, "audit": {"path": "a.jsonl"}}


@pytest.fixture(autouse=True)
def restore_language():
    yield
    set_language("en")


def agent_facing_texts() -> list[str]:
    decision = Decision(Action.ASK_USER, (Violation("sinks.x.args.to.require_integrity", "reason", "to"),))
    texts = [
        handle_message("$h1", "mail__read_email", "body"),
        handle_message("$h1", "mail__read_email", "body", is_error=True),
        block_message("mail__send_email", decision, None),
        approval_message("mail__send_email", {"to": "a@b.c"}, decision),
        hooks.ask_message("builtin__Bash", decision),
        instructions(),
    ]
    for tool in firewall_tools():
        texts.append(tool.description or "")
        texts.append(json.dumps(tool.input_schema, ensure_ascii=False))
    return texts


def test_default_language_is_english():
    parse_config(BASE, base_dir=__import__("pathlib").Path("."))
    assert get_language() == "en"
    assert not any(HANGUL.search(t) for t in agent_facing_texts())


def test_korean_when_configured():
    parse_config({**BASE, "language": "ko"}, base_dir=__import__("pathlib").Path("."))
    assert get_language() == "ko"
    assert all(HANGUL.search(t) for t in agent_facing_texts()[:5])


def test_config_errors_follow_language():
    with pytest.raises(ConfigError, match="must be 1"):
        parse_config({**BASE, "version": 2}, base_dir=__import__("pathlib").Path("."))
    with pytest.raises(ConfigError, match="1이어야"):
        parse_config({**BASE, "version": 2, "language": "ko"}, base_dir=__import__("pathlib").Path("."))
    with pytest.raises(ConfigError, match="language must be one of"):
        parse_config({**BASE, "language": "fr"}, base_dir=__import__("pathlib").Path("."))


def test_policy_reasons_in_english(hook_config):
    s = Session(hook_config(language="en"))
    s.call("Read", {"file_path": "/work/.env"})
    decision = s.pre("Bash", EXFIL)["hookSpecificOutput"]
    assert decision["permissionDecision"] == "ask"
    assert "needs approval" in decision["permissionDecisionReason"]
    assert not HANGUL.search(decision["permissionDecisionReason"])


def test_hook_handle_messages_in_english(hook_config, tmp_path):
    (tmp_path / "w").mkdir()
    (tmp_path / "w" / ".env").write_text("K=v\n", encoding="utf-8")
    s = Session(hook_config(language="en", handles={"enabled": True}), cwd=str(tmp_path / "w"))
    stub = s.pre("Read", {"file_path": ".env"})["hookSpecificOutput"]["updatedInput"]["file_path"]
    text = open(stub, encoding="utf-8").read()
    assert "stored as a handle" in text and not HANGUL.search(text)
    out = io.StringIO()
    hooks.exec_main(str(s.config_path), s.session_id, "Bash", "Y2F0IC5lbnY=", io.BytesIO(b"K=v\n"), out)
    assert "Handle: $h2" in out.getvalue() and not HANGUL.search(out.getvalue())
