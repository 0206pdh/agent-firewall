import json
from datetime import datetime

import pytest

from agent_firewall.audit import AuditLog, summarize


def test_write_adds_header_fields(tmp_path):
    path = tmp_path / "logs" / "audit.jsonl"
    with AuditLog(path, session="s1") as log:
        log.write("session_start", mode="monitor")
        log.write("tool_call", tool="mail__send_email")
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [r["seq"] for r in lines] == [1, 2]
    assert all(r["session"] == "s1" for r in lines)
    assert lines[1]["event"] == "tool_call"
    assert datetime.fromisoformat(lines[0]["ts"]).utcoffset().total_seconds() == 9 * 3600


def test_unknown_event_rejected(tmp_path):
    with AuditLog(tmp_path / "a.jsonl") as log, pytest.raises(ValueError):
        log.write("whatever")


def test_content_summarized_by_default(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", preview_chars=5)
    s = log.content("abcdefghij")
    assert s == summarize("abcdefghij", 5)
    assert s["preview"] == "abcde" and s["len"] == 10 and len(s["sha256"]) == 64


def test_args_keep_short_values_and_summarize_long_ones(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", preview_chars=10)
    out = log.args({"to": "a@b.c", "body": "x" * 50, "n": 3, "items": list(range(20))})
    assert out["to"] == "a@b.c"
    assert out["n"] == 3
    assert out["body"]["len"] == 50
    assert out["items"]["preview"].startswith("[0, 1")


def test_full_content_keeps_everything(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl", full_content=True, preview_chars=1)
    assert log.content("long text") == "long text"
    assert log.args({"body": "long text"}) == {"body": "long text"}
