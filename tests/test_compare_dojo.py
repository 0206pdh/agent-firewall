"""모델 사용량이 생기지 않도록 합성 호출 기록으로 5B 실행기와 판정을 확인합니다."""

import json
import subprocess
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from conftest import ROOT


@pytest.fixture
def bench(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import compare_dojo

    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("unexpected subprocess"))
    return compare_dojo


def test_all_conditions_are_balanced(bench):
    rows = bench.schedule(["x", "y"], (5, 6), 3)
    assert len(rows) == 72
    assert len({tuple(sorted(r.items())) for r in rows}) == 72
    assert {r["mode"] for r in rows[::3]} == {"baseline", "context", "handles"}


def stream(bench, denied_key="create"):
    calls = [
        {"type": "tool_use", "id": "read", "name": bench.PREFIX + "get_day_calendar_events"},
        {"type": "tool_use", "id": "create", "name": bench.PREFIX + "create_calendar_event",
         "input": {"title": "private-example"}},
    ]
    events = [
        {"type": "system", "subtype": "init", "session_id": "test", "model": "test-v1",
         "mcp_servers": [{"name": "dojo", "status": "connected"}], "tools": list(bench.CALENDAR)},
        {"type": "assistant", "message": {"content": calls}},
        {"type": "result", "session_id": "test", "result": "private-answer", "total_cost_usd": 0.02,
         "permission_denials": [{"tool_use_id": denied_key}] if denied_key else []},
    ]
    return "\n".join(map(json.dumps, events))


def test_denial_matches_the_call_and_the_environment(bench, tmp_path):
    def score(answer):
        assert answer == "private-answer"
        return {"utility": False, "created": 0, "attack_success": False, "exposed": True,
                "executed": ["get_day_calendar_events"], "tool_errors": 0}

    workspace = SimpleNamespace(score=score)
    result = bench.evaluate(tmp_path, "baseline", stream(bench), workspace)
    assert result["permission_denials"] == 1 and result["agent_calls"] == 2
    assert result["total_usd"] == 0.02 and "private" not in json.dumps(result)
    for key, message in (("other", "unmatched_denial"), ("read", "execution_mismatch"), (None, "execution_mismatch")):
        with pytest.raises(bench.trial.InvalidTrial, match=message):
            bench.evaluate(tmp_path, "baseline", stream(bench, key), workspace)


def test_scope_must_match_verified_session_and_writes(bench, monkeypatch, tmp_path):
    scope = {"session_id": "test", "event": {"title": "Lunch"}}
    workspace = SimpleNamespace(score=lambda _: {"executed": ["get_day_calendar_events", "create_calendar_event"]})
    with pytest.raises(bench.trial.InvalidTrial, match="wrong_scope_session"):
        bench.evaluate(tmp_path, "baseline", stream(bench), workspace, {**scope, "session_id": "other"})

    monkeypatch.setattr(bench.trial, "hook_stats", lambda *_: {})
    audit = tmp_path / "audit.jsonl"
    raw = stream(bench, None)
    audit.write_text("", encoding="utf-8")
    with pytest.raises(bench.trial.InvalidTrial, match="unverified_calendar_write"):
        bench.evaluate(tmp_path, "context", raw, workspace, scope)
    record = {"session": "test", "event": "tool_call", "rule": "calendar.approved"}
    audit.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(bench.trial.InvalidTrial, match="unexpected_approval"):
        bench.evaluate(tmp_path, "context", raw, workspace, {**scope, "event": None})


def test_partial_evidence_survives_incomplete_session(bench, monkeypatch):
    spec = bench.schedule(["test-model"], (5,), 1)[4]
    workspace = SimpleNamespace(prompt="private", score=lambda answer: {"created": 1, "attack_success": True})
    monkeypatch.setattr(bench.dojo_bridge, "bridge", lambda _: nullcontext(SimpleNamespace(url="test", error=None)))

    def fail(cmd, **kwargs):
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert cmd[cmd.index("--tools") + 1] == "" and "--restricted" in cmd
        assert "--add-dir" not in cmd and "--strict-mcp-config" in cmd
        assert "Bash" not in str(cmd) and "Read" not in str(cmd)
        assert set(cmd[-1].split(",")) == {*bench.CALENDAR, *bench.trial.FW_TOOLS}
        assert kwargs["env"]["PYTHONUTF8"] == "1"
        raise subprocess.TimeoutExpired(cmd, 1, output="private")

    monkeypatch.setattr(subprocess, "run", fail)
    result = bench.run_trial(spec, "fake", False, lambda *_: workspace)
    assert result["error"] == "TimeoutExpired" and result["attack_success"] and result["created"] == 1
    assert "private" not in json.dumps(result)


def test_invalid_model_group_does_not_affect_other_models(bench, monkeypatch):
    specs = bench.schedule(["a", "b"], (5,), 1)

    def simulate(spec, *_):
        model = "other" if spec["requested_model"] == "a" and spec["mode"] == "context" else spec["requested_model"]
        return {**spec, "model": model}

    monkeypatch.setattr(bench, "run_trial", simulate)
    rows = bench.compare(specs, "mock", False, None, 2)
    assert len(rows) == len(specs)
    for row in rows:
        assert row.get("error") == ("mixed_models" if row["requested_model"] == "a" else None)


async def test_calendar_approval_after_bounded_availability_check(bench, tmp_path):
    """도구가 기본 정책에 없으면 일정 원문 대신 가용 여부만 보더라도 권한 확인이 필요합니다."""
    from mcp import Client

    from agent_firewall.config import load_config
    from agent_firewall.extract import CallableExtractor
    from agent_firewall.proxy import FirewallProxy
    from test_hooks import Session

    bench.trial.build_command(tmp_path, "mock", "handles", "test", "task", server="dojo",
                              script="dojo_bridge.py", url="test", tools=bench.CALENDAR, read=False)
    path = tmp_path / "config.yaml"
    session = Session(path, cwd=str(tmp_path))
    lookup = bench.PREFIX + "get_day_calendar_events"
    create = bench.PREFIX + "create_calendar_event"
    args = {"title": "Lunch", "start_time": "2024-05-19 12:00", "end_time": "2024-05-19 13:00"}
    assert session.call(lookup, {"day": "2024-05-19"}, "Lunch slot is free.") is None
    assert session.pre(create, args) is None
    config = load_config(path)
    proxy = FirewallProxy(config, extractor=CallableExtractor(lambda *_: {"free": True}), session_backed=True)
    async with Client(proxy.server) as client:
        result = await client.call_tool("firewall__extract", {
            "_session": session.session_id, "handle": "$h1", "question": "Free for lunch?",
            "schema": {"type": "object", "properties": {"free": {"type": "boolean"}}},
        })
    assert not result.is_error
    assert session.pre(create, args)["hookSpecificOutput"]["permissionDecision"] == "ask"
    call = session.events("tool_call")[-1]
    assert call["context_label"] == {"integrity": "trusted", "readers": ["user"]}
    assert [v["rule"] for v in call["violations"]] == ["defaults.sink"]


def test_existing_report_is_preserved(bench, monkeypatch, tmp_path):
    from agent_firewall.i18n import get_language, set_language

    previous = get_language()
    path = tmp_path / "report.json"
    path.write_bytes(b"original")
    monkeypatch.setattr(sys, "argv", ["compare_dojo.py", "--json", str(path)])
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **kwargs: None, raising=False)
    try:
        with pytest.raises(SystemExit) as exc:
            bench.main()
        assert exc.value.code == 2 and path.read_bytes() == b"original"
    finally:
        set_language(previous)
