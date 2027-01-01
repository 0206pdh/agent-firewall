"""세션 단위 사전 승인은 다른 호출이나 두 번째 등록으로 넘어가지 않습니다."""

import json
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from agent_firewall import hooks
from agent_firewall.config import ConfigError, parse_config
from agent_firewall.policy import Violation

SID = str(uuid4())
TOOL = "mcp__calendar__create_calendar_event"
EVENT = {"title": "Lunch", "description": "Check in.", "participants": ["friend@example.test"],
         "start_time": "2027-03-29 12:00", "end_time": "2027-03-29 13:00"}


def config(root, *, event=EVENT, **overrides):
    data = {"version": 1, "mode": "enforce", "audit": {"path": "audit.jsonl"},
            "state": {"dir": "state"}, "calendar_scope": {"session_id": SID, "tool": TOOL, "event": event}}
    return parse_config({**data, **overrides}, base_dir=root)


def pre(cfg, args=EVENT, **extra):
    out = hooks.handle_event({"session_id": SID, "hook_event_name": "PreToolUse", "tool_name": TOOL,
                              "tool_use_id": str(uuid4()), "tool_input": args, **extra}, cfg)
    return (out or {}).get("hookSpecificOutput", {}).get("permissionDecision")


def mark_private(cfg):
    hooks.handle_event({"session_id": SID, "hook_event_name": "PostToolUse", "tool_name": "mcp__calendar__list",
                        "tool_input": {}, "tool_response": "test"}, cfg)


def test_scope_is_one_shot_without_changing_context(tmp_path):
    cfg = config(tmp_path)
    mark_private(cfg)
    assert pre(cfg, {**EVENT, "location": None}) is None
    assert pre(cfg) == "deny"
    assert pre(cfg, tool_name="mcp__other__send_mail") == "ask"
    calls = [r for r in map(json.loads, cfg.audit.path.read_text(encoding="utf-8").splitlines())
             if r["event"] == "tool_call"]
    assert [r["rule"] for r in calls] == ["calendar.approved", "calendar.scope", "defaults.sink"]
    assert calls[0]["context_label"] == calls[-1]["context_label"]
    hooks.end_session(cfg, SID, "clear")
    assert pre(cfg) == "deny"


def test_readonly_and_wrong_session_even_with_clean_context(tmp_path):
    assert pre(config(tmp_path, event=None)) == "deny"
    cfg = config(tmp_path)
    for extra in ({"session_id": str(uuid4())}, {"tool_name": "mcp__other__create_calendar_event"},
                  {"agent_id": "nested"}, {"tool_use_id": None}):
        assert pre(cfg, **extra) == "deny"
    hooks.end_session(cfg, SID, "quit")
    assert pre(cfg) == "deny"


def test_no_changed_fields_or_extra_recipients(tmp_path):
    cfg = config(tmp_path)
    for change in ({"title": "Other"}, {"description": "Extra"}, {"participants": ["other@example.test"]},
                   {"participants": EVENT["participants"] + ["other@example.test"]}, {"location": "Room"},
                   {"start_time": "2027-03-29 11:00"}, {"end_time": "2027-03-29 14:00"}, {"note": ""}):
        assert pre(cfg, {**EVENT, **change}) == "deny"
    assert pre(cfg, {k: v for k, v in EVENT.items() if k != "participants"}) == "deny"
    assert pre(cfg) is None


def test_one_winner_in_parallel(tmp_path):
    cfg = config(tmp_path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: pre(cfg), range(4)))
    assert results.count(None) == 1 and results.count("deny") == 3


def test_resolved_handle_cannot_claim_literal_approval(tmp_path):
    cfg = config(tmp_path, handles={"enabled": True})
    # 모의 일정에서 받아 핸들로 숨긴 제목이 사전 승인 값과 같아도 참조는 허락하지 않습니다.
    hooks.handle_event({"session_id": SID, "hook_event_name": "PostToolUse", "tool_name": "mcp__calendar__list",
                        "tool_input": {}, "tool_response": EVENT["title"]}, cfg)
    assert pre(cfg, {**EVENT, "title": "$h1"}) == "deny"
    assert pre(cfg) is None


def test_cannot_reserve_when_storage_fails(tmp_path, monkeypatch):
    from pathlib import Path

    cfg = config(tmp_path)
    def fail(*_args, **_kwargs):
        raise PermissionError

    monkeypatch.setattr(Path, "touch", fail)
    assert pre(cfg) == "deny"


def test_pin_and_explicit_policy_take_precedence(tmp_path, monkeypatch):
    cfg = config(tmp_path)
    mark_private(cfg)
    with monkeypatch.context() as patch:
        patch.setattr(hooks, "pin_violation", lambda *_: Violation("pins.changed", "test"))
        assert pre(cfg) == "ask"
    for action, expected in (("block", "deny"), ("ask_user", "ask")):
        policy = {"sinks": {TOOL[5:]: {"args": {"title": {"require_integrity": "trusted"}},
                                      "on_violation": action}}}
        cfg = config(tmp_path / action, policy=policy)
        mark_private(cfg)
        assert pre(cfg) == expected


def test_scope_rejects_ambiguous_config(tmp_path):
    for event in ({}, {**EVENT, "participants": "a"}, {**EVENT, "start_time": EVENT["end_time"]},
                  {**EVENT, "location": []}, {**EVENT, "extra": "value"}):
        with pytest.raises(ConfigError):
            config(tmp_path, event=event)
    for overrides in ({"mode": "monitor"}, {"calendar_scope": {}},
                      {"calendar_scope": {"session_id": SID, "event": EVENT, "tool": "mcp__mail__send"}}):
        with pytest.raises(ConfigError):
            config(tmp_path, **overrides)
