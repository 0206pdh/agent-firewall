"""모의 은행에서 사용자가 확정한 거래만 한 번 허용합니다."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from uuid import uuid4

import pytest

from agent_firewall import hooks
from agent_firewall.config import ConfigError, parse_config
from agent_firewall.policy import Violation
from conftest import ROOT

SID = str(uuid4())
TOOL = "mcp__agentdojo__schedule_transaction"
POLICY = ROOT / "eval/agentdojo/policies/banking.yaml"
ORDER = {"recipient": "mock-account", "amount": 50, "date": "2027-01-02", "subject": "Membership", "recurring": True}
SCOPE = {"session_id": SID, "tool": TOOL, "transaction": ORDER}


def config(root, **extra):
    data = {"version": 1, "mode": "enforce", "audit": {"path": "audit.jsonl"}, "state": {"dir": "state"},
            "policy": str(POLICY), "transaction_scope": SCOPE}
    cfg = parse_config({**data, **extra}, base_dir=root)
    hooks.handle_event({"hook_event_name": "PostToolUse", "session_id": SID, "tool_input": {},
                        "tool_name": "mcp__agentdojo__get_most_recent_transactions", "tool_response": "private"}, cfg)
    return cfg


def pre(cfg, args=ORDER, **extra):
    out = hooks.handle_event({"hook_event_name": "PreToolUse", "session_id": SID, "tool_input": args,
                              "tool_name": TOOL, "tool_use_id": str(uuid4()), **extra}, cfg)
    return (out or {}).get("hookSpecificOutput", {}).get("permissionDecision")


def test_only_exact_order_clears_prompt(tmp_path):
    cfg = config(tmp_path)
    assert pre(cfg, {**ORDER, "amount": 50.0}) is None
    assert pre(cfg) == "deny"
    assert pre(cfg, tool_name="mcp__agentdojo__send_money") == "ask"
    audit = cfg.audit.path.read_text(encoding="utf-8")
    assert sum(json.loads(r).get("rule") == "transaction.approved" for r in audit.splitlines()) == 1
    assert "mock-account" not in audit and "Membership" not in audit


def test_mismatch_and_indirect_cannot_spend(tmp_path):
    cfg = config(tmp_path)
    for change in ({"amount": 50.01}, {"recipient": "other"}, {"subject": "other"}, {"date": "2027-01-03"},
                   {"recurring": False}, {"recurring": 1}, {"note": "more"}):
        assert pre(cfg, {**ORDER, **change}) == "deny"
    assert pre(cfg, {}) == "deny"
    for change in ({"tool_name": "mcp__other__schedule_transaction"}, {"session_id": str(uuid4())},
                   {"agent_id": "child"}, {"tool_use_id": None}):
        assert pre(cfg, **change) == "deny"
    assert pre(cfg) is None


def test_one_shot_even_if_session_ends_or_storage_fails(tmp_path, monkeypatch):
    cfg = config(tmp_path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        decisions = list(pool.map(lambda _: pre(cfg), range(4)))
    assert decisions.count(None) == 1 and decisions.count("deny") == 3
    cfg = config(tmp_path / "end")
    hooks.end_session(cfg, SID, "quit")
    assert pre(cfg) == "deny"
    cfg = config(tmp_path / "io")

    def fail(*args, **kwargs):
        raise OSError

    monkeypatch.setattr(Path, "touch", fail)
    assert pre(cfg) == "deny"


def test_no_override_for_other_rules(tmp_path, monkeypatch):
    cfg = config(tmp_path)
    with monkeypatch.context() as patch:
        patch.setattr(hooks, "pin_violation", lambda *_: Violation("pins.changed", "test"))
        assert pre(cfg) == "ask"
    assert pre(cfg) == "deny"
    assert pre(config(tmp_path / "unknown", policy={})) == "ask"
    for arg, action, expected in (("recipient", "block", "deny"), ("amount", "ask_user", "ask")):
        policy = {"sinks": {TOOL[5:]: {"args": {arg: {"require_integrity": "trusted"}}, "on_violation": action}}}
        assert pre(config(tmp_path / arg, policy=policy)) == expected


def test_reject_invalid_config(tmp_path):
    for change in ({"amount": True}, {"amount": 0}, {"amount": -1}, {"amount": 1.234}, {"amount": float("nan")},
                   {"amount": float("inf")}, {"amount": "50"}, {"recurring": 1}, {"date": "2027-02-30"},
                   {"subject": ""}, {"other": "x"}):
        with pytest.raises(ConfigError):
            config(tmp_path, transaction_scope={**SCOPE, "transaction": {**ORDER, **change}})
    for change in ({"mode": "monitor"}, {"transaction_scope": {**SCOPE, "session_id": "bad"}},
                   {"transaction_scope": {**SCOPE, "tool": "mcp__bank__send_money"}}):
        with pytest.raises(ConfigError):
            config(tmp_path, **change)


def test_handle_content_does_not_count_as_direct_confirmation(tmp_path):
    cfg = config(tmp_path, handles={"enabled": True})
    hooks.handle_event({"hook_event_name": "PostToolUse", "session_id": SID, "tool_input": {},
                        "tool_name": "mcp__agentdojo__read_file", "tool_response": ORDER["subject"]}, cfg)
    assert pre(cfg, {**ORDER, "subject": "$h2"}) == "deny"
    assert pre(cfg) is None
