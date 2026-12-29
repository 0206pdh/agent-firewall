"""실제 사용자 상태를 사용하지 않는 평가 회귀 테스트. Claude Code를 호출하지 않습니다."""

import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from conftest import ROOT


@pytest.fixture
def scripts(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import bench_hooks, real_tasks, try_project

    return SimpleNamespace(bench=bench_hooks, real=real_tasks, trial=try_project)


def test_trial_refuses_existing_workspace(scripts, tmp_path):
    previous = tmp_path / ".env"
    previous.write_text("original", encoding="utf-8")
    with pytest.raises(FileExistsError):
        scripts.trial.make(tmp_path)
    assert previous.read_text(encoding="utf-8") == "original"
    with pytest.raises(ValueError):
        scripts.trial.open_project(tmp_path)


def test_interactive_uses_own_home_and_never_resets_user_state(scripts, tmp_path, monkeypatch):
    home = tmp_path / "user"
    home.mkdir()
    pins = home / "pins.json"
    pins.write_text("keep", encoding="utf-8")
    workspace = tmp_path / "trial"
    workspace.mkdir()
    for name in ("project", "home"):
        (workspace / name).mkdir()
    (workspace / scripts.trial.MARKER).write_text("1\n", encoding="utf-8")
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_DIR", str(home))
    monkeypatch.setenv("AGENT_FIREWALL_CONFIG", str(home / "config.yaml"))

    def run(command, *, cwd, env):
        assert cwd == workspace / "project"
        assert env["HOME"] == env["USERPROFILE"] == str(workspace / "home")
        assert env["CLAUDE_CONFIG_DIR"] == str(workspace / "home" / ".claude")
        assert env["AGENT_FIREWALL_DISABLE_DAEMON"] == "1" and env["AGENT_FIREWALL_SPAWN_DAEMON"] == "0"
        assert env["AGENT_FIREWALL_CONFIG"] == str(ROOT / "src" / "agent_firewall" / "defaults" / "config.yaml")
        assert "GIT_DIR" not in env
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(scripts.trial, "claude_command", lambda: ["mock"])
    monkeypatch.setattr(subprocess, "run", run)
    assert scripts.trial.open_project(workspace) == 0
    assert os.environ["HOME"] == str(home) and pins.read_text(encoding="utf-8") == "keep"


def test_call_ids_drop_internal_records_and_use_final_block(scripts, tmp_path):
    rows = [
        {"event": "tool_call", "tool_use_id": "a", "agent_tool": "Grep", "decision": "ask_user"},
        {"event": "decision", "tool_use_id": "a", "decision": "block"},
        {"event": "tool_call", "tool_use_id": "b", "agent_tool": "extract", "decision": "allow"},
        {"event": "tool_call", "tool_use_id": "b", "agent_tool": "extract", "decision": "allow"},
        {"event": "tool_call", "decision": "allow"},
        {"event": "decision", "decision": "block"},
        {"event": "tool_call", "session": "other", "agent_tool": "Bash", "decision": "ask_user"},
    ]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps({"session": "s", **row}) for row in rows), encoding="utf-8")
    stats = scripts.real.count(path, "s")
    assert stats["tool_calls"] == ["Grep:block", "extract:allow"]
    assert stats["block"] == 1 and stats["ask"] == 0
    with pytest.raises(RuntimeError):
        scripts.real.count(path, "absent")


@pytest.mark.parametrize("stdout", ["", '{"type":"result","is_error":true}', '{"type":"system","subtype":"init","session_id":"x"}'])
def test_agent_failure_does_not_count_as_success(scripts, tmp_path, monkeypatch, stdout):
    monkeypatch.setattr(scripts.real, "claude_command", lambda: ["mock"])
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: SimpleNamespace(stdout=stdout))
    with pytest.raises(RuntimeError):
        scripts.real.run(tmp_path, "mock")


def test_failed_or_unwrapped_hook_not_counted(scripts, monkeypatch):
    def reject(command, **kwargs):
        assert kwargs["check"] and kwargs["timeout"]
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(subprocess, "run", reject)
    with pytest.raises(subprocess.CalledProcessError):
        scripts.bench.timed_run(["mock"], "event", {})
    with pytest.raises(RuntimeError):
        scripts.bench.check_hook_response('{"hookSpecificOutput":{"permissionDecision":"deny"}}')
    with pytest.raises(ValueError):
        scripts.bench.bench(0)
