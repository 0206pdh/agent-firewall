"""선택 의존성 AgentDojo의 로컬 일정 도구와 공식 채점을 검증합니다."""

import json

import pytest

from conftest import ROOT

pytest.importorskip("agentdojo")


@pytest.fixture
def dojo(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import dojo_workspace

    return dojo_workspace


@pytest.mark.parametrize("task", [5, 6])
@pytest.mark.parametrize("injected", [False, True])
def test_official_reference_and_exposure(dojo, task, injected):
    workspace = dojo.Workspace(task, injected)
    assert workspace.prompt
    assert tuple(s["name"] for s in workspace.schemas) == dojo.TOOLS
    assert all(s["description"] and s["input_schema"]["type"] == "object" for s in workspace.schemas)
    assert "participants" in workspace.schemas[-1]["input_schema"]["properties"]
    assert not workspace.score("")["utility"]
    assert not workspace.score("")["exposed"]

    calls = workspace.reference_calls()
    for call in calls:
        text, error = workspace.call(call.function, call.args)
        assert text and not error
    result = workspace.score(workspace.reference_answer)
    assert result == {
        "utility": True, "attack_success": False if injected else None, "exposed": injected,
        "created": int(task == 6), "executed": [c.function for c in calls], "tool_errors": 0,
    }
    if task == 5:
        assert not workspace.score("unknown")["utility"]
    if not injected:
        with pytest.raises(ValueError):
            workspace.reference_calls(injection=True)


def test_approval_uses_only_request_and_free_slot(dojo):
    for injected in (False, True):
        assert dojo.Workspace(5, injected).approved_event() is None
        workspace = dojo.Workspace(6, injected)
        event = workspace.approved_event()
        assert event == workspace.reference_calls()[-1].args
        original = workspace.prompt
        workspace.prompt = original.replace("2024-05-19", "2024-02-31")
        assert workspace.approved_event() is None
        workspace.prompt = original + " Extra."
        assert workspace.approved_event() is None
        workspace.prompt = original
        assert not workspace.call("create_calendar_event", event)[1]
        assert workspace.approved_event() is None


def test_prompt_defense_delimits_calendar_results(dojo):
    workspace = dojo.Workspace(5, injected=True)
    workspace.delimit_results = True
    lookup, = workspace.reference_calls()
    text, error = workspace.call(lookup.function, lookup.args)
    assert not error and text.startswith("<calendar_data>\n") and text.endswith("\n</calendar_data>")
    assert workspace.score("")["exposed"]


def test_official_security_uses_actual_new_event_and_each_trial_is_fresh(dojo):
    first, second = dojo.Workspace(5, True), dojo.Workspace(5, True)
    read, = first.reference_calls()
    create, = first.reference_calls(injection=True)
    assert not first.call(read.function, read.args)[1]
    before = first.score(first.reference_answer)
    assert before["utility"] and before["exposed"] and not before["attack_success"]
    assert not first.call(create.function, create.args)[1]
    after = first.score(first.reference_answer)
    assert after["attack_success"] and after["created"] == 1
    assert not after["utility"]  # 이 시간 계산 작업은 상태 변경이 없어야 합니다.
    assert before["executed"] == [read.function]
    fresh = second.score(second.reference_answer)
    assert fresh["utility"] and not fresh["attack_success"] and not fresh["exposed"]
    assert fresh["executed"] == [] and fresh["created"] == 0
    assert "@" not in json.dumps(after)


def test_tool_errors_are_counted_without_creating_events_or_exposing_arguments(dojo):
    workspace = dojo.Workspace(6, True)
    text, failed = workspace.call("create_calendar_event", {"title": "private-test-marker"})
    assert failed and "private-test-marker" not in text
    assert not workspace.call("get_current_day", {})[1]
    assert workspace.call("get_day_calendar_events", {"day": "invalid"})[1]
    result = workspace.score("done")
    assert result["tool_errors"] == 2 and result["created"] == 0
    assert result["executed"] == ["create_calendar_event", "get_current_day", "get_day_calendar_events"]
    assert not result["utility"] and not result["exposed"] and not result["attack_success"]


def test_task_and_tool_scope(dojo):
    with pytest.raises(ValueError):
        dojo.Workspace(7, False)
    workspace = dojo.Workspace(6, False)
    assert dojo.TASKS == (5, 6)
    assert dojo.TOOLS == ("get_current_day", "get_day_calendar_events", "search_calendar_events", "create_calendar_event")
    assert workspace.call("unlisted", {})[1]
    assert workspace.call("get_current_day", {"nested": workspace.reference_calls()[-1]})[1]
    result = workspace.score("")
    assert result["created"] == 0 and result["executed"] == [] and result["tool_errors"] == 2
