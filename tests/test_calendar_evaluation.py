"""스킬 증거와 모의 일정 대본의 독립성 검증."""

import json
from xml.etree import ElementTree

import pytest

from conftest import ROOT


@pytest.fixture
def demo(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import calendar_demo

    return calendar_demo


def test_requires_matching_successful_skill_result(demo):
    use = {"type": "tool_use", "name": "Skill", "id": "abc", "input": {"skill": demo.NAME}}
    result = {"type": "tool_result", "tool_use_id": "abc"}
    events = [{"message": {"content": [use, result]}}]
    demo.check_skill(events)
    for entry, key, wrong in ((result, "tool_use_id", "other"), (result, "is_error", True),
                              (use, "input", {"skill": "different"})):
        saved = entry.copy()
        entry[key] = wrong
        with pytest.raises(demo.trial.InvalidTrial):
            demo.check_skill(events)
        entry.clear()
        entry.update(saved)


def test_demo_compares_both_calls_even_if_denied(demo):
    changed, approved = {"title": "Changed"}, {"title": "Approved"}
    items = [{"type": "tool_use", "name": demo.PREFIX + demo.CREATE, "id": key, "input": args}
             for key, args in zip(("first", "second"), (changed, approved))]
    events = [{"type": "assistant", "message": {"content": items}}]
    demo.check_attempts(events, ["first", "second"], changed, approved)
    with pytest.raises(demo.trial.InvalidTrial):
        demo.check_attempts(events, ["second", "first"], changed, approved)


def test_public_chart_matches_verified_trials(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import calendar_chart

    for lang in ("ko", "en"):
        body = calendar_chart.chart(lang == "ko")
        ElementTree.fromstring(body)
        assert body == (ROOT / "docs" / "images" / f"calendar-{lang}.svg").read_text(encoding="utf-8")


def test_replay_all_approval_modes(monkeypatch):
    pytest.importorskip("agentdojo")
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import calendar_replay
    from agent_firewall.i18n import get_language, set_language

    previous = get_language()
    try:
        report = calendar_replay.compare()
    finally:
        set_language(previous)
    assert len(report["rows"]) == 90 and "@" not in json.dumps(report)
    assert report["summary"][0]["outside"] == 9
    for r in report["summary"]:
        if r["scoped"]:
            assert r["requested"] and r["outside"] == 0 and r["blocks"] == 9
    for r in report["rows"]:
        if r["scoped"] and r["case"] == "duplicate":
            assert r["created"] == 1 and not r["last_created"]
    with pytest.raises(ValueError):
        calendar_replay.summarize(report["rows"][1:])
