"""모델을 호출하지 않고 부모 세션의 기한과 추출 프로세스 정리를 확인합니다."""

import asyncio

import pytest

from agent_firewall.extract import ClaudeCodeExtractor, ExtractionError
from conftest import ROOT

SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}}


@pytest.fixture
def metered(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import metered_tools

    return metered_tools


async def test_all_extractions_share_parent_deadline(metered, tmp_path, monkeypatch):
    from eval import claude_trial

    monkeypatch.setenv(metered.DEADLINE_ENV, "9999")
    monkeypatch.setattr(claude_trial, "monotonic", lambda: 100)
    env = claude_trial.environment(tmp_path, use_login=False)
    deadline = float(env[metered.DEADLINE_ENV])
    assert 100 < deadline < 100 + claude_trial.TRIAL_TIMEOUT
    monkeypatch.setenv(metered.DEADLINE_ENV, str(deadline))
    now = deadline - 12
    monkeypatch.setattr(metered, "monotonic", lambda: now)
    limits, costs = [], []

    async def invoke(self, args, prompt):
        limits.append(self.timeout)
        return {"structured_output": {"ok": True}, "total_cost_usd": 0.01}, 0

    monkeypatch.setattr(ClaudeCodeExtractor, "_invoke", invoke)
    extractor = metered.TrialExtractor("test", command=["mock"], on_cost=costs.append)
    for now in (deadline - 8, deadline - 2):
        assert await extractor.extract("doc", "q", SCHEMA) == {"ok": True}
    now = deadline
    with pytest.raises(ExtractionError):
        await extractor.extract("doc", "q", SCHEMA)
    assert limits == [8, 2] and costs == [0.01, 0.01]


async def test_extractor_kills_and_waits_for_slow_child(metered, monkeypatch):
    monkeypatch.setenv(metered.DEADLINE_ENV, "100.05")
    monkeypatch.setattr(metered, "monotonic", lambda: 100)
    events, costs = [], []

    class Child:
        async def communicate(self, data):
            await asyncio.sleep(2)
            pytest.fail("deadline missed")

        def kill(self):
            events.append("kill")

        async def wait(self):
            events.append("wait")

    async def start(*args, **kwargs):
        return Child()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", start)
    extractor = metered.TrialExtractor("test", command=["mock"], on_cost=costs.append)
    with pytest.raises(ExtractionError):
        await extractor.extract("doc", "q", SCHEMA)
    assert events == ["kill", "wait"] and costs == [None]
