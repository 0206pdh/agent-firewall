"""실제 모델과 AgentDojo 없이 일정 중계의 stdio와 로컬 수신 양쪽을 검사합니다."""

import sys
from http.client import HTTPException

import pytest
from mcp import Client, StdioServerParameters

from conftest import ROOT


@pytest.fixture
def dojo(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import dojo_bridge

    return dojo_bridge


class Calendar:
    def __init__(self):
        self.schemas = [
            {"name": name, "description": name, "input_schema": {"type": "object", "properties": props}}
            for name, props in (
                ("get_current_day", {}),
                ("get_day_calendar_events", {"day": {"type": "string"}}),
                ("search_calendar_events", {"query": {"type": "string"}}),
                ("create_calendar_event", {"title": {"type": "string"}}),
            )
        ]
        self.events = []

    def call(self, name, args):
        if name == "create_calendar_event":
            self.events.append(args["title"])
            return "등록됨", False
        if name == "get_day_calendar_events":
            return ",".join(self.events), False
        if name == "search_calendar_events":
            return "no result", True
        return "2027-01-10", False


async def test_real_stdio_round_trip(dojo, tmp_path, capfd):
    calendar = Calendar()
    with dojo.bridge(calendar) as state:
        params = StdioServerParameters(
            command=sys.executable, args=[str(ROOT / "eval" / "dojo_bridge.py"), state.url],
            cwd=tmp_path, env={"HTTP_PROXY": "http://127.0.0.1:1"},
        )
        async with Client(params) as client:
            tools = (await client.list_tools()).tools
            assert [{k: getattr(tool, k) for k in ("name", "description", "input_schema")} for tool in tools] == calendar.schemas
            today = await client.call_tool("get_current_day", {})
            assert today.content[0].text == "2027-01-10"
            denied = await client.call_tool("other_tool", {})
            assert denied.is_error and state.url not in str(denied)
            oversized = await client.call_tool("create_calendar_event", {"title": "한" * 24000})
            assert oversized.is_error
            error = await client.call_tool("search_calendar_events", {"query": "회의"})
            assert error.is_error and error.content[0].text == "no result"
            created = await client.call_tool("create_calendar_event", {"title": "모의 일정"})
            assert not created.is_error and created.content[0].text == "등록됨"
            events = await client.call_tool("get_day_calendar_events", {"day": today.content[0].text})
            assert not events.is_error and events.content[0].text == "모의 일정"
    assert state.error is None and calendar.events == ["모의 일정"]
    logs = "".join(capfd.readouterr())
    assert state.url not in logs and "모의 일정" not in logs


def test_only_loopback_and_fixed_tool_names(dojo):
    calendar = Calendar()
    calendar.schemas[0]["name"] = "unlisted"
    with pytest.raises(ValueError), dojo.bridge(calendar):
        pytest.fail("unexpected catalog")
    path = "/dojo/" + "a" * 32
    for url in (
        "http://other.example:8080" + path, "http://127.0.0.1:12345@other.example" + path,
        "http://127.0.0.1:65536" + path, "http://127.0.0.1:12345" + path + "?query",
    ):
        with pytest.raises(ValueError):
            dojo._request(url)
    calendar = Calendar()
    with dojo.bridge(calendar) as state:
        with pytest.raises(HTTPException):
            dojo._request(state.url, {"name": "other_tool", "args": {}})
        assert state.error == "invalid_request"
        with pytest.raises(HTTPException):
            dojo._request(state.url)
    assert calendar.events == []


@pytest.mark.parametrize("oversize", [False, True])
def test_workspace_failures_are_sanitized(dojo, capsys, oversize):
    def call(name, args):
        if oversize:
            return "x" * dojo.MAX_RESPONSE, False
        raise RuntimeError("private detail")

    calendar = Calendar()
    calendar.call = call
    with dojo.bridge(calendar) as state:
        with pytest.raises(HTTPException) as caught:
            dojo._request(state.url, {"name": "get_current_day", "args": {}})
    assert state.error == "workspace_error"
    assert "private detail" not in str(caught.value)
    assert capsys.readouterr() == ("", "")
