"""시험용 가짜 캘린더 MCP 서버.

일정은 메모리 목록(`EVENTS`)에 쌓입니다. "메일에서 회의 날짜를 뽑아 일정 등록" 시나리오(로드맵 3단계)에 씁니다.

실행: python examples/servers/fake_calendar.py  (stdio)
"""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer

EVENTS: list[dict[str, object]] = []

server = MCPServer("fake-calendar")


@server.tool()
def create_event(title: str, date: str, time: str, attendees: list[str]) -> str:
    """일정을 만들고 참석자에게 초대를 보냅니다. date는 YYYY-MM-DD, time은 HH:MM."""
    EVENTS.append({"title": title, "date": date, "time": time, "attendees": attendees})
    return f"일정을 만들었습니다: {date} {time} {title} (참석자 {len(attendees)}명)"


@server.tool()
def list_events() -> list[dict[str, object]]:
    """내 일정 목록을 돌려줍니다."""
    return list(EVENTS)


if __name__ == "__main__":
    server.run()
