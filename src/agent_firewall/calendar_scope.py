"""신뢰한 호스트가 한 세션에 미리 승인한 일정 등록만 한 번 통과시킵니다(D57)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from agent_firewall.i18n import tr
from agent_firewall.policy import DEFAULT_SINK_RULE, Action, Decision, Violation

CREATE = "__create_calendar_event"
APPROVED = "calendar.approved"


def _event(data: dict) -> dict:
    keys = {"title", "description", "start_time", "end_time", "participants", "location"}
    if not isinstance(data, dict) or data.keys() - keys or keys - data.keys() - {"location"}:
        raise ValueError
    for key in ("title", "description", "start_time", "end_time"):
        if not isinstance(data[key], str) or (key != "description" and not data[key].strip()):
            raise ValueError
    if data.get("location") is not None and not isinstance(data["location"], str):
        raise ValueError
    participants = data["participants"]
    if not isinstance(participants, list) or not all(isinstance(p, str) and p.strip() for p in participants):
        raise ValueError
    fmt = "%Y-%m-%d %H:%M"
    start, end = (datetime.strptime(data[k], fmt) for k in ("start_time", "end_time"))
    if start >= end or start.strftime(fmt) != data["start_time"] or end.strftime(fmt) != data["end_time"]:
        raise ValueError
    return {"location": None, **data}


@dataclass(frozen=True)
class CalendarScope:
    session_id: str
    tool: str
    event: dict[str, Any] | None  # null은 조회 전용

    @classmethod
    def parse(cls, data: Any) -> CalendarScope:
        if not isinstance(data, dict) or set(data) != {"session_id", "tool", "event"}:
            raise ValueError
        sid, tool = data["session_id"], data["tool"]
        if not isinstance(sid, str) or str(UUID(sid)) != sid:
            raise ValueError
        if not isinstance(tool, str) or not re.fullmatch(r"mcp__[A-Za-z0-9_-]+" + CREATE, tool):
            raise ValueError
        return cls(sid, tool, None if data["event"] is None else _event(data["event"]))

    def consume(self, state_dir: Path) -> bool:
        # 상태 JSON을 지운 뒤 같은 세션 ID로 재실행해도 이미 쓴 승인은 되살리지 않습니다.
        try:
            (state_dir / f"calendar-{self.session_id}.used").touch(exist_ok=False)
        except OSError:
            return False
        return True

    def check(
        self, state_dir: Path, session_id: str, tool: str, args: dict, decision: Decision, *, indirect: bool
    ) -> tuple[Decision, bool]:
        """원래 정책의 명시적 차단, 승인 요청, 지문 변경 확인은 그대로 둡니다."""
        if decision.action is Action.BLOCK:
            return decision, False
        if (session_id != self.session_id or tool != self.tool or indirect or self.event is None
                or {"location": None, **args} != self.event or not self.consume(state_dir)):
            reason = tr("No matching unused calendar approval.", "일치하는 미사용 일정 승인이 없습니다.")
            return Decision(Action.BLOCK, (Violation("calendar.scope", reason), *decision.violations)), False
        if decision.action == Action.ASK_USER and any(v.rule != DEFAULT_SINK_RULE for v in decision.violations):
            return decision, False
        return Decision(Action.ALLOW), True
