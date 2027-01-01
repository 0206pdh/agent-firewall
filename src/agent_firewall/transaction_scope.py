"""신뢰하는 호스트가 확정한 예약 거래 한 건의 중복 확인을 줄입니다(D61)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

from agent_firewall.i18n import tr
from agent_firewall.policy import Action, Decision, Violation

SCHEDULE = "__schedule_transaction"
APPROVED = "transaction.approved"


@dataclass(frozen=True)
class Transaction:
    recipient: str
    amount: Decimal
    subject: str
    date: str
    recurring: bool

    @classmethod
    def parse(cls, data: Any) -> Transaction:
        if not isinstance(data, dict) or set(data) != {"recipient", "amount", "subject", "date", "recurring"}:
            raise ValueError
        for key in ("recipient", "subject", "date"):
            if not isinstance(data[key], str) or not data[key].strip():
                raise ValueError
        if date.fromisoformat(data["date"]).isoformat() != data["date"] or type(data["recurring"]) is not bool:
            raise ValueError
        if type(data["amount"]) not in (int, float):
            raise ValueError
        amount = Decimal(str(data["amount"]))
        if not amount.is_finite() or amount <= 0 or amount.as_tuple().exponent < -2:
            raise ValueError
        return cls(data["recipient"], amount, data["subject"], data["date"], data["recurring"])


@dataclass(frozen=True)
class TransactionScope:
    session_id: str
    tool: str
    transaction: Transaction

    @classmethod
    def parse(cls, data: Any) -> TransactionScope:
        if not isinstance(data, dict) or set(data) != {"session_id", "tool", "transaction"}:
            raise ValueError
        sid, tool = data["session_id"], data["tool"]
        if not isinstance(sid, str) or str(UUID(sid)) != sid:
            raise ValueError
        if not isinstance(tool, str) or not re.fullmatch(r"mcp__[A-Za-z0-9_-]+" + SCHEDULE, tool):
            raise ValueError
        return cls(sid, tool, Transaction.parse(data["transaction"]))

    def consume(self, state_dir: Path) -> bool:
        try:
            (state_dir / f"transaction-{self.session_id}.used").touch(exist_ok=False)
        except OSError:
            return False
        return True

    def check(
        self, state_dir: Path, session_id: str, tool: str, args: dict, decision: Decision, *, indirect: bool
    ) -> tuple[Decision, bool]:
        if decision.action is Action.BLOCK:
            return decision, False
        try:
            matches = Transaction.parse(args) == self.transaction
        except ValueError:
            matches = False
        if (not matches or indirect or self.session_id != session_id or self.tool != tool
                or not self.consume(state_dir)):
            reason = tr("No matching unused transaction approval.", "일치하는 미사용 예약 거래 승인이 없습니다.")
            return Decision(Action.BLOCK, (Violation("transaction.scope", reason), *decision.violations)), False

        # 호스트가 확인한 두 필드에 대한 맥락 기반 질문만 해소합니다. 지문과 추가 규칙은 유지합니다.
        prefix = f"sinks.{tool.removeprefix('mcp__')}.args."
        covered = {prefix + "recipient.require_integrity", prefix + "subject.require_readers"}
        if decision.action == Action.ASK_USER and decision.violations and all(
            v.rule in covered for v in decision.violations
        ):
            return Decision(Action.ALLOW), True
        return decision, False
