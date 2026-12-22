"""감사 로그 (JSON Lines).

한 줄에 사건 하나. 모든 줄에 `ts`(KST), `session`, `seq`, `event`가 붙습니다(설계 5절).
결과 본문과 긴 인자 값은 기본으로 해시와 앞부분만 남깁니다(05_결정기록 D5, D9).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import IO, Any
from agent_firewall.i18n import tr

KST = timezone(timedelta(hours=9))

EVENTS = frozenset(
    {"session_end", "session_start", "tools_listed", "tool_call", "tool_result", "decision", "approval", "error", "pins_check", "pin_accepted", "taint"}
)


class AuditLog:
    def __init__(
        self, path: Path, *, full_content: bool = False, preview_chars: int = 200, session: str | None = None, seq: int = 0
    ):
        self.path = path
        self.full_content = full_content
        self.preview_chars = preview_chars
        self.session = session or uuid.uuid4().hex[:8]
        self._seq = seq  # 훅 모드는 호출마다 새 프로세스라 세션 상태에서 이어받음(D26)
        self._file: IO[str] | None = None

    def open(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = self.path.open("a", encoding="utf-8")

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    @property
    def seq(self) -> int:
        return self._seq

    def use(self, session: str, seq: int) -> None:
        """다른 세션의 기록을 이어 씁니다(훅 모드의 방화벽 도구 서버)."""
        self.session = session
        self._seq = seq

    def __enter__(self) -> AuditLog:
        self.open()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def write(self, event: str, **fields: Any) -> dict[str, Any]:
        if event not in EVENTS:
            raise ValueError(tr(f"Unknown event type: {event}", f"알 수 없는 사건 종류: {event}"))
        if self._file is None:
            raise RuntimeError(tr("The audit log is not open.", "감사 로그가 열려 있지 않습니다."))
        self._seq += 1
        record = {
            "ts": datetime.now(KST).isoformat(timespec="seconds"),
            "session": self.session,
            "seq": self._seq,
            "event": event,
            **fields,
        }
        self._file.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        self._file.flush()
        return record

    def content(self, text: str) -> str | dict[str, Any]:
        """결과 본문. full_content가 아니면 요약."""
        if self.full_content:
            return text
        return summarize(text, self.preview_chars)

    def args(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """최상위 인자마다 JSON 길이가 preview_chars를 넘으면 요약(D9)."""
        if self.full_content:
            return dict(arguments)
        result: dict[str, Any] = {}
        for name, value in arguments.items():
            serialized = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
            result[name] = value if len(serialized) <= self.preview_chars else summarize(serialized, self.preview_chars)
        return result


def summarize(text: str, preview_chars: int) -> dict[str, Any]:
    return {
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "preview": text[:preview_chars],
        "len": len(text),
    }
