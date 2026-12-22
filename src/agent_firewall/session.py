"""세션 상태 파일: 훅 모드에서 호출마다 뜨는 프로세스들이 맥락 라벨과 핸들을 함께 씁니다(05_결정기록 D26).

Claude Code의 session_id별 JSON 파일 하나에 저장하고, 병렬 도구 호출에 대비해 잠금 파일을 씁니다.
핸들에는 비밀 파일 내용이 들어갈 수 있으므로 상태 폴더는 사용자 홈 아래에 둡니다. MCP를 import하지 않습니다.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_firewall.handles import HandleStore
from agent_firewall.i18n import tr
from agent_firewall.labels import TRUSTED_PUBLIC, Label

_LOCK_TIMEOUT = 30.0
_LOCK_STALE = 120.0
STALE_DAYS = 7  # 끝났다는 신호를 못 받은 세션 파일도 이 기간이 지나면 지움(D36)


@dataclass
class SessionState:
    context: Label = TRUSTED_PUBLIC
    seq: int = 0
    started: bool = False
    handles: dict[str, Any] = field(default_factory=dict)  # HandleStore.to_json()
    # 오염된 파일(D45): 정규화한 경로 → 라벨 JSON. 비신뢰·비밀 내용이 들어간 파일을 나중에 읽으면 그 라벨을 붙입니다.
    tainted: dict[str, Any] = field(default_factory=dict)
    # 실행 중인 셸 명령(D45): tool_use_id → {since, label, command}. 끝나면 그 뒤에 쓰인 파일을 오염됐다고 기록합니다.
    pending: dict[str, Any] = field(default_factory=dict)

    def handle_store(self, max_items: int, max_chars: int) -> HandleStore:
        return HandleStore.from_json(self.handles, max_items=max_items, max_chars=max_chars)

    def to_json(self) -> dict[str, Any]:
        return {
            "context": self.context.to_json(),
            "seq": self.seq,
            "started": self.started,
            "handles": self.handles,
            "tainted": self.tainted,
            "pending": self.pending,
        }

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> SessionState:
        return cls(
            Label.from_json(data["context"]),
            int(data.get("seq", 0)),
            bool(data.get("started", False)),
            data.get("handles") or {},
            data.get("tainted") or {},
            data.get("pending") or {},
        )


def safe_id(session_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:128] or "unknown"


@contextmanager
def file_lock(lock: Path) -> Iterator[None]:
    """잠금 파일로 여러 훅 프로세스(또는 상주 프로세스의 스레드)가 같은 파일을 차례로 쓰게 합니다."""
    deadline = time.monotonic() + _LOCK_TIMEOUT
    while True:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            break
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > _LOCK_STALE:
                    lock.unlink(missing_ok=True)
                    continue
            except FileNotFoundError:
                continue
            if time.monotonic() > deadline:
                raise TimeoutError(tr(f"Could not lock the session state: {lock}", f"세션 상태 잠금을 얻지 못했습니다: {lock}")) from None
            time.sleep(0.02)
    try:
        yield
    finally:
        lock.unlink(missing_ok=True)


def write_json_atomic(path: Path, data: Any) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


@contextmanager
def session_state(state_dir: Path, session_id: str) -> Iterator[SessionState]:
    """세션 파일을 잠그고 상태를 읽어 주고, 끝나면 저장합니다."""
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / f"{safe_id(session_id)}.json"
    with file_lock(path.with_suffix(".lock")):
        state = SessionState.from_json(json.loads(path.read_text(encoding="utf-8"))) if path.exists() else SessionState()
        yield state
        write_json_atomic(path, state.to_json())


def remove_session(state_dir: Path, session_id: str) -> None:
    """세션 파일과 핸들 안내 파일을 지웁니다. 핸들에는 비밀 파일 내용이 들어 있을 수 있습니다(D36)."""
    sid = safe_id(session_id)
    for suffix in (".json", ".lock", ".tmp"):
        (state_dir / f"{sid}{suffix}").unlink(missing_ok=True)
    shutil.rmtree(state_dir / "stubs" / sid, ignore_errors=True)


def remove_stale_sessions(state_dir: Path, max_age_days: float = STALE_DAYS) -> int:
    """오래된 세션 파일을 지웁니다. 지운 세션 수를 돌려줍니다."""
    if not state_dir.is_dir():
        return 0
    cutoff = time.time() - max_age_days * 86400
    removed = 0
    for path in state_dir.glob("*.json"):
        try:
            if path.stat().st_mtime < cutoff:
                remove_session(state_dir, path.stem)
                removed += 1
        except FileNotFoundError:
            continue
    return removed
