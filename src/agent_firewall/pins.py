"""스킬, 훅, MCP 서버 설정의 지문(해시) 고정(05_결정기록 D42, 로드맵 4g).

처음 본 지문을 저장해 두고, 세션을 시작할 때 다시 재서 바뀐 것을 알립니다. 악성 확장에 대한 최소 대응입니다.
- 바뀐 스킬과 MCP 서버는 "대기"로 두고, 처음 쓸 때 사용자 승인을 받습니다. 쓰고 나면(승인됨) 새 지문을 저장합니다.
- 바뀐 훅은 막을 지점이 없으므로 알리고 새 지문을 저장합니다.
- 처음부터 악성인 확장, 설정은 그대로인데 서버 코드만 바뀐 경우는 잡지 못합니다.

Claude Code가 문서로 밝힌 위치만 읽습니다. 설치된 플러그인 폴더는 버전마다 구조가 달라 다루지 않습니다.
지문 파일에는 해시와 이름, 위치만 남기고 설정 내용(환경변수의 키 등)은 남기지 않습니다. MCP를 import하지 않습니다.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agent_firewall.session import file_lock, write_json_atomic

KST = timezone(timedelta(hours=9))
SKILL = "skill"
HOOKS = "hooks"
MCP = "mcp"
GATED = frozenset({SKILL, MCP})  # 처음 쓸 때 승인을 받을 수 있는 종류
USER = "user"

_SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv"})
_MAX_FILES = 500
_MAX_FILE_BYTES = 5_000_000


@dataclass(frozen=True)
class Item:
    kind: str  # skill, hooks, mcp
    scope: str  # user, project, local
    project: str  # 프로젝트 경로(norm_project). 사용자 범위는 ""
    name: str
    source: str  # 사람이 볼 위치
    digest: str

    @property
    def key(self) -> str:
        # 프로젝트 경로에 콜론(c:/...)이 있으므로 구분자는 |
        return "|".join((self.kind, self.scope, self.project, self.name))

    def in_scope(self, project: str) -> bool:
        """사용자 범위이거나 이 프로젝트의 항목인지."""
        return self.scope == USER or (bool(project) and self.project == project)

    def to_json(self) -> dict[str, str]:
        return {"kind": self.kind, "scope": self.scope, "project": self.project, "name": self.name, "source": self.source, "sha256": self.digest}

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Item:
        return cls(*(str(data.get(k, "")) for k in ("kind", "scope", "project", "name", "source", "sha256")))


@dataclass(frozen=True)
class Changes:
    first_run: bool
    new: tuple[Item, ...]
    changed: tuple[Item, ...]  # 이번에 바뀐 것(대기로 둔 스킬·MCP + 알리고 새로 저장한 훅)
    pending: tuple[Item, ...]  # 승인 대기 중인 것 전체(이전 세션에서 넘어온 것 포함)
    pinned: int

    @property
    def quiet(self) -> bool:
        return not (self.new or self.changed or self.pending)


def claude_home() -> Path:
    """`~/.claude`. 테스트에서 바꿔 끼웁니다."""
    return Path.home() / ".claude"


def claude_json() -> Path:
    """`~/.claude.json`(사용자, 로컬 범위 MCP 서버). 테스트에서 바꿔 끼웁니다."""
    return Path.home() / ".claude.json"


def norm_project(path: str | Path) -> str:
    """프로젝트 경로 비교용: 대소문자(Windows), 구분자, 끝 슬래시를 맞춥니다."""
    return os.path.normcase(os.path.abspath(str(path))).replace("\\", "/").rstrip("/")


def mcp_tool_prefix(server: str) -> str:
    """Claude Code는 서버 이름의 영문자, 숫자, _, - 밖의 글자를 _로 바꿔 도구 이름(mcp__<서버>__<도구>)을 만듭니다."""
    return f"mcp__{re.sub(r'[^A-Za-z0-9_-]', '_', server)}__"


def digest_value(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def digest_dir(root: Path) -> str:
    """폴더 안 파일(상대 경로 + 내용)을 정렬해 해시합니다. git의 줄바꿈 변환에 흔들리지 않게 CRLF는 LF로 봅니다."""
    h = hashlib.sha256()
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        files.extend(Path(dirpath) / f for f in filenames)
        if len(files) > _MAX_FILES:
            break
    for path in sorted(files)[:_MAX_FILES]:
        try:
            with path.open("rb") as f:
                data = f.read(_MAX_FILE_BYTES)
        except OSError:
            data = b"<unreadable>"
        h.update(path.relative_to(root).as_posix().encode("utf-8") + b"\0" + data.replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _skills(base: Path, scope: str, project: str) -> Iterator[Item]:
    if not base.is_dir():
        return
    for skill in sorted(p for p in base.iterdir() if p.is_dir() and (p / "SKILL.md").is_file()):
        yield Item(SKILL, scope, project, skill.name, str(skill), digest_dir(skill))


def _hooks(path: Path, scope: str, project: str) -> Iterator[Item]:
    data = _read_json(path)
    if isinstance(data, dict) and data.get("hooks"):
        yield Item(HOOKS, scope, project, path.name, str(path), digest_value(data["hooks"]))


def _mcp(servers: Any, scope: str, project: str, source: Path) -> Iterator[Item]:
    if isinstance(servers, dict):
        for name, server in sorted(servers.items()):
            yield Item(MCP, scope, project, str(name), str(source), digest_value(server))


def scan(cwd: str) -> list[Item]:
    """지문을 잴 대상을 모읍니다. cwd가 없거나 폴더가 아니면 사용자 범위만 봅니다."""
    home = claude_home()
    user_json = _read_json(claude_json())
    user_json = user_json if isinstance(user_json, dict) else {}
    items = [
        *_skills(home / "skills", USER, ""),
        *_hooks(home / "settings.json", USER, ""),
        *_mcp(user_json.get("mcpServers"), USER, "", claude_json()),
    ]
    if cwd and Path(cwd).is_dir():
        project = norm_project(cwd)
        claude_dir = Path(cwd) / ".claude"
        items.extend(_skills(claude_dir / "skills", "project", project))
        items.extend(_hooks(claude_dir / "settings.json", "project", project))
        items.extend(_hooks(claude_dir / "settings.local.json", "local", project))
        mcp_json = _read_json(Path(cwd) / ".mcp.json")
        if isinstance(mcp_json, dict):
            items.extend(_mcp(mcp_json.get("mcpServers"), "project", project, Path(cwd) / ".mcp.json"))
        projects = user_json.get("projects")
        if isinstance(projects, dict):
            for path, entry in projects.items():
                if isinstance(entry, dict) and norm_project(path) == project:
                    items.extend(_mcp(entry.get("mcpServers"), "local", project, claude_json()))
    return items


def _now() -> str:
    return datetime.now(KST).isoformat(timespec="seconds")


@contextmanager
def _pins(path: Path) -> Iterator[tuple[dict[str, Any], dict[str, Any], bool, list[bool]]]:
    """지문 파일을 잠그고 (items, pending, 처음인지, [바뀜]) 을 줍니다. 바뀌었으면 저장합니다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path.with_suffix(".lock")):
        data = _read_json(path)
        first = not (isinstance(data, dict) and data.get("version") == 1)
        if first:
            data = {"version": 1, "items": {}, "pending": {}}
        dirty = [first]
        yield data["items"], data["pending"], first, dirty
        if dirty[0]:
            write_json_atomic(path, data)


def check(path: Path, cwd: str, *, accept_changes: bool = False) -> Changes:
    """지금 지문을 재서 저장한 것과 비교하고 지문 파일을 갱신합니다.

    처음 보는 항목은 저장합니다(처음 여는 프로젝트의 항목도 "새 항목"). 바뀐 훅은 새로 저장합니다.
    바뀐 스킬과 MCP 서버는 accept_changes가 거짓이면 대기로 둡니다.
    """
    current = scan(cwd)
    project = norm_project(cwd) if cwd and Path(cwd).is_dir() else ""
    new: list[Item] = []
    changed: list[Item] = []
    with _pins(path) as (items, pending, first_run, dirty):
        for item in current:
            old = items.get(item.key)
            waiting = pending.get(item.key)
            if old is None:
                new.append(item)
            elif old.get("sha256") == item.digest:
                if waiting is not None:
                    pending.pop(item.key)  # 원래대로 돌아옴
                    dirty[0] = True
                continue
            elif item.kind in GATED and not accept_changes:
                if waiting is None or waiting.get("sha256") != item.digest:
                    pending[item.key] = {**item.to_json(), "previous_sha256": old.get("sha256"), "since": _now()}
                    changed.append(item)
                    dirty[0] = True
                continue
            else:
                changed.append(item)
            items[item.key] = {**item.to_json(), "pinned": _now()}
            pending.pop(item.key, None)
            dirty[0] = True
        # 이번에 본 범위(사용자 범위와 이 프로젝트)에서 사라진 항목은 지웁니다. 다른 프로젝트의 항목은 그대로 둡니다.
        seen = {item.key for item in current}
        for key in [k for k, v in items.items() if k not in seen and Item.from_json(v).in_scope(project)]:
            items.pop(key)
            pending.pop(key, None)
            dirty[0] = True
        waiting_items = tuple(Item.from_json(v) for _, v in sorted(pending.items()) if Item.from_json(v).in_scope(project))
        return Changes(first_run, tuple(new), tuple(changed), waiting_items, len(items))


def pending_for(path: Path, tool: str, tool_input: dict[str, Any], cwd: str) -> Item | None:
    """이 도구 호출이 승인 대기 중인 스킬이나 MCP 서버를 쓰는지. 지문 파일을 읽기만 합니다."""
    data = _read_json(path)
    if not isinstance(data, dict) or not data.get("pending"):
        return None
    project = norm_project(cwd) if cwd else ""
    for record in data["pending"].values():
        item = Item.from_json(record)
        if item.in_scope(project) and _matches(item, tool, tool_input):
            return item
    return None


def _matches(item: Item, tool: str, tool_input: dict[str, Any]) -> bool:
    if item.kind == MCP:
        return tool.startswith(mcp_tool_prefix(item.name))
    if item.kind == SKILL and tool == "Skill":
        name = str(tool_input.get("skill", ""))
        return name == item.name or name.rsplit(":", 1)[-1] == item.name
    return False


def accept(path: Path, item: Item) -> bool:
    """승인받고 실행된 뒤 새 지문을 저장합니다. 대기 중이던 지문 그대로일 때만 받아들입니다."""
    with _pins(path) as (items, pending, first_run, dirty):
        waiting = pending.get(item.key)
        if first_run or waiting is None or waiting.get("sha256") != item.digest:
            dirty[0] = False
            return False
        items[item.key] = {**item.to_json(), "pinned": _now()}
        pending.pop(item.key)
        dirty[0] = True
        return True
