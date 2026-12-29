"""핸들 저장소와 인자 치환.

MCP를 import하지 않는 순수 모듈입니다(05_결정기록 Q5). 규칙은 D19, D20을 따릅니다.
"""

from __future__ import annotations

import json
import re
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from agent_firewall.i18n import tr
from agent_firewall.labels import Label

FIREWALL_TOOL_NAMES = ("firewall__extract", "firewall__show", "firewall__reveal")
HANDLE_REF = re.compile(r"\$h(\d+)(?:\.([A-Za-z_][A-Za-z0-9_]*))?")
_MIN_TAINT_CHARS = 4


class UnknownHandleError(LookupError):
    pass


class HandleTooLarge(ValueError):
    def __init__(self, limit: int):
        super().__init__(tr(
            f"The result exceeds the {limit}-character handle limit. Request a smaller range.",
            f"결과가 핸들 한도({limit}자)를 넘었습니다. 범위를 줄여서 요청하세요.",
        ))


@dataclass(frozen=True)
class Handle:
    name: str  # "$h3"
    label: Label
    source: str  # 결과를 만든 도구
    text: str
    data: Any = None  # 추출 결과(객체)면 `$h3.<필드>`로 참조할 수 있음


@dataclass
class Resolved:
    """치환된 인자와, 인자마다 참조한 핸들/추출 값의 라벨."""

    arguments: dict[str, Any]
    labels: dict[str, list[Label]] = field(default_factory=dict)
    refs: dict[str, list[str]] = field(default_factory=dict)


class HandleStore:
    def __init__(self, *, max_items: int = 256, max_chars: int = 1_000_000):
        self.max_items = max_items
        self.max_chars = max_chars
        self._handles: OrderedDict[str, Handle] = OrderedDict()
        self._chars = 0
        self._next = 1
        self._tainted: dict[str, Label] = {}  # 추출 결과의 문자열 값 → 라벨 (D20)

    def put(self, text: str, label: Label, source: str, data: Any = None) -> Handle:
        if len(text) > self.max_chars:
            raise HandleTooLarge(self.max_chars)
        handle = Handle(f"$h{self._next}", label, source, text, data)
        self._next += 1
        self._handles[handle.name] = handle
        self._chars += len(text)
        while len(self._handles) > 1 and (len(self._handles) > self.max_items or self._chars > self.max_chars):
            _, old = self._handles.popitem(last=False)
            self._chars -= len(old.text)
        return handle

    def to_json(self) -> dict[str, Any]:
        """훅 모드의 세션 파일에 저장하기 위한 형태(D26)."""
        return {
            "next": self._next,
            "handles": [
                {"name": h.name, "label": h.label.to_json(), "source": h.source, "text": h.text, "data": h.data}
                for h in self._handles.values()
            ],
            "tainted": [[value, label.to_json()] for value, label in self._tainted.items()],
        }

    @classmethod
    def from_json(cls, data: dict[str, Any] | None, *, max_items: int = 256, max_chars: int = 1_000_000) -> HandleStore:
        store = cls(max_items=max_items, max_chars=max_chars)
        if not data:
            return store
        for item in data.get("handles", []):
            handle = Handle(item["name"], Label.from_json(item["label"]), item["source"], item["text"], item.get("data"))
            store._handles[handle.name] = handle
            store._chars += len(handle.text)
        store._next = int(data.get("next", len(store._handles) + 1))
        store._tainted = {value: Label.from_json(label) for value, label in data.get("tainted", [])}
        return store

    def get(self, name: str) -> Handle | None:
        return self._handles.get(name.strip())

    def remember_values(self, data: Any, label: Label, exclude: set[str]) -> None:
        """에이전트가 추출 값을 핸들 대신 직접 베껴 쓰는 경우를 잡기 위해 기억합니다."""
        for value in _strings(data):
            if len(value) >= _MIN_TAINT_CHARS and value not in exclude:
                previous = self._tainted.get(value)
                self._tainted[value] = label if previous is None else previous.join(label)

    def resolve(self, arguments: dict[str, Any]) -> Resolved:
        resolved = Resolved(arguments={})
        for name, value in arguments.items():
            labels: list[Label] = []
            refs: list[str] = []
            resolved.arguments[name] = self._substitute(value, labels, refs)
            for text in _strings(value):
                labels.extend(label for tainted, label in self._tainted.items() if tainted in text)
            if labels:
                resolved.labels[name] = labels
            if refs:
                resolved.refs[name] = refs
        return resolved

    def _substitute(self, value: Any, labels: list[Label], refs: list[str]) -> Any:
        if isinstance(value, str):
            whole = HANDLE_REF.fullmatch(value.strip())
            if whole:
                # 인자 전체가 핸들 하나면 값의 타입을 그대로 살립니다(예: 목록, 숫자).
                return self._lookup(whole, labels, refs)
            return HANDLE_REF.sub(lambda m: _as_text(self._lookup(m, labels, refs)), value)
        if isinstance(value, list):
            return [self._substitute(v, labels, refs) for v in value]
        if isinstance(value, dict):
            return {k: self._substitute(v, labels, refs) for k, v in value.items()}
        return value

    def _lookup(self, match: re.Match[str], labels: list[Label], refs: list[str]) -> Any:
        name, field_name = f"$h{match.group(1)}", match.group(2)
        handle = self._handles.get(name)
        if handle is None:
            raise UnknownHandleError(tr(f"Unknown or expired handle: {name}", f"없거나 만료된 핸들입니다: {name}"))
        labels.append(handle.label)
        refs.append(match.group(0))
        if field_name is None:
            return handle.text
        if not isinstance(handle.data, dict) or field_name not in handle.data:
            raise UnknownHandleError(tr(f"Handle {name} has no field '{field_name}'.", f"핸들 {name}에 '{field_name}' 필드가 없습니다."))
        return handle.data[field_name]


def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    return []


def handle_message(handle: str, tool: str, body: str, is_error: bool = False) -> str:
    """에이전트에게 내용 대신 돌려주는 핸들 안내(D19)."""
    if is_error:
        head = tr(
            f"[agent-firewall] The error result of {tool} is untrusted or private, so it was stored as a handle instead of shown.",
            f"[agent-firewall] {tool}의 오류 결과는 신뢰할 수 없거나 비공개인 데이터라 내용 대신 핸들로 보관했습니다.",
        )
    else:
        head = tr(
            f"[agent-firewall] The result of {tool} is untrusted or private, so it was stored as a handle instead of shown.",
            f"[agent-firewall] {tool}의 결과는 신뢰할 수 없거나 비공개인 데이터라 내용 대신 핸들로 보관했습니다.",
        )
    return "\n".join(
        [
            head,
            tr(f"Handle: {handle} ({len(body)} chars)", f"핸들: {handle} ({len(body)}자)"),
            tr(
                f'- To get just the value you need, call firewall__extract(handle="{handle}", question=..., schema=...).',
                f'- 필요한 값만 알려면 firewall__extract(handle="{handle}", question=..., schema=...)를 쓰세요.',
            ),
            tr(
                f'- Put "{handle}" in an MCP tool argument and it is replaced with the real content right before sending (not in shell commands).',
                f'- MCP 도구 인자에 "{handle}"을 넣으면 보내기 직전에 실제 내용으로 바뀝니다(셸 명령에서는 바뀌지 않습니다).',
            ),
            tr(
                f'- To show it to the user only, call firewall__show(handle="{handle}").',
                f'- 사용자에게 보여 주려면 firewall__show(handle="{handle}")를 쓰세요.',
            ),
        ]
    )
