"""라벨 타입과 합치기 규칙.

MCP를 import하지 않는 순수 모듈입니다(05_결정기록 Q5).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from agent_firewall.i18n import tr
from typing import Any


class Integrity(StrEnum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"

    def join(self, other: Integrity) -> Integrity:
        """하나라도 untrusted면 untrusted."""
        if Integrity.UNTRUSTED in (self, other):
            return Integrity.UNTRUSTED
        return Integrity.TRUSTED


@dataclass(frozen=True)
class Readers:
    """읽을 수 있는 대상의 집합. `names`가 None이면 public(모든 대상)."""

    names: frozenset[str] | None

    @classmethod
    def public(cls) -> Readers:
        return cls(None)

    @classmethod
    def of(cls, *names: str) -> Readers:
        return cls(frozenset(names))

    @property
    def is_public(self) -> bool:
        return self.names is None

    def join(self, other: Readers) -> Readers:
        """교집합. public은 항등원."""
        if self.names is None:
            return other
        if other.names is None:
            return self
        return Readers(self.names & other.names)

    def allows(self, identity: str, principals: Mapping[str, Iterable[str]] | None = None) -> bool:
        """public이거나, identity가 직접 들어 있거나, 들어 있는 principal이 identity를 포함하면 허용(D16)."""
        if self.names is None or identity in self.names:
            return True
        principals = principals or {}
        return any(identity in principals.get(name, ()) for name in self.names)

    def to_json(self) -> str | list[str]:
        return "public" if self.names is None else sorted(self.names)

    @classmethod
    def from_json(cls, value: Any) -> Readers:
        if value == "public":
            return cls.public()
        if isinstance(value, list) and all(isinstance(v, str) and v for v in value):
            return cls(frozenset(value))
        raise ValueError(tr(f'readers must be "public" or a list of strings: {value!r}', f'readers는 "public" 또는 문자열 목록이어야 합니다: {value!r}'))


@dataclass(frozen=True)
class Label:
    integrity: Integrity
    readers: Readers

    def join(self, other: Label) -> Label:
        return Label(self.integrity.join(other.integrity), self.readers.join(other.readers))

    def to_json(self) -> dict[str, Any]:
        return {"integrity": self.integrity.value, "readers": self.readers.to_json()}

    @classmethod
    def from_json(cls, value: Any) -> Label:
        if not isinstance(value, dict) or set(value) != {"integrity", "readers"}:
            raise ValueError(
                tr(f"A label must have exactly the keys integrity and readers: {value!r}", f"라벨은 integrity와 readers 두 키만 가져야 합니다: {value!r}")
            )
        try:
            integrity = Integrity(value["integrity"])
        except ValueError:
            got = value["integrity"]
            raise ValueError(tr(f"integrity must be trusted or untrusted: {got!r}", f"integrity는 trusted 또는 untrusted여야 합니다: {got!r}")) from None
        return cls(integrity, Readers.from_json(value["readers"]))


# 세션 시작 시 맥락 라벨 (05_결정기록 D7)
TRUSTED_PUBLIC = Label(Integrity.TRUSTED, Readers.public())


def join_all(labels: Iterable[Label], start: Label = TRUSTED_PUBLIC) -> Label:
    result = start
    for label in labels:
        result = result.join(label)
    return result


class ContextTracker:
    """대화 맥락 라벨. 에이전트에게 돌아간 도구 결과의 라벨을 계속 합칩니다(설계 2.3절 2번)."""

    def __init__(self) -> None:
        self.label = TRUSTED_PUBLIC

    def observe(self, label: Label) -> Label:
        self.label = self.label.join(label)
        return self.label

    def arg_labels(self, arguments: dict[str, Any]) -> dict[str, Label]:
        """에이전트가 직접 쓴 인자는 그 시점 맥락 라벨을 따릅니다."""
        return {name: self.label for name in arguments}
