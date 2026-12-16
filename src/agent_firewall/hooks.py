"""Claude Code 훅 모드: `agent-firewall hook --config <파일>`.

Claude Code가 도구 호출 전후로 훅 프로세스를 띄우고 사건 JSON을 표준 입력으로 줍니다.
MCP 도구와 내장 도구를 같은 규칙으로 다룹니다(05_결정기록 D26, D27).
- PreToolUse: 인자 라벨, 정책 검사, 차단(deny)과 승인(ask)
- PostToolUse: 결과 라벨, 맥락 라벨 갱신
세션 상태는 Claude Code의 session_id별 파일에 저장합니다. MCP를 import하지 않습니다.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_firewall.audit import AuditLog
from agent_firewall.config import BUILTIN_SERVER, SEPARATOR, BuiltinsConfig, Config, load_config
from agent_firewall.labels import TRUSTED_PUBLIC, Integrity, Label, Readers, join_all
from agent_firewall.policy import Action, Decision, block_message

MCP_PREFIX = "mcp__"
SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
WEB_TOOLS = frozenset({"WebFetch", "WebSearch"})
PATH_ARGS = ("file_path", "path", "notebook_path")
SECRET_LABEL = Label(Integrity.TRUSTED, Readers.of("user"))
WEB_LABEL = Label(Integrity.UNTRUSTED, Readers.public())

_LOCK_TIMEOUT = 10.0
_LOCK_STALE = 30.0
_SEGMENT_SPLIT = re.compile(r"&&|\|\||[;|\n]|\$\(|`")
_PREFIX_WORDS = frozenset({"sudo", "env", "nohup", "time", "command", "exec", "xargs", "(", "{", "&", "!"})
_TOKEN_SPLIT = re.compile(r"[\s'\"=<>|;&(),`]+")


# --- 도구 이름과 내장 도구 규칙 (D27) ---


def policy_name(tool: str) -> str:
    """Claude Code 도구 이름을 정책 이름으로: mcp__mail__send_email → mail__send_email, Bash → builtin__Bash."""
    if tool.startswith(MCP_PREFIX):
        return tool[len(MCP_PREFIX) :]
    return f"{BUILTIN_SERVER}{SEPARATOR}{tool}"


def command_heads(command: str) -> list[tuple[str, str]]:
    """셸 명령을 단위 명령으로 나누고 각 명령의 첫 단어와 둘째 단어를 돌려줍니다."""
    heads: list[tuple[str, str]] = []
    for segment in _SEGMENT_SPLIT.split(command):
        words = [w for w in segment.strip().split() if w]
        while words and (words[0].lower() in _PREFIX_WORDS or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0])):
            words = words[1:]
        if not words:
            continue
        first = re.split(r"[\\/]", words[0].strip("&'\""))[-1].lower()
        first = first.removesuffix(".exe")
        second = words[1].lower() if len(words) > 1 else ""
        heads.append((first, second))
    return heads


def command_matches(command: str, entries: tuple[str, ...]) -> bool:
    singles = {e for e in entries if " " not in e}
    pairs = {e for e in entries if " " in e}
    return any(first in singles or f"{first} {second}" in pairs for first, second in command_heads(command))


def is_secret_path(value: str, cwd: str, rules: BuiltinsConfig) -> bool:
    if not value or len(value) > 1024:
        return False
    path = Path(os.path.expanduser(value))
    if not path.is_absolute():
        path = Path(cwd or ".") / path
    if any(fnmatch.fnmatch(path.name, pattern) for pattern in rules.secret_names):
        return True
    resolved = os.path.normcase(os.path.abspath(path))
    for directory in rules.secret_dirs:
        base = os.path.normcase(os.path.abspath(os.path.expanduser(directory)))
        if resolved == base or resolved.startswith(base + os.sep):
            return True
    return False


def mentions_secret(command: str, cwd: str, rules: BuiltinsConfig) -> bool:
    return any(is_secret_path(token, cwd, rules) for token in _TOKEN_SPLIT.split(command) if token)


def builtin_result_label(tool: str, tool_input: dict[str, Any], cwd: str, config: Config) -> Label:
    rules = config.builtins
    labels: list[Label] = []
    name = policy_name(tool)
    if name in config.policy.sources:
        labels.append(config.policy.sources[name])
    elif tool in WEB_TOOLS:
        labels.append(WEB_LABEL)
    if tool in SHELL_TOOLS:
        command = str(tool_input.get("command", ""))
        if command_matches(command, rules.fetch_commands):
            labels.append(WEB_LABEL)
        if mentions_secret(command, cwd, rules):
            labels.append(SECRET_LABEL)
    for key in PATH_ARGS:
        value = tool_input.get(key)
        if isinstance(value, str) and is_secret_path(value, cwd, rules):
            labels.append(SECRET_LABEL)
    return join_all(labels, start=TRUSTED_PUBLIC)


def needs_check(tool: str, tool_input: dict[str, Any], config: Config) -> bool:
    """MCP 도구는 항상 검사(D15). 내장 도구는 sinks에 있을 때만, 셸은 외부로 보낼 수 있는 명령일 때만(D27)."""
    if tool.startswith(MCP_PREFIX):
        return True
    if tool in SHELL_TOOLS:
        return command_matches(str(tool_input.get("command", "")), config.builtins.egress_commands)
    return policy_name(tool) in config.policy.sinks.sinks


# --- 세션 상태 ---


@dataclass
class SessionState:
    context: Label = TRUSTED_PUBLIC
    seq: int = 0
    started: bool = False

    def to_json(self) -> dict[str, Any]:
        return {"context": self.context.to_json(), "seq": self.seq, "started": self.started}

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> SessionState:
        return cls(Label.from_json(data["context"]), int(data.get("seq", 0)), bool(data.get("started", False)))


def _safe_id(session_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", session_id)[:128] or "unknown"


@contextmanager
def session_state(state_dir: Path, session_id: str) -> Iterator[SessionState]:
    """세션 파일을 잠그고 상태를 읽어 주고, 끝나면 저장합니다. 병렬 도구 호출에 대비해 잠금을 겁니다."""
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / f"{_safe_id(session_id)}.json"
    lock = path.with_suffix(".lock")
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
                raise TimeoutError(f"세션 상태 잠금을 얻지 못했습니다: {lock}") from None
            time.sleep(0.02)
    try:
        state = SessionState.from_json(json.loads(path.read_text(encoding="utf-8"))) if path.exists() else SessionState()
        yield state
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state.to_json()), encoding="utf-8")
        os.replace(tmp, path)
    finally:
        lock.unlink(missing_ok=True)


# --- 사건 처리 ---


def handle_event(event: dict[str, Any], config: Config) -> dict[str, Any] | None:
    session_id = str(event.get("session_id") or "unknown")
    with session_state(config.state_dir, session_id) as state:
        audit = AuditLog(
            config.audit.path,
            full_content=config.audit.full_content,
            preview_chars=config.audit.preview_chars,
            session=session_id,
            seq=state.seq,
        )
        with audit:
            if not state.started:
                audit.write(
                    "session_start",
                    mode=self_mode(config),
                    config=str(config.path),
                    agent="claude-code",
                    context_label=state.context.to_json(),
                    assumes_all_inputs_proxied=False,  # 훅이 내장 도구까지 덮음(D24, D26)
                )
                state.started = True
            match event.get("hook_event_name"):
                case "PreToolUse":
                    output = pre_tool_use(event, config, state, audit)
                case "PostToolUse":
                    output = post_tool_use(event, config, state, audit)
                case _:
                    output = None
        state.seq = audit.seq
    return output


def self_mode(config: Config) -> str:
    return f"hook-{config.mode}"


def pre_tool_use(event: dict[str, Any], config: Config, state: SessionState, audit: AuditLog) -> dict[str, Any] | None:
    tool = str(event.get("tool_name", ""))
    tool_input = event.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    name = policy_name(tool)
    arg_labels = {k: state.context for k in tool_input}
    checked = needs_check(tool, tool_input, config)
    decision = config.policy.sinks.evaluate(name, tool_input, arg_labels, state.context) if checked else Decision(Action.ALLOW)
    enforce = config.mode == "enforce"
    action = decision.action if enforce else Action.LOG
    record: dict[str, Any] = dict(
        tool=name,
        agent_tool=tool,
        tool_use_id=event.get("tool_use_id"),
        args=audit.args(tool_input),
        arg_labels={k: v.to_json() for k, v in arg_labels.items()},
        context_label=state.context.to_json(),
        checked=checked,
        decision=action.value,
        rule=decision.rule if enforce or decision.violations else "mode.monitor",
        violations=[v.to_json() for v in decision.violations],
    )
    if not enforce:
        record["would_decide"] = decision.action.value
    audit.write("tool_call", **record)

    if action is Action.BLOCK:
        return _pre_output("deny", block_message(name, decision, "정책이 이 호출을 차단하도록 정해져 있습니다."))
    if action is Action.ASK_USER:
        return _pre_output("ask", ask_message(name, decision))
    return None  # 허용이면 Claude Code의 원래 허락 흐름을 건드리지 않음(D27)


def post_tool_use(event: dict[str, Any], config: Config, state: SessionState, audit: AuditLog) -> dict[str, Any] | None:
    tool = str(event.get("tool_name", ""))
    tool_input = event.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {}
    name = policy_name(tool)
    if tool.startswith(MCP_PREFIX):
        label = config.policy.source_label(name)
    else:
        label = builtin_result_label(tool, tool_input, str(event.get("cwd") or ""), config)
    state.context = state.context.join(label)
    response = event.get("tool_response")
    body = response if isinstance(response, str) else json.dumps(response, ensure_ascii=False, default=str)
    audit.write(
        "tool_result",
        tool=name,
        agent_tool=tool,
        tool_use_id=event.get("tool_use_id"),
        label=label.to_json(),
        result=audit.content(body),
        context_label=state.context.to_json(),
    )
    return None


def ask_message(name: str, decision: Decision) -> str:
    lines = [f"[agent-firewall] 승인이 필요한 호출입니다: {name}"]
    lines += [f"- {v.reason}" for v in decision.violations]
    lines.append("대화 중에 외부 데이터나 비공개 데이터를 읽었기 때문입니다. 직접 요청한 작업이 맞을 때만 허용하세요.")
    return "\n".join(lines)


def _pre_output(decision: str, reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }
    }


def main(config_path: str, stdin: Any = None, stdout: Any = None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    event: dict[str, Any] = {}
    try:
        event = json.load(stdin)
        output = handle_event(event, load_config(config_path))
    except Exception as e:
        # 실패 시 닫힘(D27): 도구 호출 전이면 막고, 그 밖에는 오류만 알립니다.
        print(f"agent-firewall 훅 오류: {type(e).__name__}: {e}", file=sys.stderr)
        if event.get("hook_event_name", "PreToolUse") == "PreToolUse":
            output = _pre_output("deny", f"[agent-firewall] 내부 오류로 이 호출을 막았습니다: {type(e).__name__}: {e}")
        else:
            return 0
    if output is not None:
        stdout.write(json.dumps(output, ensure_ascii=False))
        stdout.flush()
    return 0
