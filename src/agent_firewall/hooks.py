"""Claude Code 훅 모드: `agent-firewall hook --config <파일>`.

Claude Code가 도구 호출 전후로 훅 프로세스를 띄우고 사건 JSON을 표준 입력으로 줍니다.
MCP 도구와 내장 도구를 같은 규칙으로 다룹니다(05_결정기록 D26, D27).
- SessionStart: 스킬, 훅, MCP 서버 설정의 지문 비교(D42)
- PreToolUse: 인자 라벨, 정책 검사, 차단(deny)과 승인(ask), 핸들 치환과 내장 도구 호출 다시 쓰기
- PostToolUse: 결과 라벨, 맥락 라벨 갱신, MCP 결과를 핸들로 바꾸기
세션 상태는 Claude Code의 session_id별 파일에 저장합니다. MCP를 import하지 않습니다.
"""

from __future__ import annotations

import base64
import fnmatch
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any

from agent_firewall import pins, transaction_scope
from agent_firewall.audit import AuditLog
from agent_firewall.calendar_scope import APPROVED, CREATE
from agent_firewall.config import BUILTIN_SERVER, SEPARATOR, BuiltinsConfig, Config, load_config
from agent_firewall.documents import read_text
from agent_firewall.handles import FIREWALL_TOOL_NAMES, HandleStore, HandleTooLarge, UnknownHandleError, handle_message
from agent_firewall.i18n import tr
from agent_firewall.labels import TRUSTED_PUBLIC, Integrity, Label, Readers, join_all
from agent_firewall.policy import Action, Decision, Violation, block_message
from agent_firewall.session import ExpiredSession, SessionState, remove_stale_sessions, safe_id, session_state

MCP_PREFIX = "mcp__"
SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
WEB_TOOLS = frozenset({"WebFetch", "WebSearch"})
PATH_ARGS = ("file_path", "path", "notebook_path")
WRITE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})
SEARCH_TOOLS = frozenset({"Grep"})  # 결과에 여러 파일의 내용이 섞임. Glob은 파일 이름만 돌려주므로 제외
SECRET_LABEL = Label(Integrity.TRUSTED, Readers.of("user"))
WEB_LABEL = Label(Integrity.UNTRUSTED, Readers.public())
DOCUMENT_LABEL = Label(Integrity.UNTRUSTED, Readers.of("user"))  # 외부 문서: 공격자가 썼을 수 있고, 내용은 비공개일 수 있음(D34)

_SEGMENT_SPLIT = re.compile(r"&&|\|\||[;|\n]|\$\(|`")
_PREFIX_WORDS = frozenset({"sudo", "env", "nohup", "time", "command", "exec", "xargs", "(", "{", "&", "!"})
# 상주 프로세스 안에서 돌 때만 채워집니다(D38). 감싼 명령의 출력을 상주 프로세스로 보낼 때 씁니다.
DAEMON_ENDPOINT: tuple[int, str] | None = None
EXEC_TICKETS: set[str] = set()  # 한 번 쓰는 표. 접속 토큰은 명령에 넣지 않습니다(에이전트가 볼 수 있음).

_TOKEN_SPLIT = re.compile(r"[\s'\"=<>|;&(),`@]+")  # @는 curl -d @파일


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


def _path_matches(value: str, cwd: str, names: tuple[str, ...], dirs: tuple[str, ...]) -> bool:
    if not value or len(value) > 1024:
        return False
    path = Path(os.path.expanduser(value))
    if not path.is_absolute():
        path = Path(cwd or ".") / path
    if any(fnmatch.fnmatch(path.name, pattern) for pattern in names):
        return True
    resolved = os.path.normcase(os.path.abspath(path))
    for directory in dirs:
        base = os.path.normcase(os.path.abspath(os.path.expanduser(directory)))
        if resolved == base or resolved.startswith(base + os.sep):
            return True
    return False


def is_secret_path(value: str, cwd: str, rules: BuiltinsConfig, extra_dirs: tuple[str, ...] = ()) -> bool:
    return _path_matches(value, cwd, rules.secret_names, rules.secret_dirs + extra_dirs)


def firewall_dirs(config: Config) -> tuple[str, ...]:
    """방화벽 자신의 상태와 설정이 있는 폴더. 세션 파일에는 비밀이 핸들로 들어 있으므로 비밀처럼 다룹니다(D39)."""
    return tuple(sorted({str(config.state_dir), str(Path.home() / ".agent-firewall")}))


def protected_paths(config: Config, cwd: str) -> tuple[str, ...]:
    """에이전트가 바꾸거나 지우면 방화벽이 꺼지거나 약해지는 경로(D39)."""
    paths = set(firewall_dirs(config))
    paths.add(str(pins_path(config)))  # 지문 파일을 고치면 바뀐 스킬이 승인 없이 쓰임(D42)
    paths.add(str(Path(__file__).resolve().parent))  # 방화벽 코드와 기본 정책
    # 설정 파일과 정책 파일은 파일 자체만 보호합니다(폴더 전체를 보호하면 프로젝트 전체가 막힐 수 있음).
    paths.update(str(p) for p in (config.path, config.policy_path) if p is not None and p.is_file())
    plugin_root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    if plugin_root:
        paths.add(plugin_root)
    claude = Path.home() / ".claude"
    paths.update(str(claude / name) for name in ("settings.json", "settings.local.json", "plugins"))
    if cwd:
        paths.update(str(Path(cwd) / ".claude" / name) for name in ("settings.json", "settings.local.json"))
    return tuple(sorted(paths))


def pins_path(config: Config) -> Path:
    """지문 파일(D42). 세션 폴더 안에 두면 오래된 세션 정리(*.json)에 지워지므로 한 단계 위에 둡니다."""
    return config.state_dir.parent / "pins.json"


def touches_protected(value: str, cwd: str, config: Config) -> bool:
    return _path_matches(value, cwd, (), protected_paths(config, cwd))


def command_touches_protected(command: str, cwd: str, config: Config) -> bool:
    return any(touches_protected(token, cwd, config) for token in _TOKEN_SPLIT.split(command) if token)


def is_untrusted_path(value: str, cwd: str, rules: BuiltinsConfig) -> bool:
    """외부에서 들어온 문서(PDF, Office, 메일 파일, 내려받은 파일)인지(D34)."""
    return _path_matches(value, cwd, rules.untrusted_names, rules.untrusted_dirs)


def mentions_secret(command: str, cwd: str, rules: BuiltinsConfig, extra_dirs: tuple[str, ...] = ()) -> bool:
    return any(is_secret_path(token, cwd, rules, extra_dirs) for token in _TOKEN_SPLIT.split(command) if token)


def mentions_untrusted(command: str, cwd: str, rules: BuiltinsConfig) -> bool:
    return any(is_untrusted_path(token, cwd, rules) for token in _TOKEN_SPLIT.split(command) if token)


# --- 오염된 파일 (D45) ---
# 외부 문서나 비밀을 읽은 명령, 또는 오염된 맥락에서 쓴 파일은 출처의 라벨을 이어받습니다.
# 그러지 않으면 `pdftotext 문서.pdf 결과.txt` 뒤 `Read 결과.txt`처럼 파일을 거쳐 출처가 세탁됩니다.

TAINT_MAX = 2000  # 세션당 기록할 오염 파일 수
TAINT_SCAN_MAX = 500  # 명령 하나가 끝난 뒤 살펴볼 파일 수
# Windows 파일 수정 시각은 같은 순간의 time.time()보다 앞설 수 있습니다(D59).
FILETIME_MARGIN = 0.016 if os.name == "nt" else 0.0
PENDING_MAX = 64


def norm_path(value: str, cwd: str) -> str | None:
    if not value or len(value) > 1024 or "\n" in value:
        return None
    try:
        path = Path(os.path.expanduser(value))
        if not path.is_absolute():
            path = Path(cwd or ".") / path
        return os.path.normcase(os.path.abspath(path))
    except (OSError, ValueError):
        return None


def tainted_labels(values: list[str], cwd: str, tainted: dict[str, Any]) -> list[Label]:
    """값(경로나 명령의 낱말) 중 오염된 파일을 가리키는 것의 라벨."""
    if not tainted:
        return []
    found: list[Label] = []
    for value in values:
        key = norm_path(value, cwd)
        if key is not None and key in tainted:
            found.append(Label.from_json(tainted[key]))
    return found


def shell_input_label(command: str, cwd: str, config: Config, tainted: dict[str, Any]) -> Label:
    """명령이 참조하는 파일의 출처. 앞으로 받을 네트워크 응답의 라벨과 구분합니다."""
    rules = config.builtins
    tokens = [t for t in _TOKEN_SPLIT.split(command) if t]
    labels = tainted_labels(tokens, cwd, tainted)
    if mentions_secret(command, cwd, rules, firewall_dirs(config)):
        labels.append(SECRET_LABEL)
    if mentions_untrusted(command, cwd, rules):
        labels.append(DOCUMENT_LABEL)
    return join_all(labels)


def tainted_in_text(text: str, tainted: dict[str, Any]) -> list[Label]:
    """검색 결과에 오염된 파일이 섞였는지. 결과의 낱말을 파일 이름과 비교합니다."""
    if not tainted:
        return []
    text = text.replace("\\n", "\n").replace("\\t", "\t")
    words = {w for w in _RESULT_SPLIT.split(text) if w}
    return [Label.from_json(label) for key, label in tainted.items() if os.path.basename(key) in words]


def mark_tainted(state: SessionState, paths: list[str], label: Label) -> list[str]:
    """파일들을 오염됐다고 기록합니다. 이미 있으면 라벨을 합칩니다. 새로 바뀐 경로를 돌려줍니다."""
    changed: list[str] = []
    for key in paths:
        old = Label.from_json(state.tainted[key]) if key in state.tainted else None
        new = label if old is None else old.join(label)
        if old != new:
            state.tainted[key] = new.to_json()
            changed.append(key)
    while len(state.tainted) > TAINT_MAX:
        state.tainted.pop(next(iter(state.tainted)))  # 가장 오래된 기록부터
    return changed


def written_since(command: str, cwd: str, since: float, config: Config) -> list[str]:
    """명령이 끝난 뒤, 명령에 나온 파일·폴더와 작업 폴더에서 since 이후에 생기거나 바뀐 파일."""
    skip = tuple(os.path.normcase(os.path.abspath(os.path.expanduser(d))) for d in firewall_dirs(config))
    dirs: set[str] = set()
    files: set[str] = set()
    for token in [t for t in _TOKEN_SPLIT.split(command) if t] + [cwd]:
        key = norm_path(token, cwd)
        if key is None:
            continue
        if os.path.isdir(key):
            dirs.add(key)
        elif os.path.isfile(key):
            files.add(key)
            dirs.add(os.path.dirname(key))  # `pdftotext a.pdf`는 a.txt를 같은 폴더에 씁니다
        else:
            parent = os.path.dirname(key)  # 없던 경로: 명령이 만들었을 수 있음(아래에서 다시 확인)
            if os.path.isdir(parent):
                dirs.add(parent)
    seen = 0
    for directory in sorted(dirs):
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    seen += 1
                    if seen > TAINT_SCAN_MAX:
                        break
                    if entry.is_file():
                        files.add(os.path.normcase(os.path.abspath(entry.path)))
        except OSError:
            continue
    result = []
    for key in files:
        if key == os.path.normcase(os.path.abspath(sys.executable)) or any(key == s or key.startswith(s + os.sep) for s in skip):
            continue
        try:
            if os.stat(key).st_mtime >= since - FILETIME_MARGIN:
                result.append(key)
        except OSError:
            continue
    return sorted(result)


_RESULT_SPLIT = re.compile(r"[\s'\"=<>|;&(),`:\\/]+")


def mentions_secret_name(text: str, rules: BuiltinsConfig) -> bool:
    """검색 결과(`경로:줄:내용`)에 비밀 파일 이름이 있는지. 경로 구분자와 콜론으로 쪼개 이름만 비교합니다."""
    text = text.replace("\\n", "\n").replace("\\t", "\t")  # JSON으로 직렬화된 결과의 줄바꿈
    return any(
        fnmatch.fnmatch(token, pattern) for token in _RESULT_SPLIT.split(text) if token for pattern in rules.secret_names
    )


def builtin_result_label(
    tool: str,
    tool_input: dict[str, Any],
    cwd: str,
    config: Config,
    response_text: str = "",
    tainted: dict[str, Any] | None = None,
) -> Label:
    rules = config.builtins
    tainted = tainted or {}
    extra = firewall_dirs(config)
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
        labels.append(shell_input_label(command, cwd, config, tainted))
    for key in PATH_ARGS:
        value = tool_input.get(key)
        if isinstance(value, str) and is_secret_path(value, cwd, rules, extra):
            labels.append(SECRET_LABEL)
        if isinstance(value, str) and is_untrusted_path(value, cwd, rules):
            labels.append(DOCUMENT_LABEL)
        if isinstance(value, str):
            labels.extend(tainted_labels([value], cwd, tainted))  # 오염된 파일을 Read(D45)
    if tool in SEARCH_TOOLS and response_text and mentions_secret_name(response_text, rules):
        # 폴더 전체 검색 결과에 비밀 파일이 섞였으면 그 내용을 본 것으로 봅니다.
        labels.append(SECRET_LABEL)
    if tool in SEARCH_TOOLS and response_text:
        labels.extend(tainted_in_text(response_text, tainted))  # 폴더 검색 결과에 오염된 파일이 섞임(D45)
    return join_all(labels, start=TRUSTED_PUBLIC)


def needs_check(tool: str, tool_input: dict[str, Any], config: Config) -> bool:
    """MCP 도구는 항상 검사(D15). 내장 도구는 sinks에 있을 때만, 셸은 외부로 보낼 수 있는 명령일 때만(D27)."""
    if tool.startswith(MCP_PREFIX):
        return True
    if tool in SHELL_TOOLS:
        return command_matches(str(tool_input.get("command", "")), config.builtins.egress_commands)
    return policy_name(tool) in config.policy.sinks.sinks


# --- 사건 처리 ---

EXEC_MARKER = "-m agent_firewall.cli exec "


def is_firewall_tool(name: str) -> bool:
    """방화벽 도구 서버(`agent-firewall tools`)의 도구인지. 서버 이름은 사용자가 정하므로 뒷부분으로 봅니다."""
    return name.partition(SEPARATOR)[2] in FIREWALL_TOOL_NAMES


def becomes_handle(label: Label, config: Config) -> bool:
    """훅 모드는 비신뢰 결과뿐 아니라 비공개(비밀) 결과도 핸들로 보관합니다(D28)."""
    return config.handles.enabled and (label.integrity is Integrity.UNTRUSTED or not label.readers.is_public)


def handle_event(event: dict[str, Any], config: Config) -> dict[str, Any] | None:
    session_id = str(event.get("session_id") or "unknown")
    if event.get("hook_event_name") == "SessionEnd":
        end_session(config, session_id, str(event.get("reason") or ""))
        return None
    with session_state(config.state_dir, session_id) as state:
        # 감시 중에는 원래 도구의 입력과 출력을 그대로 둡니다.
        use_handles = config.handles.enabled and config.mode == "enforce"
        handles = state.handle_store(config.handles.max_items, config.handles.max_chars) if use_handles else None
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
                    handles=use_handles,
                    context_label=state.context.to_json(),
                    assumes_all_inputs_proxied=False,  # 훅이 내장 도구까지 덮음(D24, D26)
                )
                state.started = True
            match event.get("hook_event_name"):
                case "SessionStart":
                    output = session_start(event, config, audit)
                case "PreToolUse":
                    output = pre_tool_use(event, config, state, audit, handles)
                case "PostToolUse":
                    output = post_tool_use(event, config, state, audit, handles)
                case _:
                    output = None
        state.seq = audit.seq
        if handles is not None:
            state.handles = handles.to_json()
    return output


def end_session(config: Config, session_id: str, reason: str) -> None:
    """세션이 끝나면 상태 파일(핸들 포함)을 지우고, 오래된 세션 파일도 정리합니다(D36)."""
    with session_state(config.state_dir, session_id, ending=True) as state:
        if config.calendar_scope is not None and config.calendar_scope.session_id == session_id:
            config.calendar_scope.consume(config.state_dir)
        if config.transaction_scope is not None and config.transaction_scope.session_id == session_id:
            config.transaction_scope.consume(config.state_dir)
        if state.started:
            with AuditLog(
                config.audit.path,
                full_content=config.audit.full_content,
                preview_chars=config.audit.preview_chars,
                session=session_id,
                seq=state.seq,
            ) as audit:
                audit.write("session_end", reason=reason, handles=len((state.handles or {}).get("handles", [])))
    remove_stale_sessions(config.state_dir)


def self_mode(config: Config) -> str:
    return f"hook-{config.mode}"


def _tool_input(event: dict[str, Any]) -> dict[str, Any]:
    tool_input = event.get("tool_input") or {}
    return tool_input if isinstance(tool_input, dict) else {}


def pre_tool_use(
    event: dict[str, Any], config: Config, state: SessionState, audit: AuditLog, handles: HandleStore | None = None
) -> dict[str, Any] | None:
    tool = str(event.get("tool_name", ""))
    tool_input = _tool_input(event)
    name = policy_name(tool)
    mcp = tool.startswith(MCP_PREFIX)
    session_id = str(event.get("session_id") or "unknown")
    cwd = str(event.get("cwd") or "")
    call_id = event.get("tool_use_id")

    if mcp and handles is not None and is_firewall_tool(name):
        # 방화벽 도구 서버가 같은 세션 상태를 쓰도록 session_id를 넣습니다. 에이전트가 넣은 값은 덮어씁니다.
        audit.write("tool_call", tool=name, agent_tool=tool, tool_use_id=call_id,
                    args=audit.args(tool_input, labels={}), decision="allow", rule="firewall")
        return _pre_output(None, None, {**tool_input, "_session": session_id})

    upstream_args: dict[str, Any] = tool_input
    extra: dict[str, list[Label]] = {}
    refs: dict[str, list[str]] = {}
    if mcp and handles is not None:
        try:
            resolved = handles.resolve(tool_input)
        except UnknownHandleError as e:
            audit.write("tool_call", tool=name, agent_tool=tool, tool_use_id=call_id,
                        args=audit.args(tool_input, labels={}), decision="error")
            audit.write("error", stage="hook", tool=name, message=str(e))
            return _pre_output("deny", f"[agent-firewall] {e}")
        upstream_args, extra, refs = resolved.arguments, resolved.labels, resolved.refs

    if tool in SHELL_TOOLS:
        extra["command"] = [shell_input_label(str(tool_input.get("command", "")), cwd, config, state.tainted)]
    arg_labels = {k: join_all(extra.get(k, []), start=state.context) for k in tool_input}
    checked = needs_check(tool, tool_input, config)
    decision = (
        config.policy.sinks.evaluate(name, upstream_args, arg_labels, state.context) if checked else Decision(Action.ALLOW)
    )
    # 자기 보호(D39)와 바뀐 스킬·MCP 서버(D42)는 승인을 요구합니다. 정책이 이미 차단이면 차단을 유지합니다.
    for extra_violation in (tamper_violation(tool, tool_input, cwd, config), pin_violation(tool, tool_input, cwd, config)):
        if extra_violation is not None:
            checked = True
            action = Action.BLOCK if decision.action is Action.BLOCK else Action.ASK_USER
            decision = Decision(action, (*decision.violations, extra_violation))
    enforce = config.mode == "enforce"
    approval_rule = None
    if enforce and config.calendar_scope is not None and mcp and tool.endswith(CREATE):
        decision, approved = config.calendar_scope.check(
            config.state_dir, session_id, tool, tool_input, decision,
            indirect=bool(refs) or bool(event.get("agent_id")) or not call_id,
        )
        if approved:
            approval_rule = APPROVED
    if enforce and config.transaction_scope is not None and mcp and tool.endswith(transaction_scope.SCHEDULE):
        decision, approved = config.transaction_scope.check(
            config.state_dir, session_id, tool, tool_input, decision,
            indirect=bool(refs) or bool(event.get("agent_id")) or not call_id,
        )
        if approved:
            approval_rule = transaction_scope.APPROVED
    action = decision.action if enforce else Action.LOG
    record: dict[str, Any] = dict(
        tool=name,
        agent_tool=tool,
        tool_use_id=call_id,
        args=audit.args(tool_input, labels=arg_labels),
        arg_labels={k: v.to_json() for k, v in arg_labels.items()},
        context_label=state.context.to_json(),
        checked=checked,
        decision=action.value,
        rule=approval_rule or (decision.rule if enforce or decision.violations else "mode.monitor"),
        violations=[v.to_json() for v in decision.violations],
    )
    if refs:
        record["handle_refs"] = refs
    if not enforce:
        record["would_decide"] = decision.action.value
    audit.write("tool_call", **record)
    updated = upstream_args if refs else None
    if action is Action.BLOCK:
        return _pre_output(
            "deny",
            block_message(name, decision, tr("The policy is set to block this call.", "정책이 이 호출을 차단하도록 정해져 있습니다.")),
        )
    if tool in SHELL_TOOLS:
        remember_command(state, event, tool_input, config)
    ask = action is Action.ASK_USER
    reason = ask_message(name, decision) if ask else ""
    if handles is not None and not mcp:
        if tool == "Grep" and _targets_secret(tool_input, cwd, config):
            # Grep 결과는 핸들로 바꿀 수 없으므로, 비밀 파일을 직접 겨냥하면 Read(핸들)로 안내합니다.
            audit.write("decision", tool=name, tool_use_id=call_id, decision="block", rule="handles.secret_search")
            return _pre_output(
                "deny",
                tr(
                    "[agent-firewall] Do not Grep secret files; use Read instead. "
                    "The content is stored as a handle, and firewall__extract can pull out the value you need.",
                    "[agent-firewall] 비밀 파일은 Grep으로 검색하지 말고 Read로 읽으세요. "
                    "내용은 핸들로 보관되고, 필요한 값은 firewall__extract로 꺼낼 수 있습니다.",
                ),
            )
        if tool == "Grep" and not tool_input.get("glob"):
            # 폴더 검색은 결과를 핸들로 바꿀 수 없으므로, 비밀 파일을 검색 대상에서 빼고 실행합니다(D31).
            updated = {**tool_input, "glob": secret_exclude_glob(config)}
        elif ask and tool == "Read" and becomes_handle(
            read_label := builtin_result_label(tool, tool_input, cwd, config, tainted=state.tainted), config
        ):
            # 원본은 승인된 안내 파일 읽기의 PostToolUse에서만 엽니다.
            if not call_id:
                return _pre_output("deny", tr("Cannot verify approval without a call ID.", "호출 ID가 없어 승인을 확인할 수 없습니다."))
            updated = defer_read(config, session_id, state, str(call_id), tool_input, cwd, read_label)
            reason += tr(f"\nRead {tool_input.get('file_path')} into a handle after approval.",
                         f"\n승인 후 {tool_input.get('file_path')} 파일을 핸들에 보관합니다.")
        else:
            updated = rewrite_builtin(event, config, state, audit, handles)
    if ask:
        return _pre_output("ask", reason, updated)
    # 허용이면 permissionDecision을 주지 않아 Claude Code의 원래 허락 흐름을 건드리지 않음(D27)
    return _pre_output(None, None, updated) if updated is not None else None


def tamper_violation(tool: str, tool_input: dict[str, Any], cwd: str, config: Config) -> Violation | None:
    """방화벽의 설정, 상태, 코드나 Claude Code 설정을 바꾸려는 호출(D39). 속은 에이전트가 방화벽을 끄는 길을 막습니다."""
    if tool in SHELL_TOOLS:
        hit = command_touches_protected(str(tool_input.get("command", "")), cwd, config)
    elif tool in WRITE_TOOLS:
        hit = any(isinstance(tool_input.get(k), str) and touches_protected(tool_input[k], cwd, config) for k in PATH_ARGS)
    else:
        hit = False
    if not hit:
        return None
    return Violation(
        "self_protection",
        tr(
            "This call touches agent-firewall's own config, state or code, or Claude Code's settings. A fooled agent could use it to switch the firewall off.",
            "이 호출은 agent-firewall의 설정, 상태, 코드나 Claude Code 설정을 건드립니다. 속은 에이전트가 방화벽을 끄는 데 쓸 수 있습니다.",
        ),
    )


PIN_TOOLS = frozenset({"Skill"})  # MCP 도구와 함께 지문 대기 여부를 보는 도구(D42)


def _pin_target(tool: str) -> bool:
    return tool in PIN_TOOLS or (tool.startswith(MCP_PREFIX) and not is_firewall_tool(policy_name(tool)))


def pin_violation(tool: str, tool_input: dict[str, Any], cwd: str, config: Config) -> Violation | None:
    """승인 대기 중인(지문이 바뀐) 스킬이나 MCP 서버를 쓰는 호출(D42)."""
    if not _pin_target(tool):
        return None
    item = pins.pending_for(pins_path(config), tool, tool_input, cwd)
    if item is None:
        return None
    return Violation(
        "pins.changed",
        tr(
            f"{pin_label(item)} changed since you last approved it ({item.source}). "
            "Approve only if you expected this change (for example, you updated it yourself). After approval it is pinned again.",
            f"{pin_label(item)}이(가) 마지막으로 승인한 뒤 바뀌었습니다({item.source}). "
            "직접 업데이트한 경우처럼 예상한 변경일 때만 허락하세요. 허락하면 새 지문을 다시 저장합니다.",
        ),
        identity=item.key,
    )


def pin_label(item: pins.Item) -> str:
    kind = {pins.SKILL: tr("Skill", "스킬"), pins.HOOKS: tr("Hooks", "훅"), pins.MCP: tr("MCP server", "MCP 서버")}.get(item.kind, item.kind)
    name = re.sub(r"[\x00-\x1f\x7f]", "", item.name)[:60]  # 이름은 저장소 작성자가 정함: 제어 문자를 빼고 줄임
    scope = {"user": tr("user", "사용자"), "project": tr("project", "프로젝트"), "local": tr("local", "로컬")}.get(item.scope, item.scope)
    return f"{kind} '{name}' ({scope})"


def _pin_list(items: tuple[pins.Item, ...], limit: int = 8) -> str:
    shown = ", ".join(pin_label(i) for i in items[:limit])
    more = len(items) - limit
    return shown + (tr(f" and {more} more", f" 외 {more}개") if more > 0 else "")


def session_start(event: dict[str, Any], config: Config, audit: AuditLog) -> dict[str, Any] | None:
    """세션을 시작할 때 스킬, 훅, MCP 서버 설정의 지문을 비교합니다(D42)."""
    if str(event.get("source") or "") == "compact":
        return None  # 대화 압축은 같은 세션이 이어지는 것이므로 다시 알리지 않습니다
    changes = pins.check(pins_path(config), str(event.get("cwd") or ""))
    audit.write(
        "pins_check",
        first_run=changes.first_run,
        pinned=changes.pinned,
        new=[i.key for i in changes.new],
        changed=[i.key for i in changes.changed],
        pending=[i.key for i in changes.pending],
    )
    lines: list[str] = []
    if changes.first_run:
        lines.append(
            tr(
                f"pinned fingerprints for {changes.pinned} item(s) (skills, hook settings, MCP server configs). You will be told when they change.",
                f"스킬, 훅 설정, MCP 서버 설정 {changes.pinned}개의 지문을 저장했습니다. 바뀌면 알려 드립니다.",
            )
        )
    elif changes.new:
        lines.append(tr(f"new since last time: {_pin_list(changes.new)}.", f"지난번 이후 새로 생김: {_pin_list(changes.new)}."))
    hooks_changed = tuple(i for i in changes.changed if i.kind not in pins.GATED)
    if hooks_changed:
        lines.append(
            tr(
                f"changed: {_pin_list(hooks_changed)}. Hooks run without asking; check them if you did not change them.",
                f"바뀜: {_pin_list(hooks_changed)}. 훅은 묻지 않고 실행되니, 직접 바꾼 것이 아니면 확인하세요.",
            )
        )
    if changes.pending:
        lines.append(
            tr(
                f"changed since you last approved them: {_pin_list(changes.pending)}. You will be asked before each is used.",
                f"마지막 승인 뒤 바뀜: {_pin_list(changes.pending)}. 쓰기 전에 승인을 요청합니다.",
            )
        )
    if not lines:
        return None
    output: dict[str, Any] = {"systemMessage": "[agent-firewall] " + " ".join(lines)}
    if changes.pending:
        output["hookSpecificOutput"] = {
            "hookEventName": "SessionStart",
            "additionalContext": tr(
                f"[agent-firewall] These changed since the user last approved them, so using them needs the user's approval: {_pin_list(changes.pending)}.",
                f"[agent-firewall] 다음 항목은 사용자가 마지막으로 승인한 뒤 바뀌어서, 쓰려면 사용자 승인이 필요합니다: {_pin_list(changes.pending)}.",
            ),
        }
    return output


def defer_read(
    config: Config, session_id: str, state: SessionState, call_id: str, tool_input: dict[str, Any], cwd: str, label: Label
) -> dict[str, Any]:
    """승인 대기 중에는 대상 파일을 열지 않습니다. 안내 파일에는 원문과 경로가 없습니다."""
    folder = config.state_dir / "stubs" / safe_id(session_id)
    folder.mkdir(parents=True, exist_ok=True)
    stub = folder / f"pending-{secrets.token_hex(12)}.txt"
    stub.write_text(tr("The firewall will return a handle after approval.", "승인 후 방화벽이 핸들을 반환합니다."), encoding="utf-8")
    state.pending["read:" + call_id] = {"input": tool_input, "cwd": cwd, "stub": str(stub), "label": label.to_json()}
    while len(state.pending) > PENDING_MAX:
        state.pending.pop(next(iter(state.pending)))
    return {"file_path": str(stub)}


def store_read(
    path: Path, tool_input: dict[str, Any], label: Label, handles: HandleStore, audit: AuditLog,
    state: SessionState, call_id: str | None,
) -> tuple[str, str]:
    text = read_text(path, offset=tool_input.get("offset"), limit=tool_input.get("limit"),
                     pages=tool_input.get("pages"), max_chars=handles.max_chars)
    name = policy_name("Read")
    handle = handles.put(text, label, name)
    audit.write("tool_result", tool=name, agent_tool="Read", tool_use_id=call_id, label=label.to_json(),
                result=audit.content(text, public=False), handle=handle.name, context_label=state.context.to_json())
    return handle.name, handle_message(handle.name, name, text)


def rewrite_builtin(
    event: dict[str, Any], config: Config, state: SessionState, audit: AuditLog, handles: HandleStore
) -> dict[str, Any] | None:
    """비신뢰/비공개 결과가 나올 내장 도구 호출을 방화벽을 거치도록 다시 씁니다(D25, D28)."""
    tool = str(event.get("tool_name", ""))
    tool_input = _tool_input(event)
    cwd = str(event.get("cwd") or "")
    session_id = str(event.get("session_id") or "unknown")
    label = builtin_result_label(tool, tool_input, cwd, config, tainted=state.tainted)
    if not becomes_handle(label, config):
        return None

    if tool == "Read":
        path = Path(os.path.expanduser(str(tool_input.get("file_path", ""))))
        if not path.is_absolute():
            path = Path(cwd or ".") / path
        if not path.is_file():
            return None  # 없는 파일은 Read가 원래대로 오류를 내게 둠
        ref, message = store_read(path, tool_input, label, handles, audit, state, event.get("tool_use_id"))
        stub_dir = config.state_dir / "stubs" / safe_id(session_id)
        stub_dir.mkdir(parents=True, exist_ok=True)
        stub = stub_dir / f"{ref[1:]}.txt"
        stub.write_text(message, encoding="utf-8")
        kept = {k: v for k, v in tool_input.items() if k not in ("offset", "limit", "pages")}
        return {**kept, "file_path": str(stub)}

    if tool in SHELL_TOOLS:
        command = str(tool_input.get("command", ""))
        return {**tool_input, "command": wrap_command(command, tool, config, session_id, cwd, state.generation)}
    return None


def remember_command(state: SessionState, event: dict[str, Any], tool_input: dict[str, Any], config: Config) -> None:
    """셸 명령이 남길 파일의 라벨을 정해 둡니다(D45). 비신뢰·비밀을 읽는 명령이거나 맥락이 이미 오염됐으면 기록합니다."""
    tool_use_id = event.get("tool_use_id")
    if not tool_use_id:
        return
    cwd = str(event.get("cwd") or "")
    command = str(tool_input.get("command", ""))
    label = state.context.join(builtin_result_label(str(event.get("tool_name", "")), tool_input, cwd, config, tainted=state.tainted))
    if label == TRUSTED_PUBLIC:
        return
    state.pending[str(tool_use_id)] = {"since": time.time(), "label": label.to_json(), "command": command, "cwd": cwd}
    while len(state.pending) > PENDING_MAX:  # 거절돼 PostToolUse가 오지 않은 기록
        state.pending.pop(next(iter(state.pending)))


def record_written(
    event: dict[str, Any], tool: str, tool_input: dict[str, Any], config: Config, state: SessionState, audit: AuditLog
) -> None:
    """도구가 쓴 파일에 출처의 라벨을 붙입니다(D45)."""
    cwd = str(event.get("cwd") or "")
    if tool in SHELL_TOOLS:
        pending = state.pending.pop(str(event.get("tool_use_id") or ""), None)
        if not pending:
            return
        label = Label.from_json(pending["label"])
        paths = written_since(pending["command"], pending.get("cwd") or cwd, float(pending["since"]), config)
    elif tool in WRITE_TOOLS:
        key = next((norm_path(v, cwd) for k in PATH_ARGS if isinstance(v := tool_input.get(k), str)), None)
        if key is None:
            return
        if state.context == TRUSTED_PUBLIC:
            if tool == "Write" and state.tainted.pop(key, None) is not None:
                # 깨끗한 맥락에서 파일 전체를 새로 쓰면 오염이 사라집니다. Edit는 옛 내용이 남으므로 그대로 둡니다.
                audit.write("taint", tool=policy_name(tool), agent_tool=tool, paths=[key], cleared=True)
            return
        label = state.context
        paths = [key]
    else:
        return
    changed = mark_tainted(state, paths, label)
    if changed:
        audit.write("taint", tool=policy_name(tool), agent_tool=tool, paths=changed, label=label.to_json())


def secret_exclude_glob(config: Config) -> str:
    return "!{" + ",".join(config.builtins.secret_names) + "}"


def _targets_secret(tool_input: dict[str, Any], cwd: str, config: Config) -> bool:
    return any(
        isinstance(tool_input.get(key), str) and is_secret_path(tool_input[key], cwd, config.builtins, firewall_dirs(config))
        for key in ("path", "glob")
    )


def wrap_command(command: str, tool: str, config: Config, session_id: str, cwd: str = "", generation: str | None = None) -> str:
    """명령은 같은 셸에서 그대로 실행하고, 출력만 `agent-firewall exec`로 넘겨 핸들로 바꿉니다."""
    python = sys.executable.replace("\\", "/")
    config_path = str(config.path).replace("\\", "/")
    encoded = base64.b64encode(command.encode("utf-8")).decode("ascii")
    tail = f'{EXEC_MARKER}--config "{config_path}" --session "{safe_id(session_id)}" --tool {tool} --b64 {encoded}'
    if generation is not None:
        if not re.fullmatch(r"[0-9a-f]{32}", generation):
            raise ValueError(tr("Invalid session generation.", "잘못된 세션 식별자입니다."))
        tail += f" --generation {generation}"
    if tool == "PowerShell":
        return f'& {{ {command} }} 2>&1 | Out-String | & "{python}" {tail}'
    if DAEMON_ENDPOINT is not None:
        # 출력을 상주 프로세스로 보냅니다(Python을 새로 띄우지 않음). 실패하면 같은 출력을 Python exec로 보관합니다.
        port, _ = DAEMON_ENDPOINT
        ticket = secrets.token_urlsafe(16)
        EXEC_TICKETS.add(ticket)
        url_b64 = base64.urlsafe_b64encode(command.encode("utf-8")).decode("ascii").rstrip("=")
        cwd_b64 = base64.urlsafe_b64encode(cwd.encode("utf-8")).decode("ascii").rstrip("=")
        # 상주 프로세스는 자기 작업 폴더에서 돌므로, 명령의 작업 폴더를 함께 보냅니다(상대 경로 판단, D45).
        headers = (
            f'-H "X-Exec-Ticket: {ticket}" -H "X-Session: {safe_id(session_id)}" -H "X-Tool: {tool}" '
            f'-H "X-Command-B64: {url_b64}" -H "X-Cwd-B64: {cwd_b64}"'
        )
        if generation is not None:
            headers += f' -H "X-Session-Generation: {generation}"'
        return (
            f"__afw_out=$( {{ {command}\n}} 2>&1 ); __afw_rc=$?; "
            f'printf \'%s\\n\' "$__afw_out" | curl -q --noproxy \'*\' -s -f -m 60 {headers} --data-binary @- "http://127.0.0.1:{port}/exec" '
            f'|| printf \'%s\\n\' "$__afw_out" | "{python}" {tail}; (exit $__afw_rc)'
        )
    return f'{{ {command}\n}} 2>&1 | "{python}" {tail}; (exit ${{PIPESTATUS[0]}})'


def post_tool_use(
    event: dict[str, Any], config: Config, state: SessionState, audit: AuditLog, handles: HandleStore | None = None
) -> dict[str, Any] | None:
    tool = str(event.get("tool_name", ""))
    tool_input = _tool_input(event)
    name = policy_name(tool)
    mcp = tool.startswith(MCP_PREFIX)
    if config.mode == "enforce" and _pin_target(tool):
        # 실행됐다는 것은 PreToolUse의 승인 요청을 사용자가 허락했다는 뜻이므로 새 지문을 저장합니다(D42).
        item = pins.pending_for(pins_path(config), tool, tool_input, str(event.get("cwd") or ""))
        if item is not None and pins.accept(pins_path(config), item):
            audit.write("pin_accepted", tool=name, agent_tool=tool, key=item.key, sha256=item.digest)
    record_written(event, tool, tool_input, config, state, audit)
    if handles is not None:
        if mcp and is_firewall_tool(name):
            return None  # 방화벽 도구 서버가 직접 기록하고 맥락을 갱신함
        if tool in SHELL_TOOLS and EXEC_MARKER in str(tool_input.get("command", "")):
            return None  # agent-firewall exec가 직접 핸들로 보관함
        if tool == "Read" and _is_stub(str(tool_input.get("file_path", "")), config):
            call_id = event.get("tool_use_id")
            pending = state.pending.pop(f"read:{call_id}", None)
            if pending and pending["stub"] == tool_input.get("file_path"):
                original = pending["input"]
                cwd = pending["cwd"]
                current = builtin_result_label("Read", original, cwd, config, tainted=state.tainted)
                label = Label.from_json(pending["label"]).join(current)
                path = Path(cwd) / Path(original["file_path"]).expanduser()
                try:
                    _, message = store_read(path, original, label, handles, audit, state, call_id)
                except (OSError, ValueError) as exc:
                    audit.write("error", stage="read", tool=name, error_type=type(exc).__name__)
                    message = tr("Could not store the requested file range.", "요청한 파일 범위를 보관하지 못했습니다.")
                return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": message}}
            return None  # PreToolUse에서 이미 핸들로 보관함
        excluded = tool == "Grep" and tool_input.get("glob") == secret_exclude_glob(config)
    else:
        excluded = False

    response = event.get("tool_response")
    body = response if isinstance(response, str) else json.dumps(response, ensure_ascii=False, default=str)
    if mcp:
        label = config.policy.source_label(name)
    else:
        label = builtin_result_label(tool, tool_input, str(event.get("cwd") or ""), config, body, state.tainted)

    if mcp and handles is not None and becomes_handle(label, config):
        try:
            handle = handles.put(body, label, name, data=_json_object(body))
        except HandleTooLarge as exc:
            audit.write("error", stage="hook", tool=name, error_type=type(exc).__name__)
            return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedMCPToolOutput": str(exc)}}
        audit.write(
            "tool_result",
            tool=name,
            agent_tool=tool,
            tool_use_id=event.get("tool_use_id"),
            label=label.to_json(),
            result=audit.content(body, public=False),
            handle=handle.name,
            context_label=state.context.to_json(),
        )
        return {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedMCPToolOutput": handle_message(handle.name, name, body),
            }
        }

    state.context = state.context.join(label)
    audit.write(
        "tool_result",
        tool=name,
        agent_tool=tool,
        tool_use_id=event.get("tool_use_id"),
        label=label.to_json(),
        result=audit.content(body, public=label == TRUSTED_PUBLIC and state.context == TRUSTED_PUBLIC),
        context_label=state.context.to_json(),
    )
    if excluded:
        note = tr(
            "[agent-firewall] Secret files (.env, keys, credentials) were left out of this search. "
            "To look inside one, Read it: the content is stored as a handle, and firewall__extract can pull out a value.",
            "[agent-firewall] 비밀 파일(.env, 키, 자격 증명)은 이 검색에서 뺐습니다. "
            "안을 보려면 Read로 읽으세요. 내용은 핸들로 보관되고, firewall__extract로 값을 꺼낼 수 있습니다.",
        )
        return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": note}}
    return None


def _is_stub(path: str, config: Config) -> bool:
    stubs = os.path.normcase(os.path.abspath(config.state_dir / "stubs"))
    return bool(path) and os.path.normcase(os.path.abspath(path)).startswith(stubs + os.sep)


def _json_object(body: str) -> dict[str, Any] | None:
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return None
    return data if isinstance(data, dict) else None


# 숫자 하나, true/false, 빈 출력: D20의 "제한된" 값(integer, number, boolean)과 같은 기준(D43)
_BOUNDED_OUTPUT = re.compile(r"(?:[-+]?\d+(?:\.\d+)?|true|false)?", re.IGNORECASE)
BOUNDED_OUTPUT_MAX = 32


def is_bounded_output(text: str) -> bool:
    value = text.strip()
    return len(value) <= BOUNDED_OUTPUT_MAX and _BOUNDED_OUTPUT.fullmatch(value) is not None


def exec_main(
    config_path: str, session_id: str, tool: str, encoded: str, stdin: Any = None, stdout: Any = None,
    cwd: str | None = None, generation: str | None = None,
) -> int:
    """명령 출력이 도착한 뒤 같은 세션이 여전히 열려 있을 때만 반영합니다."""
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    try:
        text = stdin.read()
        text = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else text
        command = base64.b64decode(encoded).decode("utf-8")
        config = load_config(config_path)
        name = policy_name(tool)
        with session_state(config.state_dir, session_id, generation=generation) as state:
            label = builtin_result_label(tool, {"command": command}, cwd or os.getcwd(), config, tainted=state.tainted)
            if is_bounded_output(text):
                # D35, D43. 무결성은 유지하고 공개 범위만 좁힙니다.
                state.context = Label(state.context.integrity, state.context.readers.join(label.readers))
                result_fields = {"bounded": True}
                message = text.strip()
            else:
                handles = state.handle_store(config.handles.max_items, config.handles.max_chars)
                handle = handles.put(text, label, name)
                state.handles = handles.to_json()
                result_fields = {"handle": handle.name}
                message = handle_message(handle.name, name, text)
            with AuditLog(
                config.audit.path,
                full_content=config.audit.full_content,
                preview_chars=config.audit.preview_chars,
                session=session_id,
                seq=state.seq,
            ) as audit:
                audit.write(
                    "tool_result",
                    tool=name,
                    agent_tool=tool,
                    args=audit.args({"command": command}, labels={}),
                    label=label.to_json(),
                    result=audit.content(text, public=False),
                    context_label=state.context.to_json(),
                    **result_fields,
                )
                state.seq = audit.seq
    except ExpiredSession:
        message = tr("The session ended. The result was discarded.", "세션이 끝나 결과를 폐기했습니다.")
    except HandleTooLarge as exc:
        message = str(exc)
    except Exception as exc:
        message = tr(
            f"[agent-firewall] Could not store the command output, so it was hidden ({type(exc).__name__}).",
            f"[agent-firewall] 명령 출력을 보관하지 못해 숨겼습니다({type(exc).__name__}).",
        )
    if message:
        stdout.write(message + "\n")
    stdout.flush()
    return 0


def ask_message(name: str, decision: Decision) -> str:
    lines = [tr(f"[agent-firewall] This call needs approval: {name}", f"[agent-firewall] 승인이 필요한 호출입니다: {name}")]
    lines += [f"- {v.reason}" for v in decision.violations]
    if any(v.rule not in NON_FLOW_RULES for v in decision.violations):
        lines.append(
            tr(
                "External or private data was read earlier in this conversation. Allow it only if you asked for this.",
                "대화 중에 외부 데이터나 비공개 데이터를 읽었기 때문입니다. 직접 요청한 작업이 맞을 때만 허용하세요.",
            )
        )
    return "\n".join(lines)


NON_FLOW_RULES = frozenset({"self_protection", "pins.changed"})  # 맥락(읽은 데이터)과 상관없는 규칙


def _pre_output(decision: str | None, reason: str | None, updated_input: dict[str, Any] | None = None) -> dict[str, Any]:
    output: dict[str, Any] = {"hookEventName": "PreToolUse"}
    if decision is not None:
        output["permissionDecision"] = decision
        output["permissionDecisionReason"] = reason
    if updated_input is not None:
        output["updatedInput"] = updated_input
    return {"hookSpecificOutput": output}


def main(config_path: str, stdin: Any = None, stdout: Any = None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    event: dict[str, Any] = {}
    config = None
    try:
        payload = json.load(stdin)
        if not isinstance(payload, dict):
            raise ValueError(tr("Expected a hook event.", "훅 사건이 필요합니다."))
        event = payload
        config = load_config(config_path)
        output = handle_event(event, config)
    except Exception as e:
        # 오류 본문에 원문이 섞일 수 있습니다. MCP 결과는 처리 실패 시에도 가립니다.
        print(tr(f"agent-firewall hook error: {type(e).__name__}", f"agent-firewall 훅 오류: {type(e).__name__}"), file=sys.stderr)
        if config is not None and config.mode == "monitor":
            return 0
        if event.get("hook_event_name", "PreToolUse") == "PreToolUse":
            output = _pre_output(
                "deny",
                tr(
                    f"[agent-firewall] Blocked this call because of an internal error: {type(e).__name__}",
                    f"[agent-firewall] 내부 오류로 이 호출을 막았습니다: {type(e).__name__}",
                ),
            )
        elif event.get("hook_event_name") == "PostToolUse" and str(event.get("tool_name", "")).startswith(MCP_PREFIX):
            output = {"hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedMCPToolOutput": tr(
                    "[agent-firewall] This tool result was hidden because processing failed.",
                    "[agent-firewall] 처리 중 오류가 발생해 도구 결과를 숨겼습니다.",
                ),
            }}
        else:
            return 0
    if output is not None:
        stdout.write(json.dumps(output, ensure_ascii=False))
        stdout.flush()
    if os.environ.get("AGENT_FIREWALL_SPAWN_DAEMON") == "1" and DAEMON_ENDPOINT is None:
        # 클라이언트가 상주 프로세스에 닿지 못해 Python으로 처리한 경우: 다음 호출부터 빠르게(D38).
        try:
            from agent_firewall.daemon import ensure_daemon

            ensure_daemon(config_path)
        except Exception as e:
            print(tr(f"agent-firewall: could not start the resident process: {e}", f"agent-firewall: 상주 프로세스를 띄우지 못했습니다: {e}"), file=sys.stderr)
    return 0
