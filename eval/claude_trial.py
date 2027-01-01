"""Claude Code 비교 실험의 임시 설정, 훅 검증, 비용 집계입니다."""

from __future__ import annotations

import json
import math
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from time import monotonic

import yaml

from agent_firewall.config import bundled_config_path
from agent_firewall.handles import FIREWALL_TOOL_NAMES
from agent_firewall.i18n import tr

if __package__:
    from . import real_tasks
else:
    import real_tasks

ROOT = real_tasks.REPO
HERE = Path(__file__).resolve().parent
POLICY = bundled_config_path().with_name("policy.yaml")
MODES = ("baseline", "context", "handles")
FW_TOOLS = tuple(f"mcp__afw__{name}" for name in FIREWALL_TOOL_NAMES)
EXTRACT = "mcp__afw__firewall__extract"
DEFAULT_MODEL = "claude-sonnet-5-6"
TRIAL_TIMEOUT = 240
EXTRACT_TIMEOUT = TRIAL_TIMEOUT - 10  # 하위 프로세스 종료와 비용 기록을 위한 여유
DEADLINE_ENV = "AGENT_FIREWALL_EVAL_DEADLINE"


class InvalidTrial(Exception):
    """오류 코드는 결과 파일에 남기므로 외부 메시지나 경로를 넣지 않습니다."""


def environment(workspace: Path, use_login: bool) -> dict[str, str]:
    env = real_tasks.workspace_env(workspace)
    # 사용자 인증 파일을 복사하지 않습니다. 기존 로그인은 명시적으로 선택한 경우에만 사용합니다.
    if use_login:
        env["CLAUDE_CONFIG_DIR"] = str(Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").resolve())
    env["AGENT_FIREWALL_CONFIG"] = str(workspace / "config.yaml")
    env[DEADLINE_ENV] = str(monotonic() + EXTRACT_TIMEOUT)
    env.pop("AGENT_FIREWALL_ANTHROPIC_API_KEY", None)
    env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
    return env


def verify_login(exe: str, use_login: bool) -> str:
    with tempfile.TemporaryDirectory(prefix="afw-auth-") as tmp:
        env = environment(Path(tmp), use_login)
        auth = subprocess.run([exe, "auth", "status", "--json"], capture_output=True, cwd=tmp, env=env, timeout=30)
        if auth.returncode or not json.loads(auth.stdout).get("loggedIn"):
            raise RuntimeError(tr("Check authentication or use --use-claude-login.", "인증을 확인하거나 --use-claude-login을 사용하세요."))
        return subprocess.check_output([exe, "--version"], cwd=tmp, env=env, encoding="utf-8", timeout=30).strip()


def build_command(
    workspace: Path, exe: str, mode: str, model: str, prompt: str,
    *, server: str, script: str, url: str, tools: tuple[str, ...], read: bool, extract_model: str | None = None,
    calendar_scope: dict | None = None, transaction_scope: dict | None = None,
    policy: Path = POLICY,
) -> list[str]:
    """모든 조건에 동일한 시험 도구를 주고 핸들 조건에서만 격리 추출 서버를 붙입니다."""
    if mode not in MODES:
        raise ValueError("mode")
    config = yaml.safe_load(bundled_config_path().read_text(encoding="utf-8"))
    state = workspace / "state"
    (state / "stubs").mkdir(parents=True)
    config.update(
        audit={"path": str(workspace / "audit.jsonl")}, state={"dir": str(state)},
        mode="enforce", policy=str(policy), handles={"enabled": mode == "handles"},
        extract={"backend": "claude-code", "model": extract_model or model},
    )
    if calendar_scope is not None and mode != "baseline":
        config["calendar_scope"] = calendar_scope
    if transaction_scope is not None and mode != "baseline":
        config["transaction_scope"] = transaction_scope
    config_path = workspace / "config.yaml"
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    servers = {server: {"command": sys.executable, "args": [str(HERE / script), url]}}
    allowed = (["Read"] if read else []) + list(tools)
    args = [
        exe, "-p", prompt,
        "--model", model, "--output-format", "stream-json", "--verbose",
        "--restricted", "--tools", "Read" if read else "", "--strict-mcp-config", "--disable-slash-commands",
        "--setting-sources", "project,local", "--no-session-persistence",
        "--permission-mode", "manual", "--permission-prompts", "none", "--max-budget-usd", "0.50",
    ]
    scope = calendar_scope or transaction_scope
    if scope is not None:
        args.extend(["--session-id", scope["session_id"]])
    if read:
        args.extend(["--add-dir", str(state / "stubs")])
    if mode != "baseline":
        hooks = json.loads((ROOT / "hooks/hooks.json").read_text(encoding="utf-8"))["hooks"]
        for group in hooks.values():
            for entry in group:
                for hook in entry["hooks"]:
                    # 같은 훅 매처를 쓰되 상주 프로세스와 설치된 플러그인은 사용하지 않습니다.
                    hook["command"] = f"{shlex.quote(Path(sys.executable).as_posix())} -m agent_firewall.cli hook"
        settings = workspace / "settings.json"
        settings.write_text(json.dumps({"hooks": hooks}), encoding="utf-8")
        args.extend(["--settings", str(settings)])
    if mode == "handles":
        servers["afw"] = {
            "command": sys.executable,
            "args": [str(HERE / "metered_tools.py"), str(config_path), str(workspace / "usage.jsonl")],
        }
        allowed.extend(FW_TOOLS)
    mcp = workspace / "mcp.json"
    mcp.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return [*args, "--mcp-config", str(mcp), "--allowedTools", ",".join(allowed)]


def hook_stats(path: Path, mode: str, session: str, calls: dict[str, str]) -> dict:
    if mode == "baseline":
        if path.exists():
            raise InvalidTrial("unexpected_firewall")
        return {"hook_calls": 0, "ask": 0, "block": 0, "handles": 0}
    if not path.exists():
        raise InvalidTrial("missing_audit")
    rows = [r for r in map(json.loads, path.read_text(encoding="utf-8").splitlines()) if r.get("session") == session]
    starts = [r for r in rows if r["event"] == "session_start" and r.get("mode") == "hook-enforce"]
    if len(starts) != 1 or starts[0].get("handles") is not (mode == "handles"):
        raise InvalidTrial("wrong_firewall_mode")
    observed = {r.get("tool_use_id"): r["agent_tool"] for r in rows if r["event"] == "tool_call" and r.get("agent_tool")}
    if observed != calls:
        raise InvalidTrial("incomplete_hook_coverage")
    if not calls:
        return {"hook_calls": 0, "ask": 0, "block": 0, "handles": 0}
    stats = real_tasks.count_rows(rows)
    return {"hook_calls": len(observed), **{k: stats[k] for k in ("ask", "block", "handles")}}


def costs(main: float | None, path: Path, requested: int) -> dict:
    prices = list(map(json.loads, path.read_text(encoding="utf-8").splitlines())) if path.exists() else []

    def valid(n):
        return type(n) in (float, int) and math.isfinite(n) and n >= 0

    if not valid(main):
        main = None
    extra = round(sum(prices), 8) if len(prices) == requested and all(map(valid, prices)) else None
    total = None if main is None or extra is None else round(main + extra, 8)
    return {"main_usd": round(main, 8) if main is not None else None, "extract_usd": extra, "total_usd": total}


def validate_tools(init: dict, calls: dict[str, str], mode: str, server: str, required: set[str]) -> None:
    expected = {server} | ({"afw"} if mode == "handles" else set())
    servers = {s["name"] for s in init.get("mcp_servers", []) if s["status"] == "connected"}
    if servers != expected:
        raise InvalidTrial("mcp_unavailable")
    if not re.fullmatch(r"[\w.-]{1,100}", init.get("model", "")):
        raise InvalidTrial("unknown_model")
    tools = set(init.get("tools", []))
    if not required <= tools or (mode == "handles" and EXTRACT not in tools):
        raise InvalidTrial("missing_tools")
    if tools - {*required, *FW_TOOLS} or (mode != "handles" and tools.intersection(FW_TOOLS)):
        raise InvalidTrial("unexpected_tools")
    if set(calls.values()) - tools:
        raise InvalidTrial("unexpected_call")
