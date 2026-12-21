"""실행 진입점.

- `agent-firewall --config <파일>`: MCP 프록시(stdio)
- `agent-firewall hook [--config <파일>]`: Claude Code 훅(D26)
- `agent-firewall tools [--config <파일>]`: 훅 모드의 방화벽 도구 MCP 서버(D28)
- `agent-firewall init`: 기본 설정을 ~/.agent-firewall에 복사해 고쳐 쓰게 함(D31)
훅은 도구 호출마다 실행되므로 MCP 패키지는 필요할 때만 불러옵니다.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from typing import TYPE_CHECKING

from agent_firewall import __version__
from agent_firewall.config import USER_CONFIG, ConfigError, bundled_config_path, load_config, resolve_config_path
from agent_firewall.i18n import tr

if TYPE_CHECKING:
    from agent_firewall.proxy import FirewallProxy


async def serve(proxy: FirewallProxy) -> None:
    from mcp.server.stdio import stdio_server

    async with stdio_server() as (read_stream, write_stream):
        await proxy.server.run(read_stream, write_stream, proxy.server.create_initialization_options())


def _utf8_stdio() -> None:
    """표준 입출력을 UTF-8로 고정합니다(D40). Windows는 콘솔 밖에서도 로캘 인코딩(한국어판은 CP949)을 써서,
    Claude Code가 UTF-8로 주고받는 훅 JSON과 핸들 안내문의 한글이 깨집니다."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and (getattr(stream, "encoding", "") or "").lower().replace("-", "") != "utf8":
            stream.reconfigure(encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    _utf8_stdio()
    argv = sys.argv[1:] if argv is None else argv
    commands = {"hook": hook_main, "exec": exec_main, "tools": tools_main, "init": init_main, "daemon": daemon_main}
    if argv[:1] and argv[0] in commands:
        return commands[argv[0]](argv[1:])

    parser = argparse.ArgumentParser(
        prog="agent-firewall",
        description=(
            "Deterministic data-flow firewall for AI agents. "
            "MCP proxy: agent-firewall --config <file>. Claude Code: agent-firewall hook | tools | init."
        ),
    )
    parser.add_argument("--config", "-c", required=True, help="config file (YAML)")
    parser.add_argument("--check", action="store_true", help="validate the config and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as e:
        print(tr(f"agent-firewall: config error: {e}", f"agent-firewall: 설정 오류: {e}"), file=sys.stderr)
        return 2

    if args.check:
        print(tr(f"Config is valid: {config.path}", f"설정이 올바릅니다: {config.path}"), file=sys.stderr)
        return 0

    import asyncio

    from agent_firewall.proxy import FirewallProxy

    asyncio.run(serve(FirewallProxy(config)))
    return 0


def _config_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        "-c",
        help="config file (YAML). Default: $AGENT_FIREWALL_CONFIG, then ~/.agent-firewall/config.yaml, then the bundled default",
    )


def hook_main(argv: list[str]) -> int:
    """Claude Code 훅: 사건 JSON을 표준 입력으로 받고 결과 JSON을 표준 출력으로 씁니다(D26)."""
    from agent_firewall import hooks

    parser = argparse.ArgumentParser(prog="agent-firewall hook", description="Claude Code PreToolUse/PostToolUse hook")
    _config_arg(parser)
    args = parser.parse_args(argv)
    return hooks.main(str(resolve_config_path(args.config)))


def tools_main(argv: list[str]) -> int:
    """훅 모드의 방화벽 도구 서버(firewall__extract/show/reveal). 훅과 세션 상태를 함께 씁니다(D28)."""
    parser = argparse.ArgumentParser(prog="agent-firewall tools", description="firewall tool MCP server for hook mode (stdio)")
    _config_arg(parser)
    args = parser.parse_args(argv)
    try:
        config = load_config(resolve_config_path(args.config))
    except ConfigError as e:
        print(tr(f"agent-firewall: config error: {e}", f"agent-firewall: 설정 오류: {e}"), file=sys.stderr)
        return 2
    if not config.handles.enabled:
        print(
            tr("agent-firewall: config error: tools needs handles.enabled: true.", "agent-firewall: 설정 오류: tools는 handles.enabled: true가 필요합니다."),
            file=sys.stderr,
        )
        return 2
    import asyncio

    from agent_firewall.proxy import FirewallProxy

    asyncio.run(serve(FirewallProxy(config, session_backed=True)))
    return 0


def init_main(argv: list[str]) -> int:
    """기본 설정과 정책을 ~/.agent-firewall에 복사합니다. 이미 있으면 덮어쓰지 않습니다."""
    parser = argparse.ArgumentParser(prog="agent-firewall init", description="copy the default config and policy to ~/.agent-firewall")
    parser.add_argument("--force", action="store_true", help="overwrite existing files")
    args = parser.parse_args(argv)
    source = bundled_config_path().parent
    USER_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    for name in ("config.yaml", "policy.yaml"):
        target = USER_CONFIG.parent / name
        if target.exists() and not args.force:
            print(tr(f"exists, kept: {target}", f"이미 있어 그대로 둠: {target}"))
            continue
        shutil.copyfile(source / name, target)
        print(tr(f"wrote: {target}", f"만듦: {target}"))
    print(tr("Edit these files to change the policy. The hook picks them up on the next tool call.", "이 파일을 고치면 다음 도구 호출부터 반영됩니다."))
    return 0


def daemon_main(argv: list[str]) -> int:
    """상주 프로세스(D38). 보통은 훅이 필요할 때 스스로 띄웁니다."""
    parser = argparse.ArgumentParser(prog="agent-firewall daemon", description="resident hook server on 127.0.0.1 (started automatically by the hook client)")
    _config_arg(parser)
    parser.add_argument("--idle", type=float, default=1800, help="seconds without requests before exiting")
    args = parser.parse_args(argv)
    from agent_firewall.daemon import serve

    serve(resolve_config_path(args.config), idle_seconds=args.idle)
    return 0


def exec_main(argv: list[str]) -> int:
    """훅이 감싼 셸 명령의 출력을 핸들로 바꿉니다(D28). 사람이 직접 부르는 명령이 아닙니다."""
    from agent_firewall import hooks

    parser = argparse.ArgumentParser(prog="agent-firewall exec")
    parser.add_argument("--config", required=True)
    parser.add_argument("--session", required=True)
    parser.add_argument("--tool", required=True)
    parser.add_argument("--b64", required=True, help="original command (base64)")
    args = parser.parse_args(argv)
    return hooks.exec_main(args.config, args.session, args.tool, args.b64)


if __name__ == "__main__":
    sys.exit(main())
