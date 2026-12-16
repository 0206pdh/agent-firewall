"""실행 진입점: `agent-firewall --config config.yaml` (stdio MCP 서버)."""

from __future__ import annotations

import argparse
import asyncio
import sys

from mcp.server.stdio import stdio_server

from agent_firewall import __version__
from agent_firewall.i18n import tr
from agent_firewall.config import ConfigError, load_config
from agent_firewall.proxy import FirewallProxy


async def serve(proxy: FirewallProxy) -> None:
    async with stdio_server() as (read_stream, write_stream):
        await proxy.server.run(read_stream, write_stream, proxy.server.create_initialization_options())


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["hook"]:
        return hook_main(argv[1:])
    if argv[:1] == ["exec"]:
        return exec_main(argv[1:])
    if argv[:1] == ["tools"]:
        return tools_main(argv[1:])

    parser = argparse.ArgumentParser(prog="agent-firewall", description="MCP proxy firewall (stdio). Hook mode: agent-firewall hook --config <file>; tool server: agent-firewall tools --config <file>")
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

    asyncio.run(serve(FirewallProxy(config)))
    return 0


def hook_main(argv: list[str]) -> int:
    """Claude Code 훅: 사건 JSON을 표준 입력으로 받고 결과 JSON을 표준 출력으로 씁니다(D26)."""
    from agent_firewall import hooks

    parser = argparse.ArgumentParser(prog="agent-firewall hook", description="Claude Code PreToolUse/PostToolUse hook")
    parser.add_argument("--config", "-c", required=True, help="config file (YAML)")
    args = parser.parse_args(argv)
    return hooks.main(args.config)


def tools_main(argv: list[str]) -> int:
    """훅 모드의 방화벽 도구 서버(firewall__extract/show/reveal). 훅과 세션 상태를 함께 씁니다(D28)."""
    parser = argparse.ArgumentParser(prog="agent-firewall tools", description="firewall tool MCP server for hook mode (stdio)")
    parser.add_argument("--config", "-c", required=True, help="hook-mode config file (YAML)")
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as e:
        print(tr(f"agent-firewall: config error: {e}", f"agent-firewall: 설정 오류: {e}"), file=sys.stderr)
        return 2
    if not config.handles.enabled:
        print(tr("agent-firewall: config error: tools needs handles.enabled: true.", "agent-firewall: 설정 오류: tools는 handles.enabled: true가 필요합니다."), file=sys.stderr)
        return 2
    asyncio.run(serve(FirewallProxy(config, session_backed=True)))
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
