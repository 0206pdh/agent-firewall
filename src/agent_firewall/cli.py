"""실행 진입점: `agent-firewall --config config.yaml` (stdio MCP 서버)."""

from __future__ import annotations

import argparse
import asyncio
import sys

from mcp.server.stdio import stdio_server

from agent_firewall import __version__
from agent_firewall.config import ConfigError, load_config
from agent_firewall.proxy import FirewallProxy


async def serve(proxy: FirewallProxy) -> None:
    async with stdio_server() as (read_stream, write_stream):
        await proxy.server.run(read_stream, write_stream, proxy.server.create_initialization_options())


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["hook"]:
        return hook_main(argv[1:])

    parser = argparse.ArgumentParser(prog="agent-firewall", description="MCP 프록시 방화벽 (stdio). 훅 모드: agent-firewall hook --config <파일>")
    parser.add_argument("--config", "-c", required=True, help="설정 파일(YAML) 경로")
    parser.add_argument("--check", action="store_true", help="설정만 검증하고 종료")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as e:
        print(f"agent-firewall: 설정 오류: {e}", file=sys.stderr)
        return 2

    if args.check:
        print(f"설정이 올바릅니다: {config.path}", file=sys.stderr)
        return 0

    asyncio.run(serve(FirewallProxy(config)))
    return 0


def hook_main(argv: list[str]) -> int:
    """Claude Code 훅: 사건 JSON을 표준 입력으로 받고 결과 JSON을 표준 출력으로 씁니다(D26)."""
    from agent_firewall import hooks

    parser = argparse.ArgumentParser(prog="agent-firewall hook", description="Claude Code PreToolUse/PostToolUse 훅")
    parser.add_argument("--config", "-c", required=True, help="설정 파일(YAML) 경로")
    args = parser.parse_args(argv)
    return hooks.main(args.config)


if __name__ == "__main__":
    sys.exit(main())
