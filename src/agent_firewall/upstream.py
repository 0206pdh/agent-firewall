"""상위 MCP 서버 실행과 연결, 도구 목록 합치기.

도구 이름은 `<서버>__<도구>`로 바꿉니다(05_결정기록 D3).
"""

from __future__ import annotations

import os
from contextlib import AsyncExitStack
from typing import Any

from mcp import Client, StdioServerParameters
from mcp.types import CallToolResult, Tool

from agent_firewall.i18n import tr
from agent_firewall.config import SEPARATOR, UpstreamConfig

_MAX_PAGES = 100


class UnknownToolError(LookupError):
    pass


def split_tool_name(name: str) -> tuple[str, str]:
    """첫 번째 `__` 기준으로 나눕니다. 서버 이름에는 `__`가 없으므로 원래 도구 이름의 `__`는 보존됩니다."""
    server, sep, tool = name.partition(SEPARATOR)
    if not sep or not server or not tool:
        raise UnknownToolError(
            tr(f"Tool names must look like '<server>{SEPARATOR}<tool>': {name}", f"도구 이름은 '<서버>{SEPARATOR}<도구>' 형식이어야 합니다: {name}")
        )
    return server, tool


class Upstreams:
    """설정된 상위 서버들을 stdio로 띄우고 연결을 보관합니다. `async with`로 씁니다."""

    def __init__(self, configs: dict[str, UpstreamConfig]):
        self.configs = configs
        self.clients: dict[str, Client] = {}
        self._stack: AsyncExitStack | None = None

    async def __aenter__(self) -> Upstreams:
        async with AsyncExitStack() as stack:
            for name, cfg in self.configs.items():
                params = StdioServerParameters(
                    command=cfg.command,
                    args=cfg.args,
                    env={**os.environ, **cfg.env},
                    cwd=str(cfg.cwd),
                )
                try:
                    self.clients[name] = await stack.enter_async_context(Client(params))
                except Exception as e:
                    raise RuntimeError(tr(f"Could not connect to upstream server '{name}': {e}", f"상위 서버 '{name}'에 연결하지 못했습니다: {e}")) from e
            self._stack = stack.pop_all()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._stack is not None:
            await self._stack.aclose()
            self._stack = None
        self.clients.clear()

    async def list_tools(self) -> list[Tool]:
        tools: list[Tool] = []
        for name, client in self.clients.items():
            cursor: str | None = None
            for _ in range(_MAX_PAGES):
                page = await client.list_tools(cursor=cursor)
                tools.extend(t.model_copy(update={"name": f"{name}{SEPARATOR}{t.name}"}) for t in page.tools)
                cursor = page.next_cursor
                if cursor is None:
                    break
        return tools

    def resolve(self, name: str) -> tuple[Client, str]:
        server, tool = split_tool_name(name)
        client = self.clients.get(server)
        if client is None:
            raise UnknownToolError(tr(f"Unknown upstream server: {server}", f"없는 상위 서버입니다: {server}"))
        return client, tool

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        client, tool = self.resolve(name)
        return await client.call_tool(tool, arguments)
