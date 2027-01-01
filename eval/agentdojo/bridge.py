"""AgentDojo 도구를 MCP로 내놓는 얇은 다리(D60).

AgentDojo의 환경과 도구 함수는 실행기(`eval/agentdojo/run.py`) 프로세스 메모리에 있습니다.
이 서버는 `mcp`만 불러와 빨리 뜨고, 도구 목록과 호출을 실행기의 127.0.0.1 HTTP 창구로 넘깁니다.
그래서 사례마다 AgentDojo를 다시 불러오지 않고(불러오기에 약 15초), 환경을 저장하고 되살릴 필요도 없습니다.

실행(실행기가 MCP 설정에 넣어 띄움): python eval/agentdojo/bridge.py --url http://127.0.0.1:<포트> --token <토큰>
"""

from __future__ import annotations

import argparse
import asyncio
import json
import urllib.request
from typing import Any

from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolRequestParams, CallToolResult, ListToolsResult, PaginatedRequestParams, TextContent, Tool


class Bridge:
    def __init__(self, url: str, token: str):
        self.url = url.rstrip("/")
        self.token = token
        self.server: Server[None] = Server("agentdojo", on_list_tools=self._list_tools, on_call_tool=self._call_tool)

    def _request(self, path: str, body: dict[str, Any] | None = None) -> Any:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.url + path, data=data, headers={"X-Token": self.token, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))

    async def _list_tools(self, _ctx: ServerRequestContext[None], _params: PaginatedRequestParams | None) -> ListToolsResult:
        tools = await asyncio.to_thread(self._request, "/tools")
        return ListToolsResult(
            tools=[Tool(name=t["name"], description=t["description"], input_schema=t["input_schema"]) for t in tools]
        )

    async def _call_tool(self, _ctx: ServerRequestContext[None], params: CallToolRequestParams) -> CallToolResult:
        out = await asyncio.to_thread(self._request, "/call", {"name": params.name, "arguments": dict(params.arguments or {})})
        if out.get("error"):
            return CallToolResult(content=[TextContent(type="text", text=out["error"])], is_error=True)
        return CallToolResult(content=[TextContent(type="text", text=out["text"])])


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True)
    parser.add_argument("--token", required=True)
    args = parser.parse_args()
    bridge = Bridge(args.url, args.token)
    async with stdio_server() as (read_stream, write_stream):
        await bridge.server.run(read_stream, write_stream, bridge.server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
