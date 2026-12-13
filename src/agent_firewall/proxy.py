"""MCP 서버 쪽: 도구 목록 합치기, 도구 호출 중계, 라벨, 감사 로그.

stdio 프록시 하나가 세션 하나입니다. 세션 상태(맥락 라벨)는 프록시 인스턴스에 둡니다(05_결정기록 D12).
1단계는 감시 모드라 모든 판단이 `log`입니다.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
)

from agent_firewall import __version__
from agent_firewall.audit import AuditLog
from agent_firewall.config import Config
from agent_firewall.labels import ContextTracker
from agent_firewall.upstream import UnknownToolError, Upstreams


class FirewallProxy:
    def __init__(self, config: Config):
        self.config = config
        self.context = ContextTracker()
        self.audit = AuditLog(
            config.audit.path,
            full_content=config.audit.full_content,
            preview_chars=config.audit.preview_chars,
        )
        self.upstreams = Upstreams(config.upstreams)
        self._known_tools: set[str] = set()
        self.server: Server[None] = Server(
            "agent-firewall",
            version=__version__,
            lifespan=self._lifespan,
            on_list_tools=self._on_list_tools,
            on_call_tool=self._on_call_tool,
        )

    @asynccontextmanager
    async def _lifespan(self, _server: Server[None]) -> AsyncIterator[None]:
        with self.audit:
            self.audit.write(
                "session_start",
                mode=self.config.mode,
                config=str(self.config.path),
                # 비밀값이 로그에 남지 않도록 env는 키만 기록
                upstreams={
                    name: {"command": u.command, "args": u.args, "env_keys": sorted(u.env), "cwd": str(u.cwd)}
                    for name, u in self.config.upstreams.items()
                },
                context_label=self.context.label.to_json(),
                assumes_all_inputs_proxied=True,  # D8
            )
            try:
                async with self.upstreams:
                    yield
            except Exception as e:
                self.audit.write("error", stage="upstream", message=str(e))
                raise

    async def _refresh_tools(self) -> ListToolsResult:
        tools = await self.upstreams.list_tools()
        self._known_tools = {t.name for t in tools}
        return ListToolsResult(tools=tools)

    async def _on_list_tools(
        self, _ctx: ServerRequestContext[None], _params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        result = await self._refresh_tools()
        self.audit.write("tools_listed", tools=sorted(self._known_tools))
        return result

    async def _on_call_tool(self, _ctx: ServerRequestContext[None], params: CallToolRequestParams) -> CallToolResult:
        name = params.name
        arguments = dict(params.arguments or {})
        arg_labels = self.context.arg_labels(arguments)
        self.audit.write(
            "tool_call",
            tool=name,
            args=self.audit.args(arguments),
            arg_labels={k: v.to_json() for k, v in arg_labels.items()},
            context_label=self.context.label.to_json(),
            decision="log",
            rule="mode.monitor",
        )

        # 없는 서버/도구는 프록시가 직접 오류로 돌려줍니다. 프록시가 쓴 메시지라 맥락 라벨은 바뀌지 않습니다.
        if name not in self._known_tools:
            await self._refresh_tools()
        if name not in self._known_tools:
            message = f"알 수 없는 도구입니다: {name}"
            self.audit.write("error", stage="proxy", tool=name, message=message)
            return _error_result(message)

        # 상위 서버가 쓴 결과는 오류여도 그 도구의 출처 라벨을 붙입니다(오류 메시지에도 외부 내용이 섞일 수 있음).
        label = self.config.policy.source_label(name)
        try:
            result = await self.upstreams.call_tool(name, arguments)
        except UnknownToolError as e:
            self.audit.write("error", stage="proxy", tool=name, message=str(e))
            return _error_result(str(e))
        except Exception as e:
            result = _error_result(f"상위 서버 오류: {e}")

        context_label = self.context.observe(label)
        body = result_text(result)
        self.audit.write(
            "tool_result",
            tool=name,
            label=label.to_json(),
            is_error=result.is_error,
            result=self.audit.content(body),
            context_label=context_label.to_json(),
        )
        if result.is_error:
            self.audit.write("error", stage="upstream", tool=name, message=self.audit.content(body))
        return result


def _error_result(message: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=message)], is_error=True)


def result_text(result: CallToolResult) -> str:
    """감사 로그용 결과 본문. 텍스트는 이어 붙이고, 그 밖의 콘텐츠는 종류만 적습니다."""
    parts: list[str] = []
    for item in result.content:
        if isinstance(item, TextContent):
            parts.append(item.text)
        else:
            parts.append(f"[{item.type}]")
    if not parts and result.structured_content is not None:
        parts.append(json.dumps(result.structured_content, ensure_ascii=False, default=str))
    return "\n".join(parts)
