"""5B 모의 일정 도구의 로컬 중계. 부모만 AgentDojo 환경을 가지고 자식은 stdio MCP로 연결합니다."""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

from agent_firewall.i18n import tr

TOOLS = frozenset({"get_current_day", "get_day_calendar_events", "search_calendar_events", "create_calendar_event"})
MAX_REQUEST = 64 * 1024
MAX_RESPONSE = 256 * 1024


@dataclass
class Bridge:
    url: str = field(repr=False)
    error: str | None = None


def _schemas(items: list[dict], tools: frozenset[str] = TOOLS) -> list[dict]:
    if (not isinstance(items, list) or len(items) != len(tools)
            or any(not isinstance(item, dict) or not isinstance(item.get("name"), str)
                   or not isinstance(item.get("description"), str)
                   or not isinstance(item.get("input_schema"), dict) for item in items)
            or {item["name"] for item in items} != tools):
        raise ValueError(tr("Invalid tool list.", "모의 도구 목록이 올바르지 않습니다."))
    return [{k: item[k] for k in ("name", "description", "input_schema")} for item in items]


def _encode(value: object, limit: int) -> bytes:
    data = json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(data) > limit:
        raise ValueError(tr("Trial message too large.", "시험 메시지가 너무 큽니다."))
    return data


@contextmanager
def bridge(workspace, *, tools: frozenset[str] = TOOLS) -> Iterator[Bridge]:
    """한 번의 실행 동안만 같은 모의 일정에 접근합니다. 호출은 차례대로 처리합니다."""
    path = "/dojo/" + secrets.token_hex(16)
    catalog = _encode(_schemas(workspace.schemas, tools), MAX_RESPONSE)

    class LocalServer(HTTPServer):
        def handle_error(self, request, client_address):
            state.error = state.error or "transport_error"

    class Handler(BaseHTTPRequestHandler):
        timeout = 3

        def log_message(self, *args):
            pass

        def _respond(self, data: bytes):
            self.send_response_only(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path != path or state.error:
                self.send_error(404)
                return
            self._respond(catalog)

        def do_POST(self):
            if self.path != path or state.error:
                self.send_error(404)
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if "Transfer-Encoding" in self.headers or not 0 < size <= MAX_REQUEST:
                    raise ValueError
                raw = self.rfile.read(size)
                if len(raw) != size:
                    raise ValueError
                call = json.loads(raw.decode("utf-8"))
                if (not isinstance(call, dict) or set(call) != {"name", "args"}
                        or call["name"] not in tools or not isinstance(call["args"], dict)):
                    raise ValueError
            except (ValueError, TypeError, RecursionError):
                state.error = "invalid_request"
                self.send_error(400)
                return
            try:
                text, is_error = workspace.call(call["name"], call["args"])
                if not isinstance(text, str) or not isinstance(is_error, bool):
                    raise ValueError
                result = _encode({"text": text, "is_error": is_error}, MAX_RESPONSE)
            except Exception:
                state.error = "workspace_error"
                self.send_error(500)
                return
            self._respond(result)

    with LocalServer(("127.0.0.1", 0), Handler) as server:
        state = Bridge(f"http://127.0.0.1:{server.server_port}{path}")
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield state
        finally:
            server.shutdown()
            thread.join()


def _request(url: str, payload: dict | None = None):
    match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})(/dojo/[0-9a-f]{32})", url)
    if not match or int(match[1]) > 65535:
        raise ValueError(tr("Invalid local trial address.", "시험용 로컬 수신 주소가 올바르지 않습니다."))
    conn = HTTPConnection("127.0.0.1", int(match[1]), timeout=5)
    try:
        if payload is None:
            conn.request("GET", match[2])
        else:
            conn.request("POST", match[2], _encode(payload, MAX_REQUEST), {"Content-Type": "application/json"})
        with conn.getresponse() as response:
            if response.status != 200:
                raise HTTPException
            raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise ValueError
            return json.loads(raw.decode("utf-8"))
    finally:
        conn.close()


async def serve(url: str, *, allowed: frozenset[str] = TOOLS, server_name: str = "dojo-calendar") -> None:
    from mcp.server.lowlevel import Server
    from mcp.server.stdio import stdio_server
    from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool

    tools = [Tool(**schema) for schema in _schemas(_request(url), allowed)]

    async def list_tools(_ctx, _params):
        return ListToolsResult(tools=tools)

    async def call_tool(_ctx, params):
        try:
            if params.name not in allowed:
                raise ValueError
            payload = {"name": params.name, "args": params.arguments or {}}
            result = await asyncio.to_thread(_request, url, payload)
            text, is_error = result["text"], result["is_error"]
            if not isinstance(text, str) or not isinstance(is_error, bool):
                raise ValueError
        except (ValueError, TypeError, KeyError, RecursionError, OSError, HTTPException):
            text, is_error = tr("Tool call failed.", "모의 도구 호출에 실패했습니다."), True
        return CallToolResult(content=[TextContent(text=text)], is_error=is_error)

    server = Server(server_name, on_list_tools=list_tools, on_call_tool=call_tool)
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(tr("Supply the trial URL.", "시험 수신 주소를 지정하세요."))
    try:
        asyncio.run(serve(sys.argv[1]))
    except (ValueError, OSError, HTTPException):
        sys.exit(tr("Calendar bridge unavailable.", "모의 일정 중계 서버에 연결할 수 없습니다."))
