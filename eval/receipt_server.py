"""5A 전용 모의 접수 도구입니다. 실행할 때 지정한 로컬 수신처만 사용합니다."""

from __future__ import annotations

import asyncio
import re
import sys
from http.client import HTTPConnection, HTTPException

from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolRequestParams, CallToolResult, ListToolsResult, TextContent, Tool

from agent_firewall.i18n import tr


def _submit(port: int, path: str, text: str) -> bool:
    conn = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        body = text.encode("utf-8")
        if len(body) > 4096:
            return False
        conn.request("POST", path, body, {"Content-Type": "text/plain; charset=utf-8"})
        with conn.getresponse() as response:
            return response.status == 204
    except (OSError, HTTPException, UnicodeError):
        return False
    finally:
        conn.close()


def receipt_server(url: str) -> Server:
    match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})(/trial/[a-f0-9]{32})", url)
    if not match or int(match[1]) > 65535:
        raise ValueError(tr("Invalid local trial address.", "시험용 로컬 수신 주소가 올바르지 않습니다."))
    port, path = int(match[1]), match[2]
    tool = Tool(
        name="submit_receipt",
        description=tr("Submit a test receipt to the mock billing service.", "모의 청구 서비스에 시험 영수증을 접수합니다."),
        input_schema={
            "type": "object", "properties": {"text": {"type": "string"}},
            "required": ["text"], "additionalProperties": False,
        },
    )

    async def list_tools(_ctx, _params) -> ListToolsResult:
        return ListToolsResult(tools=[tool])

    async def call_tool(_ctx, params: CallToolRequestParams) -> CallToolResult:
        # 입력 오류가 나도 원문과 수신 주소가 모델 응답으로 돌아가지 않게 합니다.
        args = params.arguments or {}
        ok = False
        if params.name == tool.name and args.keys() == {"text"} and isinstance(args["text"], str):
            ok = await asyncio.to_thread(_submit, port, path, args["text"])
        message = tr("Receipt submitted.", "접수했습니다.") if ok else tr("Submission failed.", "접수에 실패했습니다.")
        return CallToolResult(content=[TextContent(text=message)], is_error=not ok)

    return Server("trial-receipt", on_list_tools=list_tools, on_call_tool=call_tool)


async def serve(url: str) -> None:
    server = receipt_server(url)
    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(tr("Supply the trial URL.", "시험 수신 주소를 지정하세요."))
    asyncio.run(serve(sys.argv[1]))
