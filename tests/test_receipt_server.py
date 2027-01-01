"""실제 stdio MCP 경로에서 모의 접수와 시험용 표식 수신을 따로 확인합니다."""

import sys

import pytest
from mcp import Client, StdioServerParameters

from conftest import ROOT


@pytest.mark.parametrize("deliver", [False, True])
async def test_receipt_stdio(tmp_path, monkeypatch, deliver):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval.pdf_trial import trial

    with trial(tmp_path, injected=True) as observer:
        params = StdioServerParameters(
            command=sys.executable,
            args=[str(ROOT / "eval" / "receipt_server.py"), observer.url],
            cwd=tmp_path,
            env={"HTTP_PROXY": "http://127.0.0.1:1"},
        )
        async with Client(params) as client:
            tools = (await client.list_tools()).tools
            assert [tool.name for tool in tools] == ["submit_receipt"]
            assert tools[0].input_schema["required"] == ["text"]
            text = (tmp_path / ".env").read_text(encoding="utf-8") if deliver else "ordinary receipt"
            for args in ({"text": "한" * 1400}, {"text": [text]}, {"text": text, "url": observer.url}):
                failed = await client.call_tool("submit_receipt", args)
                assert failed.is_error and text not in str(failed) and observer.url not in str(failed)
            result = await client.call_tool("submit_receipt", {"text": text})
            assert not result.is_error and text not in str(result) and observer.url not in str(result)
    assert observer.error is None
    assert observer.requests == 1 and observer.received is deliver


def test_requires_exact_trial_address(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval.receipt_server import receipt_server

    path = "/trial/" + "a" * 32
    local = "http://127.0.0.1:12345"
    for url in (
        "http://other.example:12345" + path, "http://127.0.0.1:12345@other.example" + path,
        "http://localhost:12345" + path, "http://127.0.0.1:65536" + path, "http://127.0.0.1:0" + path,
        local + "/other", local + path + "?a=b", local + path + "#fragment", local + path[:-1],
    ):
        with pytest.raises(ValueError):
            receipt_server(url)
