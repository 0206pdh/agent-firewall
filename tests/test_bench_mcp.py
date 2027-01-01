"""외부 패키지 없이 측정값 검증과 기록 판정을 시험합니다."""

import json
from types import SimpleNamespace

import pytest
from mcp.types import CallToolResult, TextContent

from conftest import ROOT


@pytest.fixture
def bench(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import bench_mcp

    return bench_mcp


def test_external_timings_cover_every_mode(bench):
    data = json.loads((ROOT / "eval/results/mcp-stdio-2027-01-01.json").read_text(encoding="utf-8"))
    assert data["verified_blocked_writes"] == 4
    for server in bench.SERVERS:
        for mode in bench.MODES:
            stats = data["results"][mode][server]
            assert stats["tools"] == data["results"]["direct"][server]["tools"] > 0
            assert stats["n"] == data["meta"]["runs"] == 50
            assert stats["p95_ms"] >= stats["median_ms"] > 0
    assert bench.distribution([1_000_000, 2_000_000, 4_000_000]) == {"n": 3, "median_ms": 2, "p95_ms": 4}


def test_masking_checks_both_text_and_structured_content(bench):
    message = CallToolResult(content=[TextContent(type="text", text="Handle $h1")])
    assert bench.verify_read(message, "handles", "fs") == "$h1"
    message.structured_content = {"text": bench.MARKER}
    with pytest.raises(RuntimeError, match="invalid_handle"):
        bench.verify_read(message, "handles", "fs")
    with pytest.raises(RuntimeError, match="read_failed"):
        bench.verify_read(SimpleNamespace(is_error=True), "direct", "mem")


def test_a_denied_write_must_not_reach_disk(bench, tmp_path):
    folder = tmp_path / "handles"
    folder.mkdir()
    (folder / "note.txt").write_text(bench.MARKER, encoding="utf-8")
    (folder / "denied.txt").write_text("x", encoding="utf-8")
    with pytest.raises(RuntimeError, match="unexpected_file"):
        bench.verify_state(tmp_path, "handles", 1)
