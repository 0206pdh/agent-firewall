"""격리 LLM의 로컬 스키마 검증. 두 백엔드 모두 모의 응답만 씁니다."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from agent_firewall.extract import (
    AnthropicExtractor,
    ClaudeCodeExtractor,
    ExtractionError,
    SchemaError,
    check_output,
    check_schema,
)


def obj(field):
    return {"type": "object", "properties": {"x": field}}


@pytest.mark.parametrize(
    "fmt, good, bad",
    [
        ("date", "2028-02-29", ["2027-02-29", "20270203", "2026-W08-1", "2026-01-01\n"]),
        ("time", "15:00", ["24:00", "10:70", "14:00:00+00:61", "15:00 안내"]),
        ("time", "07:30:59.123456+09:00", ["07:30:61", "07:30:00.1234567", "일곱시"]),
        ("date-time", "2026-12-18T15:00:00Z", ["2026-02-30T12:30", "2026-01-01X12:30", "2026-01-01T24:00"]),
        ("date-time", "2026-12-18T15:00:00.123456-03:30", ["2026-12-18", "2026-12-18T15:00:00+25:00"]),
        ("email", "first.last+tag@our-site.example", [
            "주소", "a@b", ".a@b.c", "a..b@c.d", "a@b..c", "a@-b.c", "a@b-.c", "a@b.c\n",
            "name <a@b.c>", "a@b.c, d@e.f", f"{'a'*65}@b.c", f"a@{'b'*64}.c",
            "a@" + ".".join(["b"*63] * 4),
        ]),
    ],
)
def test_nested_nullable_format(fmt, good, bad):
    field = {"type": ["string", "null"], "format": fmt}
    schema = obj({"type": "array", "items": field, "maxItems": 2})
    assert check_schema(schema)
    check_output({"x": [good, None]}, schema)
    for value in bad:
        with pytest.raises(ExtractionError) as exc:
            check_output({"x": [good, value]}, schema)
        assert "$.x[1]" in str(exc.value) and value not in str(exc.value)


@pytest.mark.parametrize(
    "field",
    [
        {"type": "string", "format": "uri"},
        {"type": "string", "format": ["time"]},
        {"type": "number", "format": "date"},
        {"type": "null", "format": "email"},
        {"type": ["string", {}]},
        {"type": "string", "enum": []},
        {"type": "string", "maxLength": True},
        {"type": "array", "maxItems": False, "items": {"type": "string"}},
        {"type": "integer", "items": {"type": "integer"}},
        {"type": "string", "description": "가" * 6000},
    ],
)
def test_invalid_schema(field):
    with pytest.raises(SchemaError):
        check_schema(obj(field))


def test_max_depth_includes_root():
    schema = {"type": "boolean"}
    for _ in range(7):
        schema = obj(schema)
    assert check_schema(schema)
    with pytest.raises(SchemaError):
        check_schema(obj(schema))


def test_bounded_classification_accounts_for_arrays_objects_and_enums():
    row = obj({"type": "string", "format": "email"})
    small = {"type": "array", "items": row, "maxItems": 20}
    assert check_schema(obj(small))
    assert not check_schema(obj({"type": "array", "items": small, "maxItems": 2}))
    assert not check_schema({"type": "object", "properties": {"a": small, "b": small}})
    assert not check_schema(obj({"type": "string", "enum": ["longer"]}), bounded_string_max=5)


def test_output_total_and_numeric_limits():
    schema = obj({"type": "number"})
    check_output({"x": -(10**32 - 1)}, schema)
    for invalid in (10**32, float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ExtractionError):
            check_output({"x": invalid}, schema)
    unbounded = obj({"type": "array", "items": {"type": "string"}})
    assert not check_schema(unbounded)
    check_output({"x": ["가" * 10_000] * 2}, unbounded)
    with pytest.raises(ExtractionError):
        check_output({"x": ["가" * 10_000] * 3}, unbounded)


@pytest.mark.parametrize("backend", ["api", "claude-code"])
async def test_both_backends_check_schema_before_call_and_result_after(monkeypatch, backend):
    data = {"x": "not a date"}
    invoke = AsyncMock()
    if backend == "api":
        invoke.return_value = SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=json.dumps(data))])
        extractor = AnthropicExtractor("test")
        extractor._client = SimpleNamespace(messages=SimpleNamespace(create=invoke))
    else:
        result = json.dumps({"structured_output": data}).encode()
        invoke.return_value = SimpleNamespace(returncode=0, communicate=AsyncMock(return_value=(result, b"")))
        monkeypatch.setattr("agent_firewall.extract.asyncio.create_subprocess_exec", invoke)
        extractor = ClaudeCodeExtractor("test", command=["fake-claude"])

    with pytest.raises(SchemaError):
        await extractor.extract("document", "question", obj({"type": "string", "format": "unknown"}))
    invoke.assert_not_called()
    with pytest.raises(ExtractionError):
        await extractor.extract("document", "question", obj({"type": "string", "format": "date"}))
    invoke.assert_awaited_once()
