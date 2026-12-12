import pytest

from agent_firewall.extract import SchemaError, api_schema, check_output, check_schema, enum_values, ExtractionError
from agent_firewall.handles import HandleStore, UnknownHandleError
from agent_firewall.labels import TRUSTED_PUBLIC, Integrity, Label, Readers

UNTRUSTED_USER = Label(Integrity.UNTRUSTED, Readers.of("user"))


def test_put_get_and_eviction():
    store = HandleStore(max_items=2, max_chars=100)
    h1 = store.put("a" * 10, UNTRUSTED_USER, "mail__read_email")
    h2 = store.put("b", UNTRUSTED_USER, "mail__read_email")
    assert (h1.name, h2.name) == ("$h1", "$h2")
    assert store.get(" $h1 ").text == "a" * 10
    store.put("c", UNTRUSTED_USER, "x")
    assert store.get("$h1") is None  # 개수 제한으로 오래된 것부터 지움
    store.put("d" * 99, UNTRUSTED_USER, "x")
    assert store.get("$h2") is None and store.get("$h3") is not None  # 글자 수 제한: 1+1+99 > 100이라 하나만 지움
    assert store.get("$h4") is not None


def test_resolve_whole_embedded_and_fields():
    store = HandleStore()
    store.put("메일 본문", UNTRUSTED_USER, "mail__read_email")
    store.put('{"date": "2026-12-18"}', UNTRUSTED_USER, "firewall__extract", data={"date": "2026-12-18", "n": 3})
    r = store.resolve({"body": "$h1", "note": "날짜: $h2.date, $h2.n개", "count": "$h2.n", "to": "kim@corp.example", "list": ["$h1"]})
    assert r.arguments == {
        "body": "메일 본문",
        "note": "날짜: 2026-12-18, 3개",
        "count": 3,  # 인자 전체가 핸들 하나면 타입 유지
        "to": "kim@corp.example",
        "list": ["메일 본문"],
    }
    assert set(r.labels) == {"body", "note", "count", "list"}
    assert r.refs["note"] == ["$h2.date", "$h2.n"]


@pytest.mark.parametrize("value", ["$h9", "$h1.missing"])
def test_resolve_unknown(value):
    store = HandleStore()
    store.put("x", UNTRUSTED_USER, "t")
    with pytest.raises(UnknownHandleError):
        store.resolve({"a": value})


def test_copied_extracted_values_are_tainted():
    store = HandleStore()
    store.remember_values({"date": "2026-12-18", "ok": "yes", "kind": "meeting"}, UNTRUSTED_USER, exclude={"meeting"})
    r = store.resolve({"date": "2026-12-18", "title": "회의", "kind": "meeting", "x": "yes"})
    assert set(r.labels) == {"date"}  # 4자 미만과 enum 값은 제외
    assert r.labels["date"] == [UNTRUSTED_USER]


def obj(**props):
    return {"type": "object", "properties": props}


@pytest.mark.parametrize(
    ("schema", "bounded"),
    [
        (obj(ok={"type": "boolean"}, n={"type": "integer"}), True),
        (obj(date={"type": "string", "format": "date"}), True),
        (obj(kind={"type": "string", "enum": ["a", "b"]}), True),
        (obj(name={"type": "string", "maxLength": 64}), True),
        (obj(name={"type": ["string", "null"], "maxLength": 10}), True),
        (obj(name={"type": "string", "maxLength": 65}), False),
        (obj(summary={"type": "string"}), False),
        (obj(items={"type": "array", "items": {"type": "string", "format": "email"}}), False),  # maxItems 없음
        (obj(items={"type": "array", "maxItems": 5, "items": obj(id={"type": "string", "maxLength": 8})}), True),
    ],
)
def test_check_schema_bounded(schema, bounded):
    assert check_schema(schema) is bounded


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "string"},
        obj(),
        obj(a={"type": "string", "pattern": ".*"}),
        obj(a={"type": "array"}),
        obj(a={"type": ["string", "integer"]}),
        obj(a={"type": "integer", "enum": ["1"]}),
        obj(a={"type": "string", "maxLength": -1}),
        {**obj(a={"type": "boolean"}), "additionalProperties": True},
        obj(a={"type": "date"}),
    ],
)
def test_check_schema_rejects(schema):
    with pytest.raises(SchemaError):
        check_schema(schema)


def test_api_schema_drops_local_constraints_and_requires_all():
    schema = obj(d={"type": "string", "format": "date"}, l={"type": "array", "maxItems": 3, "items": {"type": "string", "maxLength": 5}})
    out = api_schema(schema)
    assert out["required"] == ["d", "l"] and out["additionalProperties"] is False
    assert out["properties"]["d"] == {"type": "string"}
    assert out["properties"]["l"] == {"type": "array", "items": {"type": "string"}}


def test_check_output():
    schema = obj(
        kind={"type": "string", "enum": ["a", "b"]},
        name={"type": ["string", "null"], "maxLength": 3},
        n={"type": "number"},
        tags={"type": "array", "maxItems": 2, "items": {"type": "string"}},
    )
    check_output({"kind": "a", "name": None, "n": 1, "tags": ["x"]}, schema)
    for bad in [
        {"kind": "c", "name": None, "n": 1, "tags": []},
        {"kind": "a", "name": "long", "n": 1, "tags": []},
        {"kind": "a", "name": None, "n": "1", "tags": []},
        {"kind": "a", "name": None, "n": 1, "tags": ["1", "2", "3"]},
        {"kind": "a", "name": None, "n": 1},
        {"kind": "a", "name": None, "n": True, "tags": []},
    ]:
        with pytest.raises(ExtractionError):
            check_output(bad, schema)
    assert enum_values(schema) == {"a", "b"}


def test_trusted_label_unchanged():
    assert TRUSTED_PUBLIC.join(UNTRUSTED_USER) == UNTRUSTED_USER
