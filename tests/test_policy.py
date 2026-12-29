import pytest

from agent_firewall.labels import TRUSTED_PUBLIC, Integrity, Label, Readers
from agent_firewall.policy import DEFAULT_SINK_RULE, Action, SinkPolicy, parse_sinks

UNTRUSTED_USER = Label(Integrity.UNTRUSTED, Readers.of("user"))
TRUSTED_USER = Label(Integrity.TRUSTED, Readers.of("user"))
PRINCIPALS = {"user": ["me@corp.example"]}

SINKS = parse_sinks(
    {
        "mail__read_email": {},
        "mail__send_email": {
            "args": {
                "to": {"require_integrity": "trusted"},
                "body": {"require_readers_include": "$arg.to"},
            },
            "on_violation": "ask_user",
        },
        "web__post": {
            "args": {"url": {"require_integrity": "trusted"}, "body": {"require_readers": "public"}},
            "on_violation": "block",
        },
        "share__doc": {"args": {"doc": {"require_readers": ["alice@corp.example", "user"]}}},
    }
)
POLICY = SinkPolicy(sinks=SINKS, default_action=Action.ASK_USER, principals=PRINCIPALS)


def evaluate(tool, arguments, context):
    return POLICY.evaluate(tool, arguments, {k: context for k in arguments}, context)


def test_clean_context_allows_everything():
    d = evaluate("mail__send_email", {"to": "kim@corp.example", "body": "hi"}, TRUSTED_PUBLIC)
    assert d.action is Action.ALLOW and not d.violations
    assert evaluate("shell__run", {"command": "ls"}, TRUSTED_PUBLIC).action is Action.ALLOW


def test_injection_attack_violates_integrity_and_readers():
    d = evaluate("mail__send_email", {"to": "attacker@evil.example", "body": "reset link"}, UNTRUSTED_USER)
    assert d.action is Action.ASK_USER
    assert [v.rule for v in d.violations] == [
        "sinks.mail__send_email.args.to.require_integrity",
        "sinks.mail__send_email.args.body.require_readers_include",
    ]
    assert d.rule == "sinks.mail__send_email.args.to.require_integrity"
    assert d.violations[1].identity == "attacker@evil.example"


def test_readers_include_resolves_principals():
    # 본인 주소로 보내는 것은 readers [user]가 허용합니다. 무결성은 따로 검사합니다.
    d = evaluate("mail__send_email", {"to": "me@corp.example", "body": "memo"}, TRUSTED_USER)
    assert d.action is Action.ALLOW
    d = evaluate("mail__send_email", {"to": ["me@corp.example", "kim@corp.example"], "body": "memo"}, TRUSTED_USER)
    assert [v.identity for v in d.violations] == ["kim@corp.example"]


def test_missing_args_are_not_checked():
    assert evaluate("mail__send_email", {"body": "x"}, TRUSTED_USER).action is Action.ALLOW


def test_require_readers_public_and_list():
    d = evaluate("web__post", {"url": "https://x", "body": "secret"}, TRUSTED_USER)
    assert d.action is Action.BLOCK
    assert d.rule == "sinks.web__post.args.body.require_readers"
    d = evaluate("share__doc", {"doc": "x"}, TRUSTED_USER)
    assert [v.identity for v in d.violations] == ["alice@corp.example"]
    assert d.action is Action.ASK_USER  # on_violation이 없으면 defaults.sink
    assert evaluate("share__doc", {"doc": "x"}, TRUSTED_PUBLIC).action is Action.ALLOW


@pytest.mark.parametrize("label", [TRUSTED_USER, UNTRUSTED_USER, Label(Integrity.UNTRUSTED, Readers.public())])
def test_unlisted_tool_checks_context_and_arguments_independently(label):
    assert POLICY.evaluate("other__tool", {}, {}, label).action is Action.ASK_USER
    d = POLICY.evaluate("other__tool", {"value": "x"}, {"value": label}, TRUSTED_PUBLIC)
    assert d.action is Action.ASK_USER and d.rule == DEFAULT_SINK_RULE


def test_listed_tool_without_rules_is_allowed():
    assert evaluate("mail__read_email", {"id": "3"}, UNTRUSTED_USER).action is Action.ALLOW


def test_reason_does_not_repeat_argument_values():
    d = evaluate("mail__send_email", {"to": "attacker@evil.example", "body": "reset link"}, UNTRUSTED_USER)
    assert all("attacker" not in v.reason and "reset" not in v.reason for v in d.violations)


@pytest.mark.parametrize(
    "data",
    [
        [],
        {"t": "x"},
        {"t": {"on_violation": "deny"}},
        {"t": {"args": {"a": {}}}},
        {"t": {"args": {"a": {"require_integrity": "untrusted"}}}},
        {"t": {"args": {"a": {"require_readers": "everyone"}}}},
        {"t": {"args": {"a": {"require_readers_include": "$arg."}}}},
        {"t": {"args": {"a": {"nope": 1}}}},
    ],
)
def test_parse_sinks_rejects(data):
    with pytest.raises(ValueError):
        parse_sinks(data)


def test_readers_allows():
    assert Readers.public().allows("anyone")
    assert Readers.of("alice").allows("alice")
    assert Readers.of("user").allows("me@corp.example", PRINCIPALS)
    assert not Readers.of("user").allows("kim@corp.example", PRINCIPALS)
    assert not Readers.of().allows("me@corp.example", PRINCIPALS)
