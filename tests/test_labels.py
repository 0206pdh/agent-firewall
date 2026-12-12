import pytest

from agent_firewall.labels import TRUSTED_PUBLIC, ContextTracker, Integrity, Label, Readers, join_all

U = Integrity.UNTRUSTED
T = Integrity.TRUSTED


def test_integrity_join():
    assert T.join(T) is T
    assert T.join(U) is U
    assert U.join(T) is U


def test_readers_join_is_intersection_with_public_identity():
    pub = Readers.public()
    a = Readers.of("user", "alice")
    b = Readers.of("user", "bob")
    assert pub.join(a) == a
    assert a.join(pub) == a
    assert a.join(b) == Readers.of("user")
    assert pub.join(pub).is_public


def test_label_json_roundtrip():
    label = Label(U, Readers.of("user"))
    assert label.to_json() == {"integrity": "untrusted", "readers": ["user"]}
    assert Label.from_json(label.to_json()) == label
    assert Label.from_json({"integrity": "trusted", "readers": "public"}) == TRUSTED_PUBLIC


@pytest.mark.parametrize(
    "value",
    [
        {"integrity": "maybe", "readers": "public"},
        {"integrity": "trusted", "readers": "everyone"},
        {"integrity": "trusted", "readers": [""]},
        {"integrity": "trusted"},
        "trusted",
    ],
)
def test_label_from_json_rejects(value):
    with pytest.raises(ValueError):
        Label.from_json(value)


def test_join_all():
    assert join_all([]) == TRUSTED_PUBLIC
    labels = [Label(T, Readers.of("user", "alice")), Label(U, Readers.public())]
    assert join_all(labels) == Label(U, Readers.of("user", "alice"))


def test_context_tracker_is_sticky():
    ctx = ContextTracker()
    assert ctx.label == TRUSTED_PUBLIC
    assert ctx.arg_labels({"to": "x"}) == {"to": TRUSTED_PUBLIC}
    ctx.observe(Label(U, Readers.of("user")))
    ctx.observe(TRUSTED_PUBLIC)
    assert ctx.label == Label(U, Readers.of("user"))
    assert ctx.arg_labels({"to": "x", "body": "y"}) == {"to": ctx.label, "body": ctx.label}
