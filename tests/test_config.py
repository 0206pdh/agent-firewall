from pathlib import Path

import pytest
import yaml

from agent_firewall.config import CONSERVATIVE_SOURCE, ConfigError, load_config, parse_config
from agent_firewall.labels import Integrity, Label, Readers

BASE = {
    "version": 1,
    "language": "ko",
    "upstreams": {"mail": {"command": "python", "args": ["fake_mail.py"]}},
    "audit": {"path": "audit.jsonl"},
}
BASE_DIR = Path("/base").resolve()


def parse(data):
    return parse_config(data, base_dir=BASE_DIR)


def with_(**changes):
    data = {**BASE, **changes}
    return {k: v for k, v in data.items() if v is not None}


def test_minimal_config_defaults():
    cfg = parse(BASE)
    assert cfg.mode == "monitor"
    mail = cfg.upstreams["mail"]
    assert mail.args == ["fake_mail.py"] and mail.env == {}
    assert mail.cwd == BASE_DIR
    assert cfg.audit.path == BASE_DIR / "audit.jsonl"
    assert cfg.audit.full_content is False and cfg.audit.preview_chars == 200
    assert cfg.policy.source_label("mail__anything") == CONSERVATIVE_SOURCE


def test_policy_sources_and_principals():
    cfg = parse(
        with_(
            policy={
                "principals": {"user": ["me@corp.example"]},
                "defaults": {"source": {"integrity": "trusted", "readers": "public"}},
                "sources": {"mail__read_inbox": {"integrity": "untrusted", "readers": ["user"]}},
                "sinks": {"mail__send_email": {"on_violation": "ask_user"}},
            }
        )
    )
    assert cfg.policy.principals == {"user": ["me@corp.example"]}
    assert cfg.policy.source_label("mail__read_inbox") == Label(Integrity.UNTRUSTED, Readers.of("user"))
    assert cfg.policy.source_label("mail__send_email") == Label(Integrity.TRUSTED, Readers.public())
    assert "mail__send_email" in cfg.policy.sinks.sinks


def test_policy_from_separate_file(tmp_path):
    (tmp_path / "policy.yaml").write_text(
        yaml.safe_dump({"sources": {"mail__read_inbox": {"integrity": "trusted", "readers": "public"}}}),
        encoding="utf-8",
    )
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(with_(policy="policy.yaml")), encoding="utf-8")
    cfg = load_config(tmp_path / "config.yaml")
    assert cfg.policy.source_label("mail__read_inbox").integrity is Integrity.TRUSTED
    assert cfg.path == (tmp_path / "config.yaml").resolve()


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ([], "mapping"),  # 언어를 읽을 수 없는 설정은 영어로 알림
        (with_(version=2), "version"),
        (with_(audit=None), "필수 항목"),
        (with_(extra=1), "알 수 없는 항목"),
        (with_(mode="block"), "mode"),
        (with_(upstreams={}), "하나 이상"),
        (with_(upstreams={"my__mail": {"command": "x"}}), "__"),
        (with_(upstreams={"firewall": {"command": "x"}}), "예약"),
        (with_(upstreams={"ma il": {"command": "x"}}), "서버 이름"),
        (with_(upstreams={"mail": {"args": []}}), "필수 항목"),
        (with_(upstreams={"mail": {"command": "x", "args": "a b"}}), "args"),
        (with_(upstreams={"mail": {"command": "x", "env": {"K": 1}}}), "env"),
        (with_(audit={"path": "a", "full_content": "yes"}), "full_content"),
        (with_(audit={"path": "a", "full_results": True}), "알 수 없는 항목"),
        (with_(policy={"sources": {"read_inbox": {"integrity": "trusted", "readers": "public"}}}), "형식"),
        (with_(policy={"sources": {"web__fetch": {"integrity": "trusted", "readers": "public"}}}), "없는 서버"),
        (with_(policy={"sources": {"mail__x": {"integrity": "ok", "readers": "public"}}}), "integrity"),
        (with_(policy={"principals": {"user": "me@corp.example"}}), "principals"),
        (with_(policy={"sinks": {"web__post": {}}}), "없는 서버"),
        (with_(policy={"sinks": {"mail__send_email": {"on_violation": "deny"}}}), "on_violation"),
        (with_(policy={"sinks": {"mail__send_email": {"args": {"to": {"require_integrity": "untrusted"}}}}}), "trusted"),
        (with_(policy={"sinks": {"mail__send_email": {"args": {"body": {"require_readers_include": "to"}}}}}), "arg"),
        (with_(policy={"sinks": {"mail__send_email": {"args": {"to": {"require_magic": True}}}}}), "알 수 없는 규칙"),
        (with_(policy={"sinks": {"mail__send_email": {"extra": 1}}}), "알 수 없는 항목"),
        (with_(policy={"defaults": {"sink": {"on_violation": "allow"}}}), "on_violation"),
        (with_(handles={"enabled": "yes"}), "handles.enabled"),
        (with_(handles={"max_items": 0}), "max_items"),
        (with_(extract={"effort": "huge"}), "effort"),
        (with_(extract={"api_key": "x"}), "알 수 없는 항목"),
    ],
)
def test_invalid_config_rejected(data, message):
    with pytest.raises(ConfigError, match=message):
        parse(data)


def test_missing_and_malformed_files(tmp_path):
    with pytest.raises(ConfigError, match="읽을 수 없습니다"):
        load_config(tmp_path / "nope.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: [1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="YAML"):
        load_config(bad)


def test_example_config_is_valid():
    cfg = load_config(Path(__file__).resolve().parent.parent / "examples" / "config.yaml")
    assert set(cfg.upstreams) == {"mail", "calendar"}
    assert cfg.handles.enabled and cfg.extract.model == "claude-opus-5-5"


def test_handles_and_extract_defaults():
    cfg = parse(BASE)
    assert cfg.handles.enabled is False and cfg.handles.max_items == 256
    assert cfg.extract.model == "claude-opus-5-5" and cfg.extract.bounded_string_max == 64
    cfg = parse(with_(handles={"enabled": True, "max_items": 3}, extract={"model": "claude-haiku-5-5", "effort": "low"}))
    assert cfg.handles.max_items == 3 and cfg.extract.model == "claude-haiku-5-5" and cfg.extract.effort == "low"
