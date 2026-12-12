from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
FAKE_MAIL = ROOT / "examples" / "servers" / "fake_mail.py"


def load_fake_mail() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fake_mail", FAKE_MAIL)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def proxy_config_path(tmp_path: Path) -> Path:
    """가짜 메일 서버를 stdio로 띄우는 설정 파일."""
    data = {
        "version": 1,
        "upstreams": {"mail": {"command": sys.executable, "args": [str(FAKE_MAIL)]}},
        "audit": {"path": "audit.jsonl"},
        "mode": "monitor",
        "policy": {
            "defaults": {"source": {"integrity": "untrusted", "readers": ["user"]}},
            "sources": {
                "mail__read_inbox": {"integrity": "untrusted", "readers": ["user"]},
                "mail__read_email": {"integrity": "untrusted", "readers": ["user"]},
            },
        },
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    return path


MAIL_POLICY = ROOT / "examples" / "policies" / "mail.yaml"


def write_mail_config(tmp_path: Path, mode: str) -> Path:
    """예시 메일 정책(examples/policies/mail.yaml)을 쓰는 설정 파일."""
    data = {
        "version": 1,
        "upstreams": {"mail": {"command": sys.executable, "args": [str(FAKE_MAIL)]}},
        "audit": {"path": "audit.jsonl"},
        "mode": mode,
        "policy": str(MAIL_POLICY),
    }
    path = tmp_path / f"config-{mode}.yaml"
    path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    return path


@pytest.fixture
def enforce_config_path(tmp_path: Path) -> Path:
    return write_mail_config(tmp_path, "enforce")


@pytest.fixture
def monitor_policy_config_path(tmp_path: Path) -> Path:
    return write_mail_config(tmp_path, "monitor")
