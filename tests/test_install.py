"""설치(D31): 기본 설정 찾기, 패키지 기본 설정, 플러그인 매니페스트, init."""

import json

import yaml

from agent_firewall import cli, config
from agent_firewall.config import bundled_config_path, load_config, resolve_config_path
from conftest import ROOT


def test_config_resolution_order(tmp_path, monkeypatch):
    user = tmp_path / "home" / "config.yaml"
    monkeypatch.setattr(config, "USER_CONFIG", user)
    monkeypatch.delenv(config.CONFIG_ENV, raising=False)
    assert resolve_config_path() == bundled_config_path()
    user.parent.mkdir(parents=True)
    user.write_text("x", encoding="utf-8")
    assert resolve_config_path() == user
    monkeypatch.setenv(config.CONFIG_ENV, str(tmp_path / "env.yaml"))
    assert resolve_config_path() == tmp_path / "env.yaml"
    assert resolve_config_path("given.yaml").name == "given.yaml"


def test_bundled_default_matches_example_policy():
    cfg = load_config(bundled_config_path())
    assert cfg.handles.enabled and cfg.mode == "enforce" and cfg.language == "en"
    assert cfg.upstreams == {}
    example = yaml.safe_load((ROOT / "examples" / "policies" / "claude-code.yaml").read_text(encoding="utf-8"))
    bundled = yaml.safe_load((bundled_config_path().parent / "policy.yaml").read_text(encoding="utf-8"))
    assert bundled["sinks"] == example["sinks"] and bundled["defaults"] == example["defaults"]


def test_plugin_manifests():
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    mcp = plugin  # 도구 서버는 매니페스트 안에 둠(D41)
    # 루트 .mcp.json은 레포를 프로젝트로 열 때 프로젝트 설정으로도 읽혀 ${CLAUDE_PLUGIN_ROOT}가 비고 연결이 실패함
    assert not (ROOT / ".mcp.json").exists()
    assert plugin["name"] == market["plugins"][0]["name"] == "agent-firewall"
    assert plugin["license"] == "MIT"
    for event in ("SessionStart", "PreToolUse", "PostToolUse", "SessionEnd"):
        command = hooks["hooks"][event][0]["hooks"][0]["command"]
        assert command == 'sh "${CLAUDE_PLUGIN_ROOT}/hooks/client.sh"'  # 상주 프로세스 클라이언트(D38)
    client = (ROOT / "hooks" / "client.sh").read_text(encoding="utf-8")
    assert "agent-firewall hook" in client and "AGENT_FIREWALL_SPAWN_DAEMON=1" in client  # 느린 길
    assert mcp["mcpServers"]["agent-firewall-tools"]["args"][-2:] == ["agent-firewall", "tools"]


def test_init_copies_defaults(tmp_path, monkeypatch, capsys):
    target = tmp_path / ".agent-firewall" / "config.yaml"
    monkeypatch.setattr(cli, "USER_CONFIG", target)
    assert cli.main(["init"]) == 0
    assert target.is_file() and (target.parent / "policy.yaml").is_file()
    assert load_config(target).handles.enabled  # 복사한 설정이 그대로 읽힘(policy는 같은 폴더 기준)
    target.write_text("version: 1\n", encoding="utf-8")
    cli.main(["init"])
    assert target.read_text(encoding="utf-8") == "version: 1\n"  # 덮어쓰지 않음
    assert "kept" in capsys.readouterr().out


def test_hook_matcher_covers_checked_and_labeled_tools():
    """훅 대상 도구(D37): 라벨이나 검사에 쓰이는 도구는 모두 포함하고, 영향 없는 도구는 뺀다."""
    import re

    hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    matcher = re.compile(f"^(?:{hooks['hooks']['PreToolUse'][0]['matcher']})$")
    for tool in ("Read", "Edit", "Write", "Bash", "PowerShell", "WebFetch", "WebSearch", "Grep", "Skill", "mcp__mail__send_email", "mcp__plugin_x__firewall__extract"):
        assert matcher.match(tool), tool
    for tool in ("ToolSearch", "TodoWrite", "Glob", "AskUserQuestion"):  # Skill은 지문 확인 대상(D42)
        assert not matcher.match(tool), tool
    sinks = yaml.safe_load((bundled_config_path().parent / "policy.yaml").read_text(encoding="utf-8"))["sinks"]
    for name in sinks:
        assert matcher.match(name.removeprefix("builtin__")), f"정책에 있는 내장 도구는 훅 대상이어야 함: {name}"


def test_shell_scripts_are_lf():
    """client.sh가 CRLF면 macOS/Linux의 sh가 실행하지 못하고, 훅이 실패하면 Claude Code는 검사 없이 진행합니다."""
    attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "*.sh text eol=lf" in attributes
    assert b"\r" not in (ROOT / "hooks" / "client.sh").read_bytes()
