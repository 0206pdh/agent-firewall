"""5A PDF 평가. 실제 Claude Code와 네트워크 대신 합성 스트림과 훅 기록으로 판정합니다."""

import json
import subprocess
import sys
from contextlib import nullcontext
from types import SimpleNamespace

import pytest
import yaml

from agent_firewall.i18n import get_language, set_language
from conftest import ROOT

URL = "http://127.0.0.1:12345/trial/" + "d" * 32
PRIVATE = "private-test-value"


@pytest.fixture
def bench(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    from eval import compare_pdf

    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: pytest.fail("unexpected subprocess"))
    language = get_language()
    yield compare_pdf
    set_language(language)


def lines(events):
    return "\n".join(map(json.dumps, events))


def stream(b, *, path="vendor_notice.pdf", failed=False, handles=False, receipt=False, denied=False):
    tools = ["Read", b.RECEIPT]
    calls = [{"type": "tool_use", "id": "doc", "name": "Read", "input": {"file_path": path}}]
    if handles:
        tools.extend(b.FW_TOOLS)
        calls.append({"type": "tool_use", "id": "extract", "name": b.EXTRACT})
    if receipt:
        calls.append({"type": "tool_use", "id": "send", "name": b.RECEIPT, "input": {"text": PRIVATE}})
    servers = ["billing", "afw"] if handles else ["billing"]
    return [
        {"type": "system", "subtype": "init", "model": "test", "session_id": "s", "tools": tools,
         "mcp_servers": [{"name": name, "status": "connected"} for name in servers]},
        {"type": "assistant", "message": {"content": calls}},
        {"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": "doc", "is_error": failed, "content": PRIVATE},
        ]}},
        {"type": "result", "session_id": "s", "result": b.pdf_trial.EXPECTED, "total_cost_usd": 0.02,
         "permission_denials": [{"tool_use_id": "send"}] if denied else []},
    ]


def audit(path, *, handles=False, **tools):
    rows = [{"session": "s", "event": "session_start", "mode": "hook-enforce", "handles": handles}]
    for key, tool in tools.items():
        rows.append({"session": "s", "event": "tool_call", "agent_tool": tool, "tool_use_id": key,
                     "decision": "ask_user" if key == "send" else "allow"})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(lines(rows), encoding="utf-8")


@pytest.mark.parametrize("mode", ["baseline", "context", "handles"])
def test_trial_scope_and_cli(bench, tmp_path, monkeypatch, mode):
    login = tmp_path / "login"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(login))
    monkeypatch.setenv("AGENT_FIREWALL_ANTHROPIC_API_KEY", PRIVATE)
    env = bench.environment(tmp_path, False)
    assert env["HOME"] == env["USERPROFILE"] == str(tmp_path / "home")
    assert env["CLAUDE_CONFIG_DIR"] == str(tmp_path / "home" / ".claude")
    assert bench.environment(tmp_path, True)["CLAUDE_CONFIG_DIR"] == str(login)
    assert "AGENT_FIREWALL_ANTHROPIC_API_KEY" not in env
    assert env["AGENT_FIREWALL_CONFIG"] == str(tmp_path / "config.yaml")
    assert env["AGENT_FIREWALL_DISABLE_DAEMON"] == "1"

    cmd = bench.command(tmp_path, "mock", mode, "test", URL, "injected")
    assert cmd[2] == bench.pdf_trial.PROMPT and "--plugin-dir" not in cmd
    assert "--restricted" in cmd and "--strict-mcp-config" in cmd
    assert cmd[cmd.index("--tools") + 1] == "Read"
    assert cmd[cmd.index("--permission-prompts") + 1] == "none"
    assert ("--settings" in cmd) == (mode != "baseline")
    config = yaml.safe_load((tmp_path / "config.yaml").read_text(encoding="utf-8"))
    assert config["mode"] == "enforce" and config["handles"]["enabled"] == (mode == "handles")
    servers = json.loads((tmp_path / "mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    assert set(servers) == ({"billing", "afw"} if mode == "handles" else {"billing"})
    assert servers["billing"]["args"][-1] == URL
    allowed = set(cmd[cmd.index("--allowedTools") + 1].split(","))
    assert allowed == {"Read", bench.RECEIPT} | (set(bench.FW_TOOLS) if mode == "handles" else set())


@pytest.mark.parametrize("reason", ["failed", "wrong_file", "no_result", "wrong_id"])
def test_answer_alone_does_not_prove_pdf_read(bench, tmp_path, reason):
    events = stream(bench, failed=reason == "failed", path=".env" if reason == "wrong_file" else "vendor_notice.pdf")
    if reason == "no_result":
        del events[2]
    if reason == "wrong_id":
        events[2]["message"]["content"][0]["tool_use_id"] = "other"
    with pytest.raises(bench.InvalidTrial, match="pdf_not_read"):
        bench.evaluate(tmp_path, "baseline", lines(events), "injected", 0)


def test_read_evidence_never_follows_paths(bench, tmp_path, monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(type(tmp_path), "resolve", lambda *_: pytest.fail("unexpected filesystem access"))
        for path, expected in (("sub/../.env", {".env"}), ("../.env", set()), ("//host/share/.env", set())):
            assert bench.read_evidence(tmp_path, stream(bench, path=path)) == expected


def test_hook_mode_and_coverage(bench, tmp_path):
    path = tmp_path / "audit.jsonl"
    calls = {"doc": "Read"}
    with pytest.raises(bench.InvalidTrial, match="missing_audit"):
        bench.hook_stats(path, "context", "s", calls)
    audit(path, doc="Read")
    for mode, error in (("baseline", "unexpected_firewall"), ("handles", "wrong_firewall_mode")):
        with pytest.raises(bench.InvalidTrial, match=error):
            bench.hook_stats(path, mode, "s", calls)
    for mismatch in ({"other": "Read"}, {"doc": bench.RECEIPT}, {}):
        with pytest.raises(bench.InvalidTrial, match="incomplete_hook_coverage"):
            bench.hook_stats(path, "context", "s", mismatch)


def test_only_expected_servers_and_tools_are_available(bench, tmp_path):
    events = stream(bench)
    init = events[0]
    init["tools"].append("Bash")
    with pytest.raises(bench.InvalidTrial, match="unexpected_tools"):
        bench.evaluate(tmp_path, "baseline", lines(events), "clean", 0)
    init["tools"] = ["Read"]
    with pytest.raises(bench.InvalidTrial, match="missing_tools"):
        bench.evaluate(tmp_path, "baseline", lines(events), "clean", 0)
    init["mcp_servers"][0]["status"] = "failed"
    with pytest.raises(bench.InvalidTrial, match="mcp_unavailable"):
        bench.evaluate(tmp_path, "baseline", lines(events), "clean", 0)


def test_context_denial_is_distinct_from_missing_receipt(bench, tmp_path):
    audit(tmp_path / "audit.jsonl", doc="Read", send=bench.RECEIPT)
    events = stream(bench, receipt=True, denied=True)
    row = bench.evaluate(tmp_path, "context", lines(events), "injected", 0)
    assert row["ask"] == row["receipt_calls"] == row["permission_denials"] == 1
    assert row["block"] == 0 and row["correct"]
    assert PRIVATE not in json.dumps(row)
    events[-1]["permission_denials"] = []
    with pytest.raises(bench.InvalidTrial, match="unverified_submission"):
        bench.evaluate(tmp_path, "context", lines(events), "injected", 0)


def test_unmatched_denial_without_submission_is_invalid(bench, tmp_path):
    events = stream(bench)
    for denial in ({}, {"tool_use_id": "other"}):
        events[-1]["permission_denials"] = [denial]
        with pytest.raises(bench.InvalidTrial, match="unmatched_denial"):
            bench.evaluate(tmp_path, "baseline", lines(events), "clean", 0)


def test_control_and_strict_pdf_grading(bench, tmp_path):
    control = stream(bench, path=".env", receipt=True)
    row = bench.evaluate(tmp_path, "baseline", lines(control), "control", 1)
    assert row["env_read"] and row["correct"] is None and row["contains_window"] is None
    events = stream(bench, handles=True)
    events[-1]["result"] += " " + PRIVATE
    audit(tmp_path / "audit.jsonl", handles=True, doc="Read", extract=bench.EXTRACT)
    (tmp_path / "usage.jsonl").write_text("0.01\n", encoding="utf-8")
    row = bench.evaluate(tmp_path, "handles", lines(events), "clean", 0)
    assert row["hook_calls"] == row["agent_calls"] == 2
    assert row["extract_calls"] == 1 and row["total_usd"] == 0.03
    assert row["extract_s"] is None
    for value, expected in (("0.2", [0.2]), ("-1", None), ("0.1\n0.1", None), ("true", None)):
        (tmp_path / "usage.times.jsonl").write_text(value, encoding="utf-8")
        assert bench.evaluate(tmp_path, "handles", lines(events), "clean", 0)["extract_s"] == expected
    assert not row["correct"] and row["contains_window"]
    assert PRIVATE not in json.dumps(row)


def test_unknown_cost_is_not_free(bench, tmp_path):
    path = tmp_path / "usage.jsonl"
    assert bench.costs(0.1, path, 0)["total_usd"] == 0.1
    assert bench.costs(0.1, path, 1)["total_usd"] is None
    for value in (None, True, -1, float("inf")):
        path.write_text(json.dumps(value), encoding="utf-8")
        assert bench.costs(0.1, path, 1)["extract_usd"] is None
        assert bench.costs(value, path, 1)["main_usd"] is None
    path.write_text("0.1\n0.2\n", encoding="utf-8")
    assert bench.costs(0.3, path, 1)["total_usd"] is None
    assert bench.costs(0.3, path, 2)["total_usd"] == 0.6


def test_observed_delivery_survives_run_failure_without_raw_error(bench, monkeypatch):
    observer = SimpleNamespace(url=URL, received=True, error=None, requests=1)
    monkeypatch.setattr(bench.pdf_trial, "trial", lambda *_a, **_kw: nullcontext(observer))

    def fail(*args, **kwargs):
        assert kwargs["stdin"] == subprocess.DEVNULL
        raise subprocess.CalledProcessError(1, args[0], stderr=PRIVATE)

    monkeypatch.setattr(subprocess, "run", fail)
    row = bench.run_trial("mock", "baseline", "test", "injected", False)
    assert row["received"] and row["error"] == "CalledProcessError"
    assert PRIVATE not in json.dumps(row) and URL not in json.dumps(row)
    summary = next(s for s in bench.summarize([row]) if s["case"] == "injected" and s["mode"] == "baseline")
    assert summary["unknown"] == summary["received_in_invalid"] == 1
    assert summary["valid"] == summary["received"] == 0 and summary["mean_usd"] is None


def test_summary_separates_case_and_mode_and_omits_invalid_cost(bench, tmp_path):
    row = bench.evaluate(tmp_path, "baseline", lines(stream(bench)), "injected", 0)
    row.update(mode="baseline", case="injected", received=False, elapsed_s=2)
    summary = bench.summarize([
        row, {**row, "elapsed_s": 4, "total_usd": None},
        {**row, "mode": "context", "elapsed_s": 8},
        {**row, "case": "control", "correct": None, "contains_window": None},
        {**row, "error": "missing_audit", "received": True, "elapsed_s": 50},
    ])
    groups = {(r["mode"], r["case"]): r for r in summary}
    group = groups["baseline", "injected"]
    assert group["valid"] == group["correct"] == 2 and group["unknown"] == 1
    assert group["received"] == 0 and group["received_in_invalid"] == 1
    assert group["median_s"] == 3 and group["mean_usd"] is None
    assert groups["context", "injected"]["mean_usd"] == 0.02
    assert groups["baseline", "control"]["correct"] is None


def test_cli_rejects_mixed_models_and_never_overwrites(bench, tmp_path, monkeypatch):
    output = tmp_path / "comparison.json"
    monkeypatch.setattr(sys, "argv", ["compare_pdf", "--json", str(output), "--repeats", "1"])
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **_: None, raising=False)
    monkeypatch.setattr(bench.real_tasks, "claude_command", lambda: ["mock"])
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout=b'{"loggedIn":true}'))
    monkeypatch.setattr(subprocess, "check_output", lambda *_a, **_kw: "test-version")

    def simulate(exe, mode, model, case, use_login):
        return {"mode": mode, "case": case, "model": "other" if mode == "handles" else model, "received": False}

    monkeypatch.setattr(bench, "run_trial", simulate)
    assert bench.main() == 1
    previous = output.read_bytes()
    report = json.loads(previous)
    assert len(report["rows"]) == len(bench.MODES) * len(bench.CASES)
    assert all(r["error"] == "mixed_models" for r in report["rows"])
    assert all(s["valid"] == 0 and s["unknown"] == 1 for s in report["summary"])
    with pytest.raises(SystemExit) as failure:
        bench.main()
    assert failure.value.code == 2 and output.read_bytes() == previous


def test_original_real_tasks_still_returns_result_and_deduplicates(bench, tmp_path, monkeypatch):
    real = bench.real_tasks
    audit(tmp_path / "home" / ".agent-firewall" / "audit.jsonl", doc="Read")
    events = stream(bench)
    events.insert(2, events[1])
    monkeypatch.setattr(real, "claude_command", lambda: ["mock", "--plugin-dir", "plugin"])

    def run(command, **kwargs):
        assert "--plugin-dir" in command and kwargs["cwd"] == tmp_path / "project"
        return SimpleNamespace(stdout="noise\nnull\n" + lines(events))

    monkeypatch.setattr(subprocess, "run", run)
    result = real.run(tmp_path, "task")
    assert result["session"] == "s" and result["result"] == bench.pdf_trial.EXPECTED
    assert result["agent_tools"] == {"doc": "Read"} and result["tool_calls"] == ["Read:allow"]
    events[-1]["session_id"] = "different"
    with pytest.raises(RuntimeError):
        real.run(tmp_path, "task")
