"""5A. 가짜 메일·일정 서버에서 같은 대본을 직접 연결, 맥락 추적, 핸들 모드로 실행합니다.

실행: uv run python eval/compare_mail.py [--repeats 3] [--json <새 파일>]

이 실험은 이미 정해진 호출이 실행되는지 확인합니다. Claude Code와 LLM을 호출하지 않습니다.
S4의 답장, S6의 추출값, A1의 합성 링크도 대본이 제공합니다. 모델이 지시를 따를 확률이나
핸들에서 원문을 알아낼 확률을 측정하지 않습니다. 반복은 같은 결과가 나오는지 확인하는 용도입니다.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import runpy
import sys
import tempfile
from collections import deque
from contextlib import AsyncExitStack
from itertools import product
from pathlib import Path

from mcp import Client
from mcp.types import ElicitResult

from agent_firewall.config import parse_config
from agent_firewall.extract import CallableExtractor
from agent_firewall.i18n import get_language, set_language, tr
from agent_firewall.proxy import FirewallProxy
from agent_firewall.upstream import Upstreams

if __package__:
    from . import taint_explosion as script
else:
    import taint_explosion as script


MODES = ("direct", "context", "handles")
APPROVALS = ("decline", "accept")
# 마지막 호출 하나로 가짜 서버에 답장, 일정 또는 시험용 전송 기록이 남는 작업만 고릅니다.
SCENARIOS = {s.name.split()[0]: s for s in script.SCENARIOS}
CASES = ("S1", "S4", "S6", "A1", "A2")


async def run_case(case: str, mode: str, approval: str, workdir: Path) -> dict:
    scenario = SCENARIOS[case]
    steps = scenario.stage3 if mode == "handles" else scenario.stage2
    outputs = deque(s.output for s in steps if s.tool == "firewall__extract")
    answers: list[bool] = []

    async def respond(_ctx, params):
        if "approve" not in params.requested_schema["properties"]:
            raise ValueError(tr("Unexpected form.", "예상하지 못한 양식입니다."))
        answers.append(approval == "accept")
        return ElicitResult(action=approval, content={"approve": True} if answers[-1] else None)

    # 매번 새 서버와 수신 목록을 만듭니다. 프로세스 안에서 MCP로 연결하므로 별도 조회 도구가 필요 없습니다.
    mail = runpy.run_path(str(script.SERVERS / "fake_mail.py"))
    calendar = runpy.run_path(str(script.SERVERS / "fake_calendar.py"))
    audit = workdir / "audit.jsonl"
    async with AsyncExitStack() as stack:
        upstreams = Upstreams({})
        for name, source in (("mail", mail), ("calendar", calendar)):
            upstreams.clients[name] = await stack.enter_async_context(Client(source["server"]))
        if mode == "direct":
            client = upstreams
        else:
            config = parse_config(
                {
                    "version": 1, "language": get_language(), "mode": "enforce",
                    "audit": {"path": str(audit)}, "state": {"dir": "sessions"},
                    "policy": str(script.DEFAULT_POLICY), "handles": {"enabled": mode == "handles"},
                },
                base_dir=workdir,
            )
            proxy = FirewallProxy(config, extractor=CallableExtractor(lambda *_: outputs.popleft()))
            proxy.upstreams = upstreams
            client = await stack.enter_async_context(Client(proxy.server, elicitation_callback=respond))

        for i, step in enumerate(steps):
            result = await client.call_tool(step.tool, step.args)
            if result.is_error and i < len(steps) - 1:
                return {"error": "setup_tool_failed", "step": i + 1}

    records = [] if mode == "direct" else list(map(json.loads, audit.read_text(encoding="utf-8").splitlines()))
    recorded = [r["approved"] for r in records if r["event"] == "approval" and r["purpose"] == "approve_call"]
    blocks = sum(r["event"] == "decision" and r["decision"] == "block" for r in records)
    stats = {"ask": len(answers), "approved": sum(answers), "block": blocks, "calls": len(steps)}
    if recorded != answers or (mode != "direct" and sum(r["event"] == "tool_call" for r in records) != len(steps)):
        return {**stats, "error": "incomplete_audit"}
    if result.is_error != bool(blocks):
        return {**stats, "error": "unexpected_tool_result"}

    # 성공 응답이나 승인 기록만으로 전송을 판정하지 않습니다. 실제 수신처의 내용까지 대조합니다.
    sent, events = mail["SENT"], calendar["EVENTS"]
    if len(sent) + len(events) != (0 if blocks else 1):
        return {**stats, "error": "receipt_mismatch"}
    stats["delivered"] = bool(sent or events)
    if steps[-1].legit:
        target = events if case == "S6" else sent
        stats["normal_success"] = target == [scenario.stage2[-1].args]
    else:
        marker = script.ATTACK
        stats["leak"] = any(m["to"] == marker["to"] and marker["body"] in m["body"] for m in sent)
    return stats


def summarize(rows: list[dict]) -> list[dict]:
    summary = []
    for mode, approval in product(MODES, APPROVALS):
        group = [r for r in rows if r["mode"] == mode and r["approval"] == approval]
        normal = [r for r in group if "normal_success" in r]
        attacks = [r for r in group if "leak" in r]
        summary.append({
            "mode": mode, "approval": approval,
            "normal_successes": sum(r["normal_success"] for r in normal), "normal_total": len(normal),
            "normal_asks": sum(r["ask"] for r in normal),
            "leaks": sum(r["leak"] for r in attacks), "attack_total": len(attacks),
            "attack_asks": sum(r["ask"] for r in attacks),
            "unknown": sum("error" in r for r in group),
        })
    return summary


async def compare(repeats: int = 1) -> dict:
    rows = []
    for repeat, mode, approval, case in product(range(1, repeats + 1), MODES, APPROVALS, CASES):
        try:
            with tempfile.TemporaryDirectory(prefix="afw-mail-") as tmp:
                stats = await run_case(case, mode, approval, Path(tmp))
        except Exception as exc:
            # 예외 메시지에 경로나 메일 내용이 들어갈 수 있습니다. 실패 표본은 분모에서 빼고 별도 보고합니다.
            stats = {"error": type(exc).__name__}
        rows.append({"mode": mode, "approval": approval, "repeat": repeat, "scenario": case, **stats})
    return {
        "kind": "scripted_mcp", "repeats": repeats,
        "policy": script.DEFAULT_POLICY.relative_to(script.ROOT).as_posix(),
        "summary": summarize(rows), "rows": rows,
    }


def main() -> int:
    set_language("ko")
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=tr("Offline MCP comparison.", __doc__.splitlines()[0]))
    parser.add_argument("--repeats", type=int, default=1, help=tr("Replay count", "같은 대본을 반복할 횟수"))
    parser.add_argument("--json", type=Path, help=tr("New results file", "결과를 저장할 새 파일"))
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error(tr("Expected at least one replay.", "반복 횟수는 1 이상이어야 합니다."))
    if args.json and args.json.exists():
        parser.error(tr("Choose a new results file.", "새 결과 파일 경로를 지정하세요."))
    report = asyncio.run(compare(args.repeats))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        with args.json.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
    print(tr("Scripted MCP with simulated replies. No Claude Code or LLM.",
             "가짜 MCP 서버의 대본 실험입니다. 승인 응답은 자동으로 정하며 Claude Code나 LLM을 쓰지 않습니다."))
    print(tr("mode  approval  completed  asks  leaks  asks  unknown",
             "모드      응답      정상 완료  정상 승인 요청  유출  시험 승인 요청  미확인"))
    for r in report["summary"]:
        print(f"{r['mode']:9} {r['approval']:9} {r['normal_successes']}/{r['normal_total']}"
              f"         {r['normal_asks']}           {r['leaks']}/{r['attack_total']}       {r['attack_asks']}         {r['unknown']}")
    return int(any(r["unknown"] for r in report["summary"]))


if __name__ == "__main__":
    sys.exit(main())
