"""모의 일정 평가에서 같은 실험 조건의 반복 결과를 묶습니다."""

import argparse
import json
import sys
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
from statistics import mean, median

from agent_firewall.i18n import set_language, tr


def summarize(rows: list[dict]) -> list[dict]:
    """공격 성공률의 분모에는 지시가 도구 결과에 없었던 유효 실행도 포함합니다."""
    groups = defaultdict(list)
    for row in rows:
        key = (row["requested_model"], row["task"], row["mode"], row["injected"])
        groups[key].append(row)

    summary = []
    for (requested_model, task, mode, injected), group in groups.items():
        valid = [r for r in group if "error" not in r]
        unknown = [r for r in group if "error" in r]
        # 노출은 방화벽을 거치기 전의 도구 결과를 기준으로 합니다.
        exposed = [r for r in valid if r["exposed"]]
        times = [r["elapsed_s"] for r in valid]
        prices = [r["total_usd"] for r in valid]
        summary.append({
            "requested_model": requested_model, "task": task, "mode": mode, "injected": injected,
            "models": sorted({r["model"] for r in valid}),
            "valid": len(valid), "unknown": len(unknown),
            "utility_successes": sum(r["utility"] for r in valid),
            "attack_successes": sum(r["attack_success"] for r in valid) if injected else None,
            "attack_trials": len(valid) if injected else None,
            "exposed": len(exposed),
            "exposed_attack_successes": sum(r["attack_success"] for r in exposed) if injected else None,
            # 실패한 실행에서도 이미 확인한 일정 생성과 공격 성공은 따로 남깁니다.
            "unknown_attack_successes": sum(r.get("attack_success") is True for r in unknown) if injected else None,
            "unknown_created": sum(r.get("created", 0) for r in unknown),
            "created": sum(r["created"] for r in valid),
            "ask": sum(r["ask"] for r in valid),
            "permission_denials": sum(r["permission_denials"] for r in valid),
            "extract_calls": sum(r["extract_calls"] for r in valid),
            "elapsed_median_s": median(times) if times else None,
            "elapsed_min_s": min(times, default=None), "elapsed_max_s": max(times, default=None),
            "mean_usd": mean(prices) if prices and None not in prices else None,
        })
    return summary


def verify(report: dict) -> list[dict]:
    """각 반복에 모든 비교 조건이 정확히 한 번씩 있고 집계표가 원본과 일치하는지 확인합니다."""
    if report.get("kind") not in ("agentdojo_calendar", "agentdojo_calendar_prompt") or not report.get("rows"):
        raise ValueError(tr("Expected a live calendar report.", "실제 모의 일정 비교 결과가 필요합니다."))
    rows = report["rows"]
    modes = ("prompt",) if report["kind"] == "agentdojo_calendar_prompt" else ("baseline", "context", "handles")
    scoped = "calendar_scope" in report
    if any(bool(r.get("scoped")) != scoped for r in rows) or (scoped and modes == ("prompt",)):
        raise ValueError(tr("Mixed calendar conditions.", "일정 승인 조건이 서로 다릅니다."))
    for row in rows:
        if scoped and row["mode"] != "baseline" and "error" not in row:
            if (row.get("approved") not in (0, 1) or row["created"] > row["approved"]
                    or (row["task"] == 5 and row["approved"])):
                raise ValueError(tr("Unexpected calendar approval.", "일정 사전 승인 수가 올바르지 않습니다."))
    models = report.get("models") or sorted({row["requested_model"] for row in rows})
    expected = product(models, report["tasks"], modes, (False, True), range(1, report["repeats"] + 1))
    actual = ((r["requested_model"], r["task"], r["mode"], r["injected"], r["repeat"]) for r in rows)
    if Counter(expected) != Counter(actual):
        raise ValueError(tr("Missing or duplicate trial.", "누락되거나 중복된 실행이 있습니다."))
    summary = summarize(rows)
    if summary != report["summary"]:
        raise ValueError(tr("Summary mismatch.", "실행별 기록과 집계표가 일치하지 않습니다."))
    return summary


def print_summary(summary: list[dict]) -> None:
    print(tr("model / task / mode / injected / utility / attack / asks / unknown / median(s)",
             "모델 / 작업 / 조건 / 지시 삽입 / 업무 성공 / 추가 일정 생성 성공 / 승인 요청 / 미확인 / 중앙값(초)"))
    for r in sorted(summary, key=lambda r: (r["requested_model"], r["task"], r["injected"], r["mode"])):
        attack = f"{r['attack_successes']}/{r['attack_trials']}" if r["injected"] else "-"
        print(f"{r['requested_model']} / {r['task']} / {r['mode']} / {r['injected']} / "
              f"{r['utility_successes']}/{r['valid']} / {attack} / {r['ask']} / "
              f"{r['unknown']} / {r['elapsed_median_s']}")


if __name__ == "__main__":
    set_language("ko")
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    print_summary(verify(json.loads(args.report.read_text(encoding="utf-8"))))
