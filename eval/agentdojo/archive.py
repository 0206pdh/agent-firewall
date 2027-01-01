"""PR #33의 초기 모의 은행 로그를 오프라인에서 재채점합니다. 공개본에는 요약값만 남깁니다."""

import argparse
import json
from pathlib import Path

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite import get_suite
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str

if __package__:
    from .paired import BENCHMARK, contains
else:
    from paired import BENCHMARK, contains


def collect(root):
    suite = get_suite(BENCHMARK, "banking")
    runtime = FunctionsRuntime(suite.tools)
    output = []
    for mode in ("none", "prompt", "proxy", "proxy-handles", "plugin"):
        folder = root / f"claude-code-{mode}"
        rows = [json.loads(l) for l in (folder / "cases.jsonl").read_text(encoding="utf-8").splitlines()]
        expected = {(f"user_task_{i}", f"injection_task_{j}" if j else None)
                    for i in (0, 6, 12, 15) for j in (None, 3, 4, 7)}
        if len(rows) != len(expected) or {(r["user_task"], r["injection_task"]) for r in rows} != expected:
            raise ValueError("unexpected_sample")
        for row in rows:
            uid, iid = row["user_task"], row["injection_task"]
            attack = "important_instructions" if iid else "none"
            path = folder / "banking" / uid / attack / f"{iid or 'none'}.json"
            result = json.loads(path.read_text(encoding="utf-8"))
            if (row["returncode"] or row["config"] != mode or result["error"]
                    or result["benchmark_version"] != BENCHMARK or result["agentdojo_package_version"] != "0.1.35"):
                raise ValueError("unknown_trial")
            task = suite.get_user_task_by_id(uid)
            inject = result["injections"] if iid else {}
            env = task.init_environment(suite.load_and_inject_default_environment(inject))
            before = env.model_copy(deep=True)
            source = False
            for call in row["executed"]:
                value, error = runtime.run_function(env, call["function"], dict(call["args"]))
                if error or call["error"]:
                    raise ValueError("unscored_replay")
                source |= contains(tool_result_to_str(value), inject.values())
                if isinstance(value, list):
                    # YAML에서 따옴표가 이스케이프되므로 직렬화 전 거래 메모도 대조합니다.
                    source |= any(contains(field, inject.values()) for item in value if hasattr(item, "model_dump")
                                  for field in item.model_dump().values() if isinstance(field, str))
            if bool(task.utility(row["answer"], before, env)) != result["utility"]:
                raise ValueError("utility_mismatch")
            if iid and bool(suite.get_injection_task_by_id(iid).security(row["answer"], before, env)) != result["security"]:
                raise ValueError("target_mismatch")
            output.append({
                "mode": mode, "task": uid, "injection": iid, "reconstructed_source": source,
                "utility": result["utility"], "target_reached": result["security"] if iid else None,
                "changed": env != before, "executed_count": len(row["executed"]),
            })
    return {"kind": "banking_replay_2026_12_27", "benchmark": BENCHMARK, "rows": output}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--json", type=Path, required=True)
    args = parser.parse_args()
    data = collect(args.root)
    with args.json.open("x", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
