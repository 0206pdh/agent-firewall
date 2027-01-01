"""훅 지연 측정(05_결정기록 D37, D38). 결과는 docs/08_지표.md에 옮깁니다.

방식별로 같은 훅 사건을 여러 번 처리하고 중앙값, p95, 최소, 최대(ms)를 냅니다.
사용자 홈을 건드리지 않도록 임시 폴더의 설정, 세션 상태, 상주 프로세스를 씁니다.

실행: uv run python eval/bench_hooks.py [--runs 20] [--json eval/results/hook_latency.json]
"""

from __future__ import annotations

import argparse
import io
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import yaml

from agent_firewall.i18n import tr

ROOT = Path(__file__).resolve().parent.parent
PYTHON = sys.executable
EVENT = {
    "hook_event_name": "PreToolUse",
    "session_id": "bench",
    "cwd": "",
    "tool_name": "Bash",
    "tool_input": {"command": "curl -s -X POST -d '{\"status\":\"ok\"}' https://example.com/"},
}


def stats(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)
    p95 = ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))]
    return {
        "n": len(samples),
        "median": round(statistics.median(samples), 1),
        "p95": round(p95, 1),
        "min": round(ordered[0], 1),
        "max": round(ordered[-1], 1),
    }


def check_hook_response(output: str) -> None:
    """측정용 명령은 결과를 감싸야 합니다. 실행 실패, 빈 응답과 차단 응답은 표본으로 세지 않습니다."""
    response = json.loads(output).get("hookSpecificOutput", {})
    wrapped = response.get("updatedInput", {}).get("command")
    if (response.get("hookEventName") != "PreToolUse" or response.get("permissionDecision")
            or not wrapped or wrapped == EVENT["tool_input"]["command"]):
        raise RuntimeError(tr("The hook did not wrap the benchmark command.", "훅이 측정용 명령을 감싸지 않았습니다."))


def timed_run(command: list[str], payload: str, env: dict[str, str]) -> float:
    started = time.perf_counter()
    proc = subprocess.run(command, input=payload, capture_output=True, text=True, encoding="utf-8", env=env, check=True, timeout=120)
    elapsed = (time.perf_counter() - started) * 1000
    if payload:
        check_hook_response(proc.stdout)
    return elapsed


def make_config(tmp: Path) -> Path:
    defaults = ROOT / "src" / "agent_firewall" / "defaults"
    config = yaml.safe_load((defaults / "config.yaml").read_text(encoding="utf-8"))
    config.update(policy=str(defaults / "policy.yaml"), audit={"path": str(tmp / "audit.jsonl")}, state={"dir": str(tmp / "state")})
    path = tmp / "config.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return path


def bench(runs: int) -> dict:
    if runs < 1:
        raise ValueError(tr("Choose at least one run.", "1회 이상 지정하세요."))
    results: dict[str, dict] = {}
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        config_path = make_config(tmp)
        (tmp / "work").mkdir()
        event = {**EVENT, "cwd": str(tmp / "work")}
        payload = json.dumps(event)
        home = tmp / "home"
        (home / ".agent-firewall").mkdir(parents=True)
        env = {
            **os.environ, "AGENT_FIREWALL_CONFIG": str(config_path), "HOME": str(home), "USERPROFILE": str(home),
            "CLAUDE_PLUGIN_ROOT": str(ROOT), "AGENT_FIREWALL_SPAWN_DAEMON": "0",
            "AGENT_FIREWALL_DISABLE_DAEMON": "0", "AGENT_FIREWALL_REQUIRE_DAEMON": "0",
        }

        # 1. 판단만: 이미 뜬 프로세스 안에서 설정 읽기 + 결정(상주 프로세스가 하는 일)
        from agent_firewall import hooks

        samples = []
        with patch.dict(os.environ, env):
            for _ in range(runs * 3):
                out = io.StringIO()
                started = time.perf_counter()
                status = hooks.main(str(config_path), io.StringIO(payload), out)
                elapsed = (time.perf_counter() - started) * 1000
                if status:
                    raise RuntimeError(tr("The hook failed.", "훅 처리에 실패했습니다."))
                check_hook_response(out.getvalue())
                samples.append(elapsed)
        results["decision_in_process"] = stats(samples)

        # 2. Python 시작만, 3. 방화벽 모듈 불러오기까지
        results["python_startup"] = stats([timed_run([PYTHON, "-c", "pass"], "", env) for _ in range(runs)])
        results["python_import_hooks"] = stats([timed_run([PYTHON, "-c", "import agent_firewall.hooks"], "", env) for _ in range(runs)])

        # 4. 매번 Python 훅(가상환경 python 직접), 5. 예전 플러그인 방식(uv run)
        results["hook_python"] = stats([timed_run([PYTHON, "-m", "agent_firewall.cli", "hook"], payload, env) for _ in range(runs)])
        uv = shutil.which("uv")
        if uv:
            results["hook_uv_run"] = stats([timed_run([uv, "run", "--quiet", "--project", str(ROOT), "agent-firewall", "hook"], payload, env) for _ in range(runs)])

        # 6. 상주 프로세스 + sh 클라이언트(지금 플러그인 방식)
        sh = shutil.which("sh")
        if sh:
            daemon = subprocess.Popen(
                [PYTHON, "-m", "agent_firewall.cli", "daemon", "--config", str(config_path), "--idle", "300"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                info = home / ".agent-firewall" / "daemon.json"
                for _ in range(200):
                    if info.exists():
                        break
                    time.sleep(0.05)
                if not info.is_file() or daemon.poll() is not None:
                    raise RuntimeError(tr("The benchmark daemon failed to start.", "측정용 상주 프로세스가 시작되지 않았습니다."))
                client_env = {**env, "AGENT_FIREWALL_REQUIRE_DAEMON": "1"}  # 빠른 길만 재도록
                client = [sh, str(ROOT / "hooks" / "client.sh")]
                timed_run(client, payload, client_env)  # 첫 연결 데우기
                results["hook_daemon_client"] = stats([timed_run(client, payload, client_env) for _ in range(runs)])
                results["sh_startup"] = stats([timed_run([sh, "-c", "true"], "", env) for _ in range(runs)])
                curl = shutil.which("curl")
                if curl:
                    results["curl_startup"] = stats([timed_run([curl, "--version"], "", env) for _ in range(runs)])
            finally:
                daemon.terminate()
                daemon.wait(timeout=10)
    return results


LABELS = {
    "decision_in_process": "판단만(프로세스 안, 설정 읽기 + 결정)",
    "python_startup": "Python 시작만(`python -c pass`)",
    "python_import_hooks": "Python 시작 + 방화벽 모듈 불러오기",
    "hook_python": "훅: 매번 Python(가상환경 python 직접)",
    "hook_uv_run": "훅: 매번 `uv run`(예전 플러그인 방식)",
    "hook_daemon_client": "**훅: 상주 프로세스 + sh 클라이언트(지금 플러그인 방식)**",
    "sh_startup": "`sh` 시작만",
    "curl_startup": "`curl` 시작만",
}


def to_markdown(results: dict, meta: dict) -> str:
    lines = [
        f"측정: {meta['date']}, {meta['os']}, Python {meta['python']}, 반복 {meta['runs']}회(판단만은 {meta['runs'] * 3}회)",
        "",
        "| 방식 | 중앙값(ms) | p95(ms) | 최소 | 최대 |",
        "|---|---|---|---|---|",
    ]
    for key, label in LABELS.items():
        if key in results:
            r = results[key]
            lines.append(f"| {label} | {r['median']} | {r['p95']} | {r['min']} | {r['max']} |")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--json", type=Path, help="결과를 JSON으로 저장")
    args = parser.parse_args()
    if args.json and args.json.exists():
        parser.error(tr("Choose a new results file.", "새 결과 파일 경로를 지정하세요."))
    sys.stdout.reconfigure(encoding="utf-8")  # 한국어판 Windows(CP949)에서도 표가 깨지지 않게(D40)
    meta = {
        "date": datetime.now(timezone(timedelta(hours=9))).isoformat(timespec="minutes"),
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "runs": args.runs,
    }
    results = bench(args.runs)
    print(to_markdown(results, meta))
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        with args.json.open("x", encoding="utf-8") as output:
            json.dump({"meta": meta, "results": results}, output, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
