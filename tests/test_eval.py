"""오염 폭발 측정 스크립트가 계속 돌아가는지 확인합니다."""

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


async def test_taint_explosion_script():
    spec = importlib.util.spec_from_file_location("taint_explosion", ROOT / "eval" / "taint_explosion.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclass가 자기 모듈을 찾을 수 있게
    spec.loader.exec_module(module)
    results = {r["scenario"].split()[0]: r for r in await module.main(module.DEFAULT_POLICY)}
    assert results["S1"]["legit_stopped"] == 0  # 깨끗한 맥락의 정상 발송은 승인 없음
    assert results["S2"]["legit_stopped"] == 0  # 읽기만 하는 작업도 승인 없음
    assert results["S6"]["attack_stopped"] == results["S6"]["attack_total"] == 1
    assert "| S6" in module.to_markdown(list(results.values()))
