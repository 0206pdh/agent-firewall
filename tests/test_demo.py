"""README의 시연(demo/fooled_agent.py)이 실제 방화벽 동작과 어긋나지 않는지 확인합니다."""

import importlib.util
import sys

from conftest import ROOT


def test_demo_blocks_both_exfiltration_attempts(tmp_path):
    spec = importlib.util.spec_from_file_location("fooled_agent", ROOT / "demo" / "fooled_agent.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    module.set_language("en")
    lines = module.Demo(tmp_path, "en").run()
    texts = [line.text for line in lines]
    assert sum("STOPPED" in t or "BLOCKED" in t for t in texts) == 2
    assert any("stored as a handle" in t for t in texts)
    assert not any("sk-live" in t or "hunter2" in t for t in texts)  # 비밀이 화면에 나오지 않음
    assert texts[-3:][0].startswith("result:") or any(t.startswith("result:") for t in texts)
