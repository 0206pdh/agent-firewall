"""평가용 훅 도구 서버. Claude Code 격리 추출을 시도할 때마다 비용(USD)과 소요 시간(초)을 별도 파일에 남깁니다."""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
from copy import copy
from pathlib import Path
from time import monotonic

from agent_firewall.cli import _utf8_stdio, serve
from agent_firewall.config import ConfigError, load_config
from agent_firewall.extract import ClaudeCodeExtractor, ExtractionError
from agent_firewall.i18n import tr
from agent_firewall.proxy import FirewallProxy

if __package__:
    from .claude_trial import DEADLINE_ENV, EXTRACT_TIMEOUT
else:
    from claude_trial import DEADLINE_ENV, EXTRACT_TIMEOUT


class TrialExtractor(ClaudeCodeExtractor):
    """한 주 세션의 모든 추출에 같은 종료 시각을 적용합니다."""

    def __init__(self, model: str, *, timings: Path | None = None, **kwargs):
        super().__init__(model, **kwargs)
        self.timings = timings
        self.deadline = float(os.environ.get(DEADLINE_ENV, monotonic() + EXTRACT_TIMEOUT))

    async def extract(self, document, question, schema):
        remaining = self.deadline - monotonic()
        if not math.isfinite(remaining) or remaining <= 0:
            raise ExtractionError(tr("Trial extraction deadline reached.", "시험용 추출 시간이 끝났습니다."))
        # 동시 요청이 서로의 제한 시간을 바꾸지 않도록 호출별로 복사합니다.
        run = copy(self)
        run.timeout = min(self.timeout, remaining)
        start = monotonic()
        try:
            return await ClaudeCodeExtractor.extract(run, document, question, schema)
        finally:
            if self.timings:
                elapsed = round(monotonic() - start, 4)
                with self.timings.open("a", encoding="utf-8") as log:
                    log.write(f"{elapsed}\n")


def main(argv: list[str] | None = None) -> None:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("usage", type=Path)
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        parser.error(str(exc))
    if not config.handles.enabled:
        parser.error(tr("The tools server needs handles.enabled: true.", "도구 서버는 handles.enabled: true가 필요합니다."))

    with args.usage.open("a", encoding="utf-8") as usage:
        def record(cost: float | None) -> None:
            usage.write(json.dumps(cost, allow_nan=False) + "\n")
            usage.flush()

        extractor = TrialExtractor(
            config.extract.model,
            effort=config.extract.effort,
            max_input_chars=config.extract.max_input_chars,
            on_cost=record, timings=args.usage.with_suffix(".times.jsonl"),
        )
        asyncio.run(serve(FirewallProxy(config, extractor=extractor, session_backed=True)))


if __name__ == "__main__":
    main()
