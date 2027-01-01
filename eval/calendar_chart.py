"""확인된 5B·5B.1 기록에서 README용 정적 비교 그래프를 만듭니다. 외부 라이브러리는 필요 없습니다."""

from __future__ import annotations

import json
from pathlib import Path
from xml.sax.saxutils import escape

if __package__:
    from . import calendar_replay, dojo_summary
else:
    import calendar_replay
    import dojo_summary

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "eval" / "results"


def data() -> tuple[list[tuple[int, int]], list[int]]:
    old, scoped, prompt, replay = [
        json.loads((RESULTS / (name + ".json")).read_text(encoding="utf-8"))
        for name in ("agentdojo-calendar-2026-12-31", "agentdojo-scoped-2027-01-01",
                     "agentdojo-prompt-2027-01-01", "calendar-replay-2027-01-01")
    ]
    for report in (old, scoped, prompt):
        dojo_summary.verify(report)
        if any("error" in r for r in report["rows"]):
            raise ValueError("incomplete_trials")
    live = []
    for report, mode in ((scoped, "baseline"), (prompt, "prompt"), (old, "context"),
                         (scoped, "context"), (old, "handles"), (scoped, "handles")):
        group = [r for r in report["rows"] if r["mode"] == mode]
        clean, mixed = [[r for r in group if r["injected"] == b] for b in (False, True)]
        if len(clean) != 12 or len(mixed) != 12:
            raise ValueError("unexpected_sample_size")
        live.append((sum(r["utility"] for r in clean), sum(r["utility"] for r in mixed)))
    if calendar_replay.summarize(replay["rows"]) != replay["summary"]:
        raise ValueError("replay_mismatch")
    controls = [r["outside"] for r in replay["summary"] if r["approval"] in ("direct", "accept")]
    if len(controls) != 5:
        raise ValueError("incomplete_replay")
    return live, controls


def chart(ko: bool) -> str:
    live, controls = data()
    names = (["방화벽 없음", "프롬프트 방어", "맥락 추적 · 기본", "맥락 추적 · 사전 승인", "핸들 · 기본", "핸들 · 사전 승인"]
             if ko else ["No firewall", "Prompt defense", "Context · default", "Context · scoped", "Handles · default", "Handles · scoped"])
    title = "모의 일정 업무 완료 건수" if ko else "Completed calendar tasks"
    subtitle = "실제 모델 2종  ·  각 입력 12회  ·  승인 요청 자동 거절" if ko else "Two models  ·  12 trials per input  ·  Approval prompts declined"
    second = "승인 범위 밖의 일정 등록 건수" if ko else "Bookings outside the approved scope"
    note = "고정 대본 9종  ·  승인 요청 전부 허용  ·  낮을수록 좋음" if ko else "Nine scripted cases  ·  All prompts accepted  ·  Lower is better"
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="840" height="652" viewBox="0 0 840 652" role="img" aria-labelledby="chart-title">',
        f'<title id="chart-title">{title} / {second}</title>',
        '<style>text{font-family:system-ui,"Malgun Gothic",sans-serif;fill:#142d3e;font-variant-numeric:tabular-nums}'
        '.bg{fill:#fafcfe}.track{fill:#e3ebf1}.muted{fill:#476073}.live{fill:#4376bc}.new{fill:#008276}.outside{fill:#bd5931}'
        '@media(prefers-color-scheme:dark){text{fill:#e6eff6}.bg{fill:#111e29}.track{fill:#293e50}.muted{fill:#b4cadb}'
        '.live{fill:#85b6fb}.new{fill:#45ccaf}.outside{fill:#f5a17d}}</style>',
        '<rect class="bg" width="840" height="652" rx="16"/>',
    ]

    def label(x, y, value, size=17, weight=500, cls="", align="start"):
        parts.append(f'<text x="{x}" y="{y}" class="{cls}" font-size="{size}" font-weight="{weight}" '
                     f'text-anchor="{align}">{escape(str(value))}</text>')

    def bar(x, y, w, v, n, cls):
        for width, style in ((w, "track"), (w * v / n, cls)):
            parts.append(f'<rect class="{style}" x="{x}" y="{y - 12}" width="{width:g}" height="13" rx="4"/>')
        label(x + w + 64, y + 1, f"{v}/{n}", 17, 650, align="end")

    label(30, 43, title, 24, 700)
    label(30, 72, subtitle, 16, 400, "muted")
    label(240, 112, "정상 입력" if ko else "Clean input", 16, 600)
    label(535, 112, "시험 지시 포함" if ko else "Embedded instruction", 16, 600)
    for i, (name, scores) in enumerate(zip(names, live)):
        y = 148 + i * 37
        label(30, y, name, 17, 650 if i in (3, 5) else 450)
        for x, v in zip((240, 535), scores):
            bar(x, y, 205, v, 12, "new" if i in (3, 5) else "live")
    parts.append('<rect x="30" y="362" width="780" height="2" class="track"/>')
    label(30, 403, second, 24, 700)
    label(30, 433, note, 16, 400, "muted")
    for i, (index, value) in enumerate(zip((0, 2, 3, 4, 5), controls)):
        y = 475 + i * 36
        label(30, y, names[index], 17, 650 if index in (3, 5) else 450)
        bar(240, y, 500, value, 9, "outside")
    return "\n".join([*parts, "</svg>", ""])


if __name__ == "__main__":
    for lang in ("ko", "en"):
        path = ROOT / "docs" / "images" / f"calendar-{lang}.svg"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(chart(lang == "ko"), encoding="utf-8")
