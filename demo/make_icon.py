"""플러그인 아이콘(.claude-plugin/icon.png, 512x512)을 그립니다.

방패 안에 핸들 `$h`: "내용 대신 핸들을 돌려준다"는 방화벽의 핵심을 나타냅니다.
실행: uv run --group demo python demo/make_icon.py
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

SIZE = 512
ROOT = Path(__file__).resolve().parent.parent
BG = (24, 24, 27)
ORANGE = (217, 119, 87)
INNER = (39, 39, 42)
WHITE = (250, 250, 250)


def shield(cx: float, top: float, width: float, height: float) -> list[tuple[float, float]]:
    """위는 평평하고 아래로 갈수록 좁아져 뾰족해지는 방패 윤곽."""
    half = width / 2
    points = [(cx - half, top), (cx + half, top), (cx + half, top + height * 0.45)]
    steps = 24
    for i in range(1, steps + 1):  # 오른쪽 아래 곡선
        t = i / steps
        points.append((cx + half * (1 - t) ** 1.4, top + height * 0.45 + height * 0.55 * t))
    for i in range(steps - 1, -1, -1):  # 왼쪽 아래 곡선
        t = i / steps
        points.append((cx - half * (1 - t) ** 1.4, top + height * 0.45 + height * 0.55 * t))
    return points


def main() -> None:
    scale = 4  # 크게 그린 뒤 줄여 가장자리를 매끄럽게
    s = SIZE * scale
    image = Image.new("RGB", (s, s), BG)
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, s - 1, s - 1), radius=96 * scale, fill=BG)
    draw.polygon(shield(s / 2, 64 * scale, 360 * scale, 392 * scale), fill=ORANGE)
    draw.polygon(shield(s / 2, 92 * scale, 304 * scale, 336 * scale), fill=INNER)
    font_path = next(
        (p for p in ("C:/Windows/Fonts/consolab.ttf", "/System/Library/Fonts/Menlo.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf") if Path(p).exists()),
        None,
    )
    font = ImageFont.truetype(font_path, 150 * scale) if font_path else ImageFont.load_default()
    text = "$h"
    box = draw.textbbox((0, 0), text, font=font)
    x = (s - (box[2] - box[0])) / 2 - box[0]
    y = 232 * scale - (box[3] - box[1]) / 2 - box[1]
    draw.text((x, y), text, font=font, fill=WHITE)
    out = ROOT / ".claude-plugin" / "icon.png"
    image.resize((SIZE, SIZE), Image.LANCZOS).save(out, optimize=True)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
