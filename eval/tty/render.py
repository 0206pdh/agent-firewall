"""터미널 화면 캡처(텍스트)를 PNG로 그립니다. 넓은 글자(한글)는 두 칸. 글꼴은 Windows의 Cascadia Mono, 맑은 고딕.

  uv run --group demo python eval/tty/render.py <captures 폴더> <출력 폴더>
"""
import re, sys, unicodedata
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

src, out = Path(sys.argv[1]), Path(sys.argv[2])
mono = ImageFont.truetype("C:/Windows/Fonts/CascadiaMono.ttf", 15)
wide = ImageFont.truetype("C:/Windows/Fonts/malgun.ttf", 14)
cell_w = int(mono.getlength("M")) + 0
line_h = 20
BG, FG, DIM = (24, 24, 27), (228, 228, 231), (161, 161, 170)
ACCENT = (251, 191, 36)

def width(ch):
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1

for f in sorted(src.glob("*.txt")):
    lines = f.read_text(encoding="utf-8").splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    text = "\n".join(lines)
    lines = re.sub(r"\n{3,}", "\n\n", text).split("\n")
    cols = max((sum(width(c) for c in l) for l in lines), default=80)
    img = Image.new("RGB", (cols * cell_w + 24, len(lines) * line_h + 44), BG)
    d = ImageDraw.Draw(img)
    d.text((12, 8), f.stem, font=mono, fill=ACCENT)
    for i, line in enumerate(lines):
        x = 12
        color = ACCENT if "agent-firewall" in line or "Hook PreToolUse" in line else FG
        for ch in line:
            w = width(ch)
            font = wide if w == 2 or ord(ch) > 0x2fff and not (0x2500 <= ord(ch) <= 0x259f) else mono
            d.text((x, 32 + i * line_h), ch, font=font, fill=color)
            x += w * cell_w
    img.save(out / f"{f.stem}.png")
    (out / f"{f.stem}.txt").write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
    print(f.stem, img.size)
