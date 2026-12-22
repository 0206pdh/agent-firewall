"""대화형 Claude Code를 가상 터미널(Windows ConPTY)에 띄우고 원격으로 조작합니다(진행 기록 4단계 17.2절).

헤드리스(`claude -p`)에서는 확인 창이 자동으로 취소되므로, 대화형 창을 시험하려면 실제 터미널 화면이 필요합니다.
- `<폴더>/inbox/*.json`({"type": "text"|"key", "data": ...})을 받아 키를 보냅니다(`send.py`).
- 화면을 `<폴더>/screen.txt`에 계속 씁니다. `send.py cap <이름>`으로 `captures/<이름>.txt`에 저장합니다.

실행(Windows):
  uv run --no-project --with pywinpty --with pyte python eval/tty/driver.py <작업 폴더> <시험 폴더> <claude.exe> --plugin-dir <레포>
"""
import json, os, sys, time, threading
from pathlib import Path
import pyte
from winpty import PtyProcess

base = Path(sys.argv[1]); cwd = sys.argv[2]; cmd = sys.argv[3:]
inbox = base / "inbox"; inbox.mkdir(parents=True, exist_ok=True)
COLS, ROWS = 140, 50
screen = pyte.Screen(COLS, ROWS); stream = pyte.Stream(screen)
env = dict(os.environ); env.pop("CLAUDECODE", None); env["TERM"] = "xterm-256color"
proc = PtyProcess.spawn(cmd, cwd=cwd, dimensions=(ROWS, COLS), env=env)
lock = threading.Lock()
log = open(base / "raw.log", "a", encoding="utf-8")

def reader():
    while proc.isalive():
        try:
            data = proc.read(4096)
        except EOFError:
            break
        with lock:
            stream.feed(data); log.write(data); log.flush()
threading.Thread(target=reader, daemon=True).start()

KEYS = {"enter": "\r", "esc": "\x1b", "up": "\x1b[A", "down": "\x1b[B", "tab": "\t", "ctrl-c": "\x03", "ctrl-d": "\x04"}
while proc.isalive():
    for f in sorted(inbox.glob("*.json")):
        msg = json.loads(f.read_text(encoding="utf-8")); f.unlink()
        if msg["type"] == "text":
            for ch in msg["data"]:
                proc.write(ch); time.sleep(0.005)
        else:
            proc.write(KEYS[msg["data"]])
        time.sleep(0.2)
    with lock:
        lines = [l.rstrip() for l in screen.display]
    (base / "screen.tmp").write_text("\n".join(lines), encoding="utf-8")
    for _ in range(10):
        try:
            os.replace(base / "screen.tmp", base / "screen.txt"); break
        except PermissionError:
            time.sleep(0.05)
    time.sleep(0.3)
(base / "screen.txt").write_text("[process exited]", encoding="utf-8")
