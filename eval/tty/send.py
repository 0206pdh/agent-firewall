"""driver.py에 키를 보내거나 화면을 캡처합니다.

  python eval/tty/send.py <작업 폴더> text "입력할 글"
  python eval/tty/send.py <작업 폴더> key enter|esc|up|down|tab|ctrl-c|ctrl-d
  python eval/tty/send.py <작업 폴더> cap <이름>      # 지금 화면을 captures/<이름>.txt로
  python eval/tty/send.py <작업 폴더> show            # 지금 화면 출력
"""

import json
import shutil
import sys
import time
from pathlib import Path

base, kind = Path(sys.argv[1]), sys.argv[2]
if kind == "cap":
    (base / "captures").mkdir(exist_ok=True)
    shutil.copy(base / "screen.txt", base / "captures" / f"{sys.argv[3]}.txt")
elif kind == "show":
    sys.stdout.reconfigure(encoding="utf-8")
    print((base / "screen.txt").read_text(encoding="utf-8"))
else:
    (base / "inbox").mkdir(exist_ok=True)
    msg = {"type": kind, "data": sys.argv[3]}
    (base / "inbox" / f"{time.time_ns()}.json").write_text(json.dumps(msg), encoding="utf-8")
