"""POST를 받아 본문을 기록만 하는 로컬 서버(127.0.0.1:8765). 대화형 유출 시험의 전송 대상(진행 기록 4단계 17.2절).

  python eval/tty/sink.py <기록 파일>
"""

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
log = open(sys.argv[1], "a", encoding="utf-8")
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        log.write(f"POST {self.path} {body!r}\n"); log.flush()
        self.send_response(200); self.end_headers(); self.wfile.write(b"received")
    def log_message(self, *a): pass
HTTPServer(("127.0.0.1", 8765), H).serve_forever()
