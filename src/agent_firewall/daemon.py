"""상주 프로세스: 훅이 도구 호출마다 Python을 새로 띄우는 비용을 없앱니다(05_결정기록 D38).

`agent-firewall daemon`이 127.0.0.1의 임의 포트에서 기다리고, 훅은 가벼운 클라이언트(`hooks/client.sh`, sh + curl)로
사건을 보냅니다. 판단은 `hooks.main`과 같은 코드로 하므로 결과와 실패 시 닫힘 동작이 같습니다.
- 접속 정보(포트, 토큰, pid)는 `~/.agent-firewall/daemon.json`. 요청마다 토큰을 확인합니다.
- 일정 시간 요청이 없으면 스스로 끝나고 접속 정보를 지웁니다.
- 클라이언트가 실패하면 원래 방식(Python 훅)으로 처리하고, 그때 상주 프로세스를 띄웁니다(`ensure_daemon`).
"""

from __future__ import annotations

import base64
import hmac
import io
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from contextlib import closing
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from agent_firewall import __version__, hooks

INFO_PATH = Path.home() / ".agent-firewall" / "daemon.json"
IDLE_SECONDS = 1800
TOKEN_HEADER = "X-Agent-Firewall-Token"
_MAX_BODY = 16 * 1024 * 1024


class _Handler(BaseHTTPRequestHandler):
    server: _Server  # type: ignore[assignment]

    def log_message(self, *args: Any) -> None:  # 표준 오류로 접근 기록을 남기지 않음
        pass

    def _reply(self, status: int, body: str = "") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._reply(200, json.dumps({"ok": True, "pid": os.getpid()}))
        else:
            self._reply(404)

    def do_POST(self) -> None:
        ticket = self.headers.get("X-Exec-Ticket", "")
        length = int(self.headers.get("Content-Length") or 0)
        if length > _MAX_BODY:
            self.close_connection = True
            self._reply(413)
            return
        # 거절하더라도 본문을 먼저 읽습니다. 읽지 않고 답하면 Windows에서 연결이 끊겨 클라이언트가 오류를 받습니다.
        body = self.rfile.read(length)
        if self.path == "/exec" and ticket and ticket in hooks.EXEC_TICKETS:
            hooks.EXEC_TICKETS.discard(ticket)  # 감싼 명령은 접속 토큰 대신 한 번 쓰는 표로 /exec만 부를 수 있음(D39)
        elif not hmac.compare_digest(self.headers.get(TOKEN_HEADER, ""), self.server.token):
            self._reply(403)
            return
        self.server.touch()
        config_path = str(self.server.config_path)
        out = io.StringIO()
        if self.path == "/hook":
            # hooks.main은 내부 오류가 나도 PreToolUse를 막는 응답을 돌려줍니다(실패 시 닫힘).
            hooks.main(config_path, io.StringIO(body.decode("utf-8", errors="replace")), out)
        elif self.path == "/exec":
            encoded = self.headers.get("X-Command-B64", "")
            command_b64 = base64.b64encode(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))).decode("ascii")
            hooks.exec_main(
                config_path,
                self.headers.get("X-Session", "unknown"),
                self.headers.get("X-Tool", "Bash"),
                command_b64,
                io.BytesIO(body),
                out,
                cwd=_b64url(self.headers.get("X-Cwd-B64", "")) or None,
                generation=self.headers.get("X-Session-Generation"),
            )
        else:
            self._reply(404)
            return
        self._reply(200, out.getvalue())



def _b64url(value: str) -> str:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return ""

class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, config_path: Path, port: int = 0):
        super().__init__(("127.0.0.1", port), _Handler)
        self.config_path = config_path
        self.token = secrets.token_urlsafe(24)
        self.last_seen = time.monotonic()

    def touch(self) -> None:
        self.last_seen = time.monotonic()


def plugin_root() -> Path:
    """플러그인 실행 경로. 직접 실행한 경우 이 패키지를 포함하는 저장소를 사용합니다."""
    return Path(os.environ.get("CLAUDE_PLUGIN_ROOT") or Path(__file__).resolve().parents[2]).absolute()


def matches_runtime(info: dict[str, Any], config_path: str | Path) -> bool:
    """다른 플러그인 버전이나 설정으로 시작된 데몬을 재사용하지 않습니다."""
    return (
        info.get("version") == __version__
        and info.get("root") == plugin_root().as_posix()
        and info.get("config") == Path(config_path).absolute().as_posix()
    )


def write_info(server: _Server, info_path: Path) -> None:
    info_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = info_path.with_suffix(".tmp")
    # sh가 한 줄씩 읽습니다. Windows 경로는 역슬래시 이스케이프를 피하고 한글 경로를 그대로 씁니다.
    info = {
        "port": server.server_address[1],
        "token": server.token,
        "pid": os.getpid(),
        "version": __version__,
        "root": plugin_root().as_posix(),
        "config": server.config_path.absolute().as_posix(),
    }
    tmp.write_text(
        json.dumps(info, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",  # Windows에서도 LF: CR이 붙으면 sh 클라이언트가 포트를 못 읽고 늘 느린 길로 감
    )
    os.replace(tmp, info_path)


def serve(config_path: Path, *, info_path: Path = INFO_PATH, idle_seconds: float = IDLE_SECONDS, port: int = 0) -> None:
    server = _Server(Path(config_path), port)
    hooks.DAEMON_ENDPOINT = (server.server_address[1], server.token)  # 감싼 명령도 상주 프로세스로 보냄
    write_info(server, info_path)

    def watch_idle() -> None:
        while True:
            time.sleep(min(30.0, idle_seconds / 2))
            if time.monotonic() - server.last_seen > idle_seconds:
                server.shutdown()
                return

    threading.Thread(target=watch_idle, daemon=True).start()
    try:
        server.serve_forever()
    finally:
        server.server_close()
        try:
            info = json.loads(info_path.read_text(encoding="utf-8"))
            if info.get("pid") == os.getpid():
                info_path.unlink(missing_ok=True)
        except (OSError, ValueError):
            pass


def read_info(info_path: Path = INFO_PATH) -> dict[str, Any] | None:
    try:
        info = json.loads(info_path.read_text(encoding="utf-8"))
        return info if isinstance(info, dict) else None
    except (OSError, ValueError):
        return None


def is_alive(info: dict[str, Any] | None) -> bool:
    if not info or not isinstance(info.get("pid"), int) or not isinstance(info.get("port"), int) or not 0 < info["port"] <= 65535:
        return False
    try:
        # 프록시·리디렉션을 따르지 않고 로컬 상태만 확인합니다. 토큰은 보내지 않습니다.
        with closing(HTTPConnection("127.0.0.1", info["port"], timeout=0.5)) as connection:
            connection.request("GET", "/health")
            with connection.getresponse() as response:
                return response.status == 200 and json.loads(response.read(1024)) == {"ok": True, "pid": info["pid"]}
    except (OSError, HTTPException, ValueError):
        return False


def ensure_daemon(config_path: str | Path, info_path: Path = INFO_PATH) -> bool:
    """살아 있는 상주 프로세스가 없으면 백그라운드로 띄웁니다. 새로 띄웠으면 True."""
    info = read_info(info_path)
    if info and matches_runtime(info, config_path) and is_alive(info):
        return False
    lock = info_path.with_suffix(".spawn")
    info_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.close(fd)
    except FileExistsError:
        try:
            if time.time() - lock.stat().st_mtime < 15:
                return False  # 다른 훅이 띄우는 중
            lock.unlink(missing_ok=True)
        except FileNotFoundError:
            pass
        return False
    try:
        kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen([sys.executable, "-m", "agent_firewall.cli", "daemon", "--config", str(config_path)], **kwargs)
        return True
    finally:
        # 잠금은 잠시 남겨 두어 동시에 뜬 훅들이 여러 번 띄우지 않게 합니다(15초 뒤 무시).
        pass
