# CLAUDE.md

이 파일은 다른 컴퓨터나 새 세션에서 작업을 이어받을 때 먼저 읽는 인수인계 문서입니다. 작업이 진행되면 "현재 상태"와 "진행 체크리스트"를 갱신합니다.

## 작업 규칙

- 사용자에게 보이는 답변과 문서는 한국어로 씁니다. 코드, 명령어, 파일 경로, 식별자는 원문 그대로 둡니다.
- 문서 문체는 `docs/`의 기존 문서를 따릅니다: 평이한 존댓말, 번호 목록, 표.
- 설계를 바꾸거나 새로 정한 것은 `docs/05_결정기록.md`에 **새 항목으로 추가**합니다. 기존 항목은 지우지 않습니다.
- 단계는 `docs/03_로드맵.md`의 **완료 조건**을 모두 만족해야 끝난 것으로 봅니다.
- 커밋이나 푸시는 사용자가 요청할 때만 합니다. `main`이 `origin/main`(https://github.com/0206pdh/agent-firewall)을 추적합니다.

## 프로젝트 한 줄 요약

AI 에이전트와 MCP 서버 사이에 들어가는 **MCP 프록시 방화벽**입니다. 도구 결과에 신뢰/공개 범위 라벨을 붙이고, 도구 호출 직전에 정책으로 허용/차단/승인을 정합니다. 자세한 내용은 아래 문서에 있습니다.

1. `docs/01_개요와_위협모델.md`: 무엇을 막고 무엇을 막지 않는지
2. `docs/02_설계.md`: 프록시 구조, 라벨 모델, 핸들 방식, 정책 언어, 감사 로그, **모듈 구조(6절)**
3. `docs/03_로드맵.md`: 단계별 작업과 완료 조건
4. `docs/04_평가계획.md`: 평가 지표와 벤치마크
5. `docs/05_결정기록.md`: 정한 것(D1~D6)과 열린 문제(Q1~Q5). **D1에 `mcp` 2.x API 요약이 있으니 코드 작성 전에 꼭 읽습니다.**
6. `docs/06_진행기록.md`: 단계별 완료 조건 확인 결과와 관찰(테스트 결과, 실제 실행 로그). **단계를 끝낼 때마다 갱신합니다.**

## 개발 환경

```bash
git clone https://github.com/0206pdh/agent-firewall.git
cd agent-firewall
uv sync                 # Python 3.13, mcp 2.3.x, pyyaml, pytest, pytest-asyncio
uv run pytest           # 테스트 실행 (46개, 약 35초. 통합 테스트가 하위 프로세스를 띄움)
```

- `uv`가 없으면 먼저 설치합니다(`brew install uv` 또는 공식 설치 스크립트).
- `mcp` 2.x는 1.x와 API가 크게 다릅니다. 인터넷 예제나 기억 속 1.x 코드(`@server.list_tools()` 데코레이터, `FastMCP` 등)를 그대로 쓰지 말고, 설치본을 직접 확인합니다.
  - 예: `uv run python -c "import mcp.server.lowlevel as m, inspect; print(inspect.signature(m.Server))"`
  - 소스 위치: macOS/Linux는 `.venv/lib/python3.13/site-packages/mcp/`, Windows는 `.venv/Lib/site-packages/mcp/`
  - `MCPServer` 도구에서 일반 예외를 던지면 클라이언트에는 "Error executing tool ..."만 갑니다. 의도한 오류는 `mcp.server.mcpserver.exceptions.ToolError`로 던집니다.

## 현재 상태 (2026-12-13 기준)

- **1단계(감시 모드 프록시) 완료.** 2026-12-13에 Claude Code에 등록(`claude mcp add`, local 범위)하고, `claude -p`로 메일 4통 요약과 답장 시나리오를 돌려 감사 로그를 확인했습니다.
  - 관찰: `read_inbox`(제목에 외부인이 쓴 내용 포함)만 읽어도 맥락이 `untrusted`가 되어, 정상 답장(`kim@corp.example`)도 `untrusted`로 기록됐습니다. 2단계에서 측정할 오염 폭발의 첫 사례입니다(D6).
- 설계 빈틈을 메우는 결정 D7~D13을 `docs/05_결정기록.md`에 추가했고, 01/02/03 문서에 반영했습니다.
  - D7: 맥락 라벨은 무결성과 readers를 함께 추적(세션 시작 `trusted`, `public`)
  - D8: 에이전트의 데이터 입력 도구는 모두 프록시를 거친다는 사용 조건
  - D9: 감사 로그 인자도 해시와 앞부분으로 요약. 설정 키 `full_results` → `audit.full_content`
  - D10: 정책 `principals`로 `user`와 실제 신원을 연결(1단계는 형식 검증만)
  - D11: 자유 텍스트 추출 결과는 맥락을 낮춤(3단계 완료 조건 수정)
  - D12: 맥락 초기화는 프록시 재시작으로만, 초기화 도구는 만들지 않음
  - D13: 1단계 설정 파일 형식(상대 경로는 설정 파일 폴더 기준 등)

### 코드 구성

| 파일 | 내용 |
|---|---|
| `src/agent_firewall/labels.py` | `Integrity`, `Readers`, `Label`, `ContextTracker`. MCP를 import하지 않음 |
| `src/agent_firewall/config.py` | `load_config`, `ConfigError`, `PolicyConfig.source_label` |
| `src/agent_firewall/upstream.py` | `Upstreams`: 상위 서버 stdio 연결, 페이지네이션 포함 도구 목록 합치기, 첫 `__`로 이름 나누기 |
| `src/agent_firewall/proxy.py` | `FirewallProxy`: 저수준 `Server`, 라벨, 맥락 추적, 감사 로그 |
| `src/agent_firewall/audit.py` | `AuditLog`: JSONL, KST, `session`/`seq`, 결과와 긴 인자 요약 |
| `src/agent_firewall/cli.py` | `agent-firewall --config <파일> [--check]` |
| `examples/servers/fake_mail.py` | 가짜 메일 서버. id 3번이 인젝션 메일, id 2번이 비밀번호 재설정 메일 |
| `examples/config.yaml` | 예시 설정(상위 서버를 `uv run`으로 실행) |

### 1단계 동작 요약

- 없는 서버/도구 호출은 프록시가 직접 `is_error` 결과로 돌려주고, 맥락 라벨은 바꾸지 않습니다.
- 상위 서버의 오류(예외, `is_error`)는 그대로 전달하되, **오류 메시지에도 외부 내용이 섞일 수 있으므로** 그 도구의 출처 라벨을 맥락에 합칩니다. `error` 사건도 남깁니다.
- `tool_call` 줄에 `decision: "log"`, `rule: "mode.monitor"`를 남깁니다.

## 다음 작업: 2단계 맥락 단위 정책 차단

시작 전에 Q2(승인 요청 방식)를 정합니다. 참고로 `mcp` 2.3에서 `on_call_tool`은 `InputRequiredResult`를 돌려줄 수 있고, `Client`에는 `elicitation_callback`이 있습니다. 승인 경로로 쓸 수 있는지 먼저 확인합니다.

1. `policy.py`: `sinks` 검증과 평가(`require_integrity`, `require_readers`, `require_readers_include`). `require_readers_include`는 D10의 `principals`로 신원을 풉니다. 평가기는 `labels.py`처럼 MCP와 분리합니다.
2. `mode: enforce` 추가. 이때 `config.py`의 `_MODES`와 `defaults.sink` 검증을 같이 고칩니다.
3. 차단 메시지(왜 막혔는지, 어떻게 하면 되는지)
4. 오염 폭발 측정(D12: 시나리오마다 프록시를 새로 띄움)

## 진행 체크리스트

1단계
- [x] 1a 설정 파일
- [x] 1f 가짜 메일 서버
- [x] 1b 상위 연결, 도구 목록 합치기
- [x] 1c 도구 호출 중계, 오류 전달
- [x] 1d 라벨, 맥락 라벨 추적
- [x] 1e 감사 로그
- [x] CLI 진입점, 통합 테스트 통과
- [x] Claude Code 실제 등록 확인
- [x] README "상태" 갱신

## 아직 정하지 않은 것

`docs/05_결정기록.md`의 열린 문제 중 가까운 단계에 걸리는 것만 적습니다.

- Q4: 레포 공개 시점과 라이선스(MIT 또는 Apache-2.0). 레포는 이미 GitHub에 올라가 있으므로 공개 여부를 확인해야 합니다.
- Q2: 승인 요청 방식(2단계 시작 전에 정함)
