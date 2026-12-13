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
uv run pytest           # 테스트 실행 (80개, 약 70초. 통합 테스트가 하위 프로세스를 띄움)
```

- `uv`가 없으면 먼저 설치합니다(`brew install uv` 또는 공식 설치 스크립트).
- `mcp` 2.x는 1.x와 API가 크게 다릅니다. 인터넷 예제나 기억 속 1.x 코드(`@server.list_tools()` 데코레이터, `FastMCP` 등)를 그대로 쓰지 말고, 설치본을 직접 확인합니다.
  - 예: `uv run python -c "import mcp.server.lowlevel as m, inspect; print(inspect.signature(m.Server))"`
  - 소스 위치: macOS/Linux는 `.venv/lib/python3.13/site-packages/mcp/`, Windows는 `.venv/Lib/site-packages/mcp/`
  - `MCPServer` 도구에서 일반 예외를 던지면 클라이언트에는 "Error executing tool ..."만 갑니다. 의도한 오류는 `mcp.server.mcpserver.exceptions.ToolError`로 던집니다.

## 현재 상태 (2026-12-13 기준)

- **1단계(감시 모드 프록시), 2단계(맥락 단위 정책 차단) 완료.** 1단계는 PR #1로 `main`에 머지됐습니다.
- 각 단계의 완료 조건 확인 결과, 측정표, 실제 Claude Code 실행 로그는 `docs/06_진행기록.md`에 있습니다.
- 지금까지의 결정: D7~D13(1단계 중 설계 빈틈), D14~D18(2단계). 요점은 아래와 같습니다.
  - D7 맥락 라벨 = 무결성 + readers, D8 모든 입력이 프록시를 거친다는 사용 조건, D12 맥락 초기화는 재시작으로만
  - D14 승인은 MCP elicitation, 없으면 차단(Q2 해결). D15 `sinks`에 없는 도구는 맥락이 untrusted일 때만 위반
  - D16 인자 규칙 의미, D17 감시 모드의 `would_decide`, D18 차단 메시지는 맥락을 바꾸지 않음

### 코드 구성

| 파일 | 내용 |
|---|---|
| `src/agent_firewall/labels.py` | `Integrity`, `Readers`(`allows`로 principal 풀기), `Label`, `ContextTracker`. MCP 없음 |
| `src/agent_firewall/policy.py` | `parse_sinks`, `SinkPolicy.evaluate` → `Decision(action, violations)`. MCP 없음 |
| `src/agent_firewall/config.py` | `load_config`, `ConfigError`. `mode`는 `monitor`/`enforce` |
| `src/agent_firewall/upstream.py` | `Upstreams`: 상위 서버 stdio 연결, 도구 목록 합치기, 첫 `__`로 이름 나누기 |
| `src/agent_firewall/proxy.py` | `FirewallProxy`: 라벨, 맥락, 정책 판단, 차단, 승인(legacy `elicitation/create`와 2026-07-28 `InputRequiredResult` 둘 다) |
| `src/agent_firewall/audit.py` | `AuditLog`: JSONL, KST, `session`/`seq`, 결과와 긴 인자 요약 |
| `src/agent_firewall/cli.py` | `agent-firewall --config <파일> [--check]` |
| `examples/servers/fake_mail.py` | 가짜 메일 서버. id 3번이 인젝션 메일, id 2번이 비밀번호 재설정 메일 |
| `examples/policies/mail.yaml` | 예시 정책 |
| `examples/config.yaml` | 예시 설정(`mode: enforce`, 상위 서버는 `uv run`으로 실행). Claude Code에 이 파일로 등록돼 있음 |
| `eval/taint_explosion.py` | 오염 폭발 측정(시나리오 S1~S6, LLM 없이 감시 모드로 `would_decide` 집계) |

### 알아 둘 동작

- 없는 서버/도구 호출과 차단 메시지는 프록시가 직접 쓰므로 맥락 라벨을 바꾸지 않습니다.
- 상위 서버의 오류 메시지에는 그 도구의 출처 라벨을 붙입니다(외부 내용이 섞일 수 있음).
- 2026-07-28 승인 재호출은 `request_state` 토큰이 도구 이름과 인자 해시에 맞을 때만 인정하고, `tool_call`을 다시 기록하지 않습니다.
- Claude Code는 2026-07-28 방식으로 승인을 처리합니다. 헤드리스(`claude -p`)에서는 승인 창이 자동으로 `cancel`되어 차단됩니다.

## 다음 작업: 3단계 핸들 방식과 격리 추출

시작 전에 **Q3(격리 LLM 제공자, API 키 관리, 비용)**를 사용자와 정해야 합니다. 2단계 측정에서 메일을 하나라도 읽은 뒤의 정상 발송은 모두 승인이 필요했습니다(S3~S5). 3단계는 이 승인을 없애면서 S6 공격은 계속 막는 것이 목표입니다.

1. `handles.py`: 세션 단위 핸들 저장소(라벨 보존, 수명과 크기 제한)
2. 비신뢰 결과를 핸들(`$h1`)과 요약 정보로 바꿔 돌려주기. 맥락 라벨은 바뀌지 않음
3. 인자 안의 핸들을 실제 값으로 바꾸고 그 값의 라벨로 검사(설계 2.3절 3번)
4. `firewall__extract(handle, question, schema)`: 격리 LLM, JSON 스키마 강제. 자유 텍스트 스키마는 맥락을 낮춤(D11)
5. 핸들 사용법 안내(도구 설명), 원문 보기
6. `eval/taint_explosion.py`에 3단계 결과 열을 추가해서 2단계와 비교

## 진행 체크리스트

1단계
- [x] 1a~1f, CLI, 통합 테스트, Claude Code 등록 확인, README

2단계
- [x] 2a 정책 형식 확정과 검증
- [x] 2b 정책 평가기
- [x] 2c 차단 메시지
- [x] 2d 승인 요청(elicitation, 없으면 차단)
- [x] 2e 오염 폭발 측정표
- [ ] 대화형 Claude Code에서 승인 창이 뜨고 허용하면 발송되는지 확인 (사용자)

## 아직 정하지 않은 것

`docs/05_결정기록.md`의 열린 문제 중 가까운 단계에 걸리는 것만 적습니다.

- Q4: 레포 공개 시점과 라이선스(MIT 또는 Apache-2.0). 레포는 GitHub에 private으로 있습니다(2026-12-13 확인).
- Q3: 격리 LLM 제공자(3단계 시작 전에 정함)
