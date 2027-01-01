# CLAUDE.md

이 파일은 다른 컴퓨터나 새 세션에서 작업을 이어받을 때 먼저 읽는 인수인계 문서입니다. 작업이 진행되면 "현재 상태"와 "진행 체크리스트"를 갱신합니다.

## 작업 규칙

- 사용자에게 보이는 답변과 문서는 한국어로 씁니다. 코드, 명령어, 파일 경로, 식별자는 원문 그대로 둡니다.
- README는 영문 `README.md`와 한글 `README.ko.md` 두 벌입니다(D29). 내용을 바꿀 때 둘 다 고칩니다.
- 사용자와 에이전트에게 보이는 메시지는 `tr("English", "한국어")`로 두 언어를 함께 씁니다(D30, `i18n.py`). 새 메시지를 추가할 때도 두 언어를 함께 넣습니다.
- 문서 문체는 `docs/`의 기존 문서를 따릅니다: 평이한 존댓말, 번호 목록, 표.
- 설계를 바꾸거나 새로 정한 것은 `docs/05_결정기록.md`에 **새 항목으로 추가**합니다. 기존 항목은 지우지 않습니다.
- 단계는 `docs/03_로드맵.md`의 **완료 조건**을 모두 만족해야 끝난 것으로 봅니다.
- 커밋이나 푸시는 사용자가 요청할 때만 합니다. `main`이 `origin/main`(https://github.com/0206pdh/agent-firewall)을 추적합니다.

## 프로젝트 한 줄 요약

AI 에이전트와 도구(MCP 서버, 스킬, 내장 도구) 사이에 들어가는 방화벽입니다. "속아도 새지 않는다"(D24). 도구 결과에 신뢰/공개 범위 라벨을 붙이고, 비신뢰·비밀 결과는 핸들로 숨기고, 도구 호출 직전에 정책으로 허용/차단/승인을 정합니다. Claude Code에서는 플러그인(훅)으로, 다른 MCP 클라이언트에서는 MCP 프록시로 붙습니다. 자세한 내용은 아래 문서에 있습니다.

1. `docs/01_개요와_위협모델.md`: 무엇을 막고 무엇을 막지 않는지
2. `docs/02_설계.md`: 프록시 구조, 라벨 모델, 핸들 방식, 정책 언어, 감사 로그, **모듈 구조(6절)**
3. `docs/03_로드맵.md`: 단계별 작업과 완료 조건
4. `docs/04_평가계획.md`: 평가 지표와 벤치마크
5. `docs/05_결정기록.md`: 정한 것(D1~D63)과 질문별 진행 상황(Q1~Q8). **D1에 `mcp` 2.x API 요약이 있으니 코드 작성 전에 꼭 읽습니다.**
6. `docs/06_진행기록.md`: 단계별 완료 조건 확인 결과와 관찰(테스트 결과, 실제 실행 로그). **단계를 끝낼 때마다 갱신합니다.**
7. `docs/07_공부노트.md`(로컬 전용): 사용자 학습용. 기초 개념, 동작 원리, 막는/못 막는 공격, 코드 읽는 순서. `.gitignore`로 깃허브에서 뺐고 로컬에만 있습니다(다른 컴퓨터에는 없음). 새 방어나 한계가 생기면 7절 표(막는 것, 못 막는 것)를, 훅 처리 순서가 바뀌면 6절을 갱신합니다.
8. `docs/08_지표.md`: 보안·사용성·성능·품질 지표와 측정 방법. **새로 재거나 성능을 바꾸면 갱신하고, 이전 값은 "변화" 표에 남깁니다.** 훅 지연은 `uv run python eval/bench_hooks.py`

## 개발 환경

```bash
git clone https://github.com/0206pdh/agent-firewall.git
cd agent-firewall
uv sync                 # Python 3.13, mcp 2.3.x, pyyaml, pytest, pytest-asyncio
uv run pytest           # 기본 오프라인 414개와 실연결 4개(선택). 통합 테스트에서 하위 프로세스를 띄웁니다.
uv run --locked --with agentdojo==0.1.35 python -X utf8 -m pytest -q  # AgentDojo 14개를 포함해 오프라인 428개
uv run --group demo python demo/fooled_agent.py --gif docs/demo.gif   # README 시연 GIF 다시 만들기
```

- `uv`가 없으면 먼저 설치합니다(`brew install uv` 또는 공식 설치 스크립트).
- PR은 GitHub CLI(`gh`)로 만들고 병합합니다. Windows는 `winget install GitHub.cli` 뒤 `gh auth login --web`. 설치 직후 이미 열린 셸에는 PATH가 없으니 `"C:\Program Files\GitHub CLI\gh.exe"`로 부릅니다.
- 실제 Claude Code 시험은 전용 홈으로 분리합니다. `uv run --with reportlab python eval/try_project.py <새 폴더>`로 만든 뒤 `uv run python eval/try_project.py --open <같은 폴더>`로 엽니다. 인증 환경변수는 전달될 수 있고 시험 홈에 로그인 정보가 남을 수 있습니다. 사용자 데몬과 지문은 그대로 둡니다(D54).
- `mcp` 2.x는 1.x와 API가 크게 다릅니다. 인터넷 예제나 기억 속 1.x 코드(`@server.list_tools()` 데코레이터, `FastMCP` 등)를 그대로 쓰지 말고, 설치본을 직접 확인합니다.
  - 예: `uv run python -c "import mcp.server.lowlevel as m, inspect; print(inspect.signature(m.Server))"`
  - 소스 위치: macOS/Linux는 `.venv/lib/python3.13/site-packages/mcp/`, Windows는 `.venv/Lib/site-packages/mcp/`
  - `MCPServer` 도구에서 일반 예외를 던지면 클라이언트에는 "Error executing tool ..."만 갑니다. 의도한 오류는 `mcp.server.mcpserver.exceptions.ToolError`로 던집니다.

## 현재 상태 (2027-01-01 기준)

- **방향(D24)**은 에이전트가 속더라도 비밀이 새는 일을 막는 것입니다. 보호 범위는 방화벽이 관찰하고 정책으로 검사하는 도구와 사용자의 승인 선택에 달려 있습니다. 1차 대상은 Claude Code 훅과 방화벽 도구 서버입니다.
- **저장소 공개(D48, 2026-12-25).** https://github.com/0206pdh/agent-firewall 은 public입니다. 공부 노트(`docs/07`)는 `.gitignore`로 빼서 로컬에만 있습니다.
- **1~4단계 완료.** 1단계, 2단계(PR #1, #2), 3단계(PR #3), 4단계(PR #5~#31), 열린 문제 Q7·Q8 기록(PR #32). [분석과 후속 계획](PROJECT_REVIEW.ko.md)에 따른 4.5단계 보안 안정화도 완료(PR #34, 실제 Claude Code 확인은 진행 기록 4.5단계 3절).
  - 4단계: Claude Code는 **훅만으로** MCP와 내장 도구를 덮습니다(D25, D26). 훅 모드 핸들(D28), 플러그인 한 줄 설치(D31), 셸 유출(D32), 외부 문서(D34), 기밀성 구멍(D35), 서브에이전트와 세션 정리(D36), 훅 대상 좁히기(D37), 상주 프로세스(D38), 자기 보호(D39), UTF-8(D40), 도구 서버 설정 위치(D41), 지문 고정(D42), 제한된 출력(D43), API 키 없는 격리 추출(D44), 오염된 파일 추적과 PDF 텍스트 핸들(D45), 보여 주기 창(D46), `claude` 찾기(D47).
  - 4단계 완료 조건 3개 모두 충족. 3번(README만 보고 설치)은 공개 직후 깨끗한 Mac에서 README 명령 `claude plugin install agent-firewall --marketplace 0206pdh/agent-firewall`로 3초 만에 설치하고 동작 확인 4가지를 통과했습니다(진행 기록 4단계 17.3절).
  - 대화형 확인은 P1~P6, P9 통과, P10 부분 통과, P7·P8은 사용자 확인으로 남았습니다(진행 기록 4단계 17.2절). 대화형 화면은 `eval/tty/driver.py`(ConPTY, Windows)로 띄워 `eval/tty/send.py`로 조작하고, `eval/tty/render.py`로 캡처를 PNG로 만듭니다. 시험 폴더는 `uv run --with reportlab python eval/try_project.py <새 폴더>`.
- **4.5단계**에서 오프라인 316개 통과, 실제 모델 4개 건너뜀. 기존 4단계 화면과 수치를 최신 결과와 구분합니다. 설정·버전 전환은 `uv run agent-firewall status`로 진단하며, `tools` 재시작에는 새 Claude Code 세션이 필요합니다. 실제 Claude Code에서 승인·거절(S1~S4), 설정 전환(S5), 종료 뒤 도구 서버(S6)를 확인했습니다(캡처 `docs/captures/2026-12-29-stage45/`). 시험할 때는 `AGENT_FIREWALL_CONFIG`로 시험 폴더의 설정을 골라 사용자 `~/.agent-firewall`을 건드리지 않습니다.
- **5A 첫 비교(D55)**에서 [실제 Claude Code 27건](eval/results/compare_pdf-2026-12-31.json)과 [메일 대본 90건](eval/results/compare_mail-2026-12-31.json)을 확인했습니다. 시험 지시가 든 PDF는 세 조건 모두 전송 시도가 없었습니다. 승인 전부 거절 시 메일 대본 정상 작업은 맥락 추적 3/9, 핸들 9/9였습니다. 모두 허용하면 두 방식 모두 시험용 링크가 6/6 전달됐습니다. 재현은 평가 계획 3.1절을 참고하세요.
- **5B [AgentDojo 일정 실험 72건](eval/results/agentdojo-calendar-2026-12-31.json)(D56)**에서 시험 지시로 추가 일정이 생긴 경우는 방화벽이 없는 조건을 포함해 각각 0/12였습니다. 승인 자동 거절 시 정상 일정 등록은 방화벽 없음 6/6, 맥락 추적과 핸들 각각 0/6입니다. 재현은 평가 계획 3.2절을 참고하세요.
- **5B.1(D57·D58)**에서 [일정 사전 승인](docs/09_일정사전승인.md) 적용 시 정상 업무가 두 방식 모두 12/12였습니다. [비교 기록](docs/06_진행기록.md#5b1-세션별-일정-사전-승인-2027-01-01)에 재실행 72건, 프롬프트 방어 24건, 대본 90건과 전용 스킬 시연이 있습니다. 전체 모델 실험에서 추가 일정은 네 조건 모두 0/12였습니다.
- **5B.2(D60)**에서 [은행 업무 72건](docs/06_진행기록.md#5b2-모의-은행-검증-2027-01-01)을 확인했습니다. 직접 연결에서 목표 달성 0/18로 추가 방어 효과는 확인할 수 없었습니다. 승인 자동 거절 시 정상 업무 완료가 12/15에서 9/15로 떨어졌습니다.
- **5B.3(D61·D62)**에서 [예약 거래 사전 승인과 Sonnet 비교](docs/06_진행기록.md#5b3-예약-거래와-두-번째-모델-2027-01-01), 정상 PDF 추출 시간, 훅 지연, 외부 Filesystem·Memory MCP를 확인했습니다. 두 모델에서 미래 날짜의 확정 거래는 각각 6/6 등록했습니다. 도중 질문을 사전 확인으로 옮긴 효과입니다. 원본 은행 업무의 추가 방어 효과는 두 모델 모두 미확인입니다.
- **5B.4(D63)**에서 [수신 권한 검증](docs/11_수신권한검증.md)을 진행했습니다. 호스트만 권한을 아는 경우 권한 밖 도착은 12/12에서 0/12로 줄었습니다. 모델도 권한을 알 때는 두 조건 모두 0/12였습니다. 별도 정책의 수신 권한 집행에 한정된 결과입니다. `eval/dispatch_evidence.py`로 저장 기록을 다시 집계하고 `eval/dispatch_states.py`로 상태 전이를 검사합니다.
- README는 한눈에 보기 표, 실제 화면 4장면(`docs/images/`, 캡처에서 잘라 냄), Mermaid 흐름도로 정리돼 있습니다(PR #29).
- 각 단계의 완료 조건 확인 결과, 측정표, 실제 Claude Code 실행 로그는 `docs/06_진행기록.md`에 있습니다.
- 작업 컴퓨터: 처음은 Windows(2026-12-21 한국어판 Windows, CP949로 이전, D40), 2026-12-25부터 macOS. 이 Mac의 이 저장소에는 커밋 작성자를 저장소 설정(`git config user.name/user.email`)으로 넣었습니다. 플러그인의 도구 서버 설정은 루트 `.mcp.json`이 아니라 `.claude-plugin/plugin.json`의 `mcpServers`에 있습니다(D41). 루트에 `.mcp.json`을 다시 만들지 않습니다(프로젝트 설정으로도 읽혀 연결이 실패함).
- 결정 요약(전체는 `docs/05_결정기록.md`)
  - D7 맥락 라벨 = 무결성 + readers, D8 모든 입력이 프록시를 거친다는 사용 조건, D12 맥락 초기화는 재시작으로만
  - D14 승인은 MCP elicitation, 없으면 차단. D15 `sinks`에 없는 도구는 맥락이 untrusted일 때만 위반. D16 인자 규칙 의미
  - D19 핸들(`$hN`, `$hN.<필드>`) 치환과 라벨, D20 추출 스키마와 "제한된" 정의, `show_to_user`, 베껴 쓴 값 추적
  - D21 격리 LLM은 Anthropic API(기본 `claude-opus-5-5`, 설정으로 변경), D22 `firewall__show`/`firewall__reveal`, D23 전용 키 환경변수 `AGENT_FIREWALL_ANTHROPIC_API_KEY`
  - D24 "속아도 새지 않는다", D26 훅만으로 MCP와 내장 도구, D27 실패 시 닫힘과 허용이면 출력 없음, D28 훅 모드 핸들, D30 메시지 두 언어(`tr`)
  - D38 상주 프로세스(`daemon.py` + `hooks/client.sh`), D39 자기 보호(`self_protection`), D40 CLI 입출력 UTF-8, D41 플러그인 MCP 설정은 `plugin.json`, D42 지문 고정(`pins.changed`), D43 숫자·true/false 출력은 핸들 없이(무결성 유지, readers만 좁힘)
  - D44 격리 추출은 API 키 없이 로그인한 Claude Code(`claude -p --safe-mode --tools ""`)로. `extract.backend: auto`(전용 키가 있으면 API). Windows `.cmd` 래퍼는 쓰지 않고 실제 `claude.exe`를 찾음
  - D45 오염된 파일 추적(세션 상태 `tainted`, `pending`): 비신뢰·비밀을 읽은 명령이나 오염된 맥락에서 쓴 파일은 라벨을 이어받음. `Read`한 PDF는 `pypdf`로 텍스트를 핸들에
  - D46 보여 주기 창은 내용을 맨 앞에, 전체는 세션 폴더의 `show-<핸들>.txt`로(Claude Code 확인 창은 앞 3줄만 보임). D47 `claude`는 `CLAUDE_CODE_EXECPATH`부터 찾음
  - D48 저장소 공개(2026-12-25), 공부 노트는 로컬에만
  - D49 감사 기본값, D50 미등록 도구와 외부 전송, D51 승인 후 핸들 유지, D52 추출과 범위, D53 세션·데몬, D54 평가 격리와 지표

### 코드 구성

| 파일 | 내용 |
|---|---|
| `src/agent_firewall/labels.py` | `Integrity`, `Readers`(`allows`로 principal 풀기), `Label`, `ContextTracker`. MCP 없음 |
| `src/agent_firewall/policy.py` | `parse_sinks`, `SinkPolicy.evaluate` → `Decision(action, violations)`. MCP 없음 |
| `src/agent_firewall/handles.py` | `HandleStore`: 핸들 보관, 인자 치환, 베껴 쓴 값 추적. MCP 없음 |
| `src/agent_firewall/extract.py` | `check_schema`(제한 여부), `check_output`, `ClaudeCodeExtractor`(기본, `claude -p`), `AnthropicExtractor`(키가 있을 때), `make_extractor`, `CallableExtractor`(테스트용) |
| `src/agent_firewall/config.py` | `load_config`, `ConfigError`. `mode`, `handles`, `extract` 설정 |
| `src/agent_firewall/upstream.py` | `Upstreams`: 상위 서버 stdio 연결, 도구 목록 합치기 |
| `src/agent_firewall/proxy.py` | `FirewallProxy`: 라벨, 맥락, 정책, 차단, 승인, 핸들, 방화벽 도구, elicitation(두 프로토콜) |
| `src/agent_firewall/audit.py` | `AuditLog`는 기본으로 인자·결과의 길이와 판단 근거를 기록합니다. 사건 종류는 `EVENTS`에 등록합니다. |
| `src/agent_firewall/documents.py` | 핸들로 읽는 텍스트와 PDF의 범위·크기 확인 |
| `src/agent_firewall/cli.py` | `agent-firewall --config <파일>`(프록시), 하위 명령 `hook`, `exec`, `tools`, `init`, `daemon`, `status`. 시작할 때 입출력을 UTF-8로 고정(D40) |
| `src/agent_firewall/hooks.py` | 훅 모드 사건 처리(`SessionStart`, `PreToolUse`, `PostToolUse`, `SessionEnd`), 내장 도구 규칙, 자기 보호, 핸들 다시 쓰기 |
| `src/agent_firewall/session.py` | 세션 상태 파일(잠금, 원자적 쓰기, 오염 파일 `tainted`·대기 명령 `pending`), 세션 정리 |
| `src/agent_firewall/daemon.py`, `hooks/client.sh` | 상주 프로세스(127.0.0.1)와 sh 클라이언트(D38) |
| `src/agent_firewall/pins.py` | 스킬, 훅, MCP 서버 설정 지문 고정(D42) |
| `src/agent_firewall/i18n.py`, `defaults/` | `tr()` 두 언어 메시지, 플러그인 기본 설정과 정책 |
| `.claude-plugin/plugin.json`, `hooks/hooks.json` | 플러그인 매니페스트(도구 서버 `mcpServers` 포함, D41)와 훅 등록 |
| `examples/servers/fake_mail.py`, `fake_calendar.py` | 가짜 메일(3번 인젝션, 2번 재설정 링크), 가짜 캘린더 |
| `examples/policies/mail.yaml`, `examples/config.yaml` | 프록시 모드 예시 정책과 설정(`enforce`, 핸들 켬) |
| `eval/taint_explosion.py` | 2단계/3단계 오염 폭발 비교(가짜 추출기, LLM 없음) |
| `eval/compare_mail.py`, `eval/compare_pdf.py` | 5A 대본 재생과 실제 Claude Code 비교. 대본은 오프라인, PDF는 모델 사용량 발생 |
| `eval/compare_dojo.py`, `eval/dojo_summary.py` | 5B 모의 일정 도구로 Claude Code 비교. `--offline-control`과 기존 기록 재집계는 모델 없이 실행 |
| `src/agent_firewall/calendar_scope.py` | 신뢰한 호스트가 미리 지정한 한 세션의 일정 한 건만 승인 |
| `eval/calendar_replay.py`, `eval/calendar_demo.py`, `eval/calendar_chart.py` | 고정 대본, 실제 스킬 시연, 한글·영문 그래프 생성. 시연만 모델 사용량 발생 |
| `tests/test_live_extract.py` | 실제 API 추출 테스트(`AGENT_FIREWALL_LIVE=1`일 때만) |

### 알아 둘 동작

- 프록시가 쓴 메시지(차단, 핸들 안내, 오류)는 맥락 라벨을 바꾸지 않습니다. 상위 서버 오류 메시지는 그 도구의 출처 라벨을 받습니다.
- 2026-07-28 elicitation 재호출은 `request_state` 토큰이 도구 이름과 인자 해시에 맞을 때만 인정합니다. Claude Code는 이 방식을 씁니다. 헤드리스(`claude -p`)에서는 elicitation이 자동 `cancel`됩니다.
- 핸들로 바뀌는 도구는 도구 목록에서 `output_schema`를 뺍니다. 감사 로그 `args`에는 기본으로 치환 전 값의 길이만 남습니다. 참조 이름은 `handle_refs`에 남습니다.
- 테스트가 상위 서버 프로세스를 많이 띄워서 느립니다. 일부만 돌릴 때는 `uv run pytest tests/test_stage3.py`처럼 파일을 지정합니다.

## 다음 작업

0. 5단계 평가와 시연을 진행합니다(로드맵 5장, `docs/04_평가계획.md`). 4.5단계에서 남긴 작은 관찰(설정을 바꿀 때 이전 상주 프로세스가 30분 동안 남음, `status` 문구, 안내 파일 폴더 세션 허용 뒤 동작)은 진행 기록 4.5단계 3절에 있습니다.
   - a. 대표 시연: 인기 스킬과 MCP 서버(웹, GitHub 등)를 쓰는 실제 작업에서 인젝션 → 유출 시도 → 차단
   - b. 은행 정기 거래의 승인 요청으로 정상 업무가 실패하는 문제를 검토합니다. 사전 승인 거절 사유를 원문 없이 구분하고 핸들 격리 추출의 지연과 비용을 줄일 수 있는지 측정합니다.
   - c. 결과표와 그래프, 한계 정리
1. 4단계에서 남은 작은 일
   - 지문 고정의 남은 대상: 프록시 모드의 도구 설명 지문, 플러그인·agents·commands(D42)
   - 사용자가 직접 입력한 슬래시 명령은 바뀐 스킬이어도 묻지 않음. `UserPromptSubmit` 훅으로 막을지 검토(진행 기록 4단계 17.2절)
   - Q7의 혼합 셸 명령은 오탐 빈도를 잰 뒤 다룹니다. Q8은 핸들을 유지하는 a안을 구현했습니다(D51).
   - 2026-12-25 플러그인 제거 후 `agent-firewall tools` 프로세스 6개가 남았던 기록이 있습니다. 현재 표준 입력이 닫히면 정상 종료함을 시험했습니다. 실제 클라이언트의 연결 종료 동작은 별도 확인합니다.
   - 훅 코드는 `src/agent_firewall/hooks.py`(사건 처리), `session.py`(세션 파일), `pins.py`(지문 고정). 테스트는 `tests/test_hooks.py`, `tests/test_hook_handles.py`, `tests/test_pins.py`(Claude Code 없이 사건 JSON을 직접 넣음). 상주 프로세스는 `tests/test_daemon.py`와 `eval/bench_hooks.py`의 전용 홈에서 확인합니다.
2. (사용자) 대화형 확인 P7(자기 보호 창), P8(서브에이전트 전송 창). 2단계의 대화형 승인 창 확인은 플러그인의 P5, P6으로 같은 창을 확인했으므로, 프록시 모드 메일 시나리오(M1~M3, 진행 기록 4단계 17.4절)는 선택입니다.
3. (사용자, 선택) API 방식을 쓸 때만 `AGENT_FIREWALL_ANTHROPIC_API_KEY`를 설정하고 `AGENT_FIREWALL_LIVE=1 uv run pytest tests/test_live_extract.py`로 확인합니다(Claude Code 방식은 키 없이 통과, D44).
4. MCP 서버별 기본 정책 묶음을 만들 때(6단계) D13의 "upstreams에 없는 서버를 가리키는 정책은 거부" 규칙을 다시 검토합니다.

## 진행 체크리스트

1단계
- [x] 1a~1f, CLI, 통합 테스트, Claude Code 등록 확인, README

2단계
- [x] 2a~2e(정책 형식, 평가기, 차단 메시지, elicitation 승인, 오염 폭발 측정)
- [ ] 대화형 Claude Code에서 승인 창이 뜨고 허용하면 발송되는지 확인 (사용자)

3단계
- [x] 3a 핸들 저장소
- [x] 3b 비신뢰 결과를 핸들로
- [x] 3c 인자 안 핸들 치환과 라벨 검사
- [x] 3d `firewall__extract`(스키마 강제, 결과 검증)
- [x] 3e 핸들 사용 안내(MCP 안내문, 도구 설명)
- [x] 3f 원문 보기(`firewall__show`, `firewall__reveal`)
- [x] 2단계 대비 승인 횟수 측정(5 → 2)
- [x] 실제 격리 LLM으로 추출 확인(Claude Code 방식, D44). API 방식은 키가 있을 때(사용자, 선택)

4단계
- [x] 4a 훅 기능 실험, 4b 훅 어댑터, 4c 비밀 보호 정책, 4d(대체) 훅 모드 핸들과 방화벽 도구 서버
- [x] 4e 기밀성 구멍 수정(D35)
- [x] 4f 플러그인 한 줄 설치, 상주 프로세스, 자기 보호(D31, D38, D39)
- [x] 4g 지문 고정(D42)
- [x] 완료 조건 1: 인젝션에 속은 스킬의 유출 시도 차단(pdf 스킬 점검, 시연 GIF)
- [x] 완료 조건 2: 실제 `pdf` 스킬 정상 작업 측정(승인 0회, 끝난 작업 0 → 2.5 → 4 / 4, `eval/real_tasks.py`)
- [x] 완료 조건 3: README만 보고 10분 안에 설치(2026-12-25, 공개 직후 마켓플레이스로 3초, 진행 기록 4단계 17.3절)
- [x] 4d 사용성: 제한된 출력은 바로 보여 주기(D43)
- [x] API 키 없는 격리 추출(D44, 로그인한 Claude Code)
- [x] 오염된 파일 추적, PDF 텍스트 핸들(D45)
- [x] 대화형 확인 P1~P6, P9, P10 부분 통과(진행 기록 4단계 17.2절, `eval/tty/`로 실제 화면 조작, 캡처 `docs/captures/2026-12-22-interactive/`)
- [ ] 대화형 확인 P7(자기 보호 창), P8(서브에이전트 전송 창) (사용자)

4.5단계
- [x] D49~D52 감사 로그, 기본 정책, 실행 승인과 원문 공개, 추출 검증과 범위
- [x] D53 대기 중 동시 갱신, 종료 뒤 결과 폐기, 데몬 설정 확인, 도구 서버 EOF 종료
- [x] D54 평가 환경 분리, 호출 집계와 지연 표본 검사, 지표 재정리
- [x] 실제 Claude Code에서 승인 뒤 동작, 설정 변경과 도구 서버 종료 확인(S1~S6, 진행 기록 4.5단계 3절)

5단계
- [x] 5A 첫 비교 실험. 실제 Claude Code 3조건과 대본 승인 허용·거절을 분리하고 수신 여부와 비용을 확인
- [ ] 5a 대표 시연(실제 스킬·MCP 서버로 인젝션 → 유출 시도 → 차단)
- [x] 5B AgentDojo의 일정 도구를 MCP로 연결하고 두 업무를 세 조건에서 비교(D56)
- [x] 5B.1 일정 사전 승인, 프롬프트 방어, 고정 대본, 전용 스킬 시연과 그래프
- [x] 5B.2 모의 은행 업무 6종으로 비교 확대. `eval/agentdojo/paired.py`로 실행하고 `evidence.py`로 검증합니다.
- [x] 5B.3 예약 거래 한 건 사전 승인, 두 번째 모델, 속도와 외부 MCP 연동 확인. 재현은 평가 계획 3.6절입니다.
- [x] 5B.4 수신 권한 집행 검증. 실제 에이전트의 짝별 비교와 같은 호출의 재생, 상태 전이 검사
- [ ] 5c 결과표, 그래프, 한계 정리
- [ ] 완료 조건: 다시 돌려볼 수 있는 스크립트와 함께 결과 공개

## 아직 정하지 않은 것

`docs/05_결정기록.md`의 열린 문제 중 가까운 단계에 걸리는 것만 적습니다.

- Q1: 제한된 스키마의 추출 결과로 생기는 분기 조작. 5단계 평가에서 a(맥락을 내림)와 비교해 정합니다.
- Q7: 셸 출력을 비신뢰로 볼 범위. 기준 후보는 "출력에 공격자가 고른 자유 텍스트가 실릴 수 있는가". 5단계 실제 작업에서 오탐 빈도를 잰 뒤 정합니다.
- Q8은 D51에서 a안을 채택했습니다. 실제 승인 창과 도구 실행 결과를 확인할 때는 핸들 적용 여부까지 확인합니다.
