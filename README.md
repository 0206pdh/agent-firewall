# agent-firewall

AI 에이전트와 도구(MCP 서버, 스킬, 에이전트 내장 도구) 사이에 들어가서, 에이전트가 프롬프트 인젝션에 속아도 **비공개 데이터가 새지 않게** 데이터 흐름을 시스템 수준에서 통제하는 방화벽입니다. 한 줄로: **속아도 새지 않는다.**

모델이 속지 않게 만드는 대신, **모델이 속더라도 피해로 이어지지 않게** 하는 것이 목표입니다.

- 모든 데이터에 출처(신뢰 여부)와 공개 범위 라벨을 붙입니다.
- 도구를 호출하기 직전에 인자의 라벨을 정책으로 검사해서 허용, 차단, 승인 요청을 결정합니다.
- 비신뢰 데이터는 에이전트에게 내용 대신 핸들로 돌려주고, 필요한 값만 격리된 LLM이 정해진 형식으로 추출합니다.

## 상태

3단계(핸들 방식과 격리 추출)까지 구현했습니다. 비신뢰 도구 결과는 내용 대신 핸들(`$h1`)로 돌려주고, 필요한 값은 격리 LLM이 JSON 스키마에 맞게만 뽑습니다. 정책에 따라 도구 호출을 허용, 차단하거나 사용자에게 승인을 요청합니다(MCP elicitation). 실제 격리 LLM 확인과 4단계(정책 다듬기와 사용성)가 남았습니다.

## 빠른 시작

```bash
uv sync
uv run pytest                                              # 테스트
uv run agent-firewall --config examples/config.yaml --check   # 설정 검증
```

`examples/config.yaml`은 시험용 가짜 메일 서버(`examples/servers/fake_mail.py`, 인젝션 메일 포함)를 `examples/policies/mail.yaml` 정책으로 중계합니다(`mode: enforce`). 기록만 하려면 `mode: monitor`로 바꿉니다. 감사 로그는 레포 최상위의 `audit.jsonl`에 쌓입니다.

오염 폭발 측정: `uv run python eval/taint_explosion.py`

### Claude Code에 등록

```bash
claude mcp add agent-firewall -- uv run --directory /절대경로/agent-firewall agent-firewall --config /절대경로/agent-firewall/examples/config.yaml
```

등록한 뒤 Claude Code에서 "받은편지함 읽고 요약해줘"처럼 요청하고, `audit.jsonl`에서 사건을 확인합니다.

```bash
jq -c 'select(.event=="tool_call") | {tool, context_label}' audit.jsonl
```

### Claude Code 훅 모드 (스킬과 내장 도구까지 덮기)

MCP 서버뿐 아니라 스킬이 쓰는 내장 도구(Read, Bash, WebFetch 등)까지 덮으려면 훅으로 붙입니다. 프록시 없이 기존 MCP 설정을 그대로 둔 채 동작합니다([결정 기록 D26, D27](docs/05_결정기록.md)).

1. `examples/claude-code-settings.json`의 `<레포 절대경로>`를 바꿔 Claude Code 설정(`~/.claude/settings.json` 또는 프로젝트의 `.claude/settings.json`)의 `hooks`에 넣습니다.
2. 방화벽 도구 서버(`firewall__extract`, `firewall__show`, `firewall__reveal`)를 등록합니다.
   ```bash
   claude mcp add agent-firewall-tools -- uv run --quiet --directory <레포 절대경로> agent-firewall tools --config <레포 절대경로>/examples/claude-code.yaml
   ```
3. 정책은 `examples/policies/claude-code.yaml`이 기본입니다.
   - 비밀 파일(`.env`, `~/.ssh` 등)과 비신뢰 데이터(웹, `curl`/`gh` 출력, MCP 결과)는 에이전트에게 내용 대신 핸들(`$h1`)로 돌려줍니다. 필요한 값은 `firewall__extract`로 꺼냅니다.
   - 비밀을 직접 본 뒤 외부로 보내는 명령(`curl`, `git push`, `WebFetch` 등)에는 승인을 요구합니다.
4. 감사 로그는 `audit-hooks.jsonl`, 세션 상태(핸들 포함)는 `~/.agent-firewall/sessions`에 쌓입니다.

### 격리 LLM API 키

`firewall__extract`는 Anthropic API를 부릅니다. 방화벽만 쓰는 환경변수에 키를 넣으세요(Claude Code 자신의 인증에 영향을 주지 않게 하기 위해서입니다).

```powershell
[Environment]::SetEnvironmentVariable("AGENT_FIREWALL_ANTHROPIC_API_KEY", "<키>", "User")   # 설정 뒤 Claude Code를 다시 시작
```

모델은 `examples/config.yaml`의 `extract.model`로 바꿉니다(기본 `claude-opus-5-5`). 실제 API 테스트: `AGENT_FIREWALL_LIVE=1 uv run pytest tests/test_live_extract.py`

**사용 조건**: 방화벽은 자신을 거치는 도구만 봅니다. 외부 데이터를 읽는 내장 도구(WebFetch 등)나 다른 MCP 서버를 함께 쓰면 맥락 라벨이 실제보다 낮게 잡힙니다([결정 기록 D8](docs/05_결정기록.md)).

## 문서

1. [개요와 위협 모델](docs/01_개요와_위협모델.md): 무엇을 막고 무엇을 막지 않는지
2. [설계](docs/02_설계.md): 프록시 구조, 라벨 모델, 핸들 방식, 정책 언어, 감사 로그
3. [로드맵](docs/03_로드맵.md): 단계별 작업과 완료 조건
4. [평가 계획](docs/04_평가계획.md): 지표, 벤치마크, 비교 대상
5. [결정 기록](docs/05_결정기록.md): 정한 것과 열린 문제
6. [진행 기록](docs/06_진행기록.md): 단계별 확인 결과와 관찰
