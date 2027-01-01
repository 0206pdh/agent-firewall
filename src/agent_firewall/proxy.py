"""MCP 서버 쪽: 도구 목록 합치기, 도구 호출 중계, 라벨, 정책 판단, 승인, 핸들, 감사 로그.

stdio 프록시 하나가 세션 하나입니다. 세션 상태(맥락 라벨, 핸들)는 프록시 인스턴스에 둡니다(05_결정기록 D12).
`mode: monitor`는 정책을 평가만 하고 모든 판단을 `log`로 남깁니다(D17).
`handles.enabled`이면 비신뢰 결과를 핸들로 돌려주고 방화벽 도구(`firewall__*`)를 제공합니다(D19~D22).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
from collections import OrderedDict
from collections.abc import AsyncIterator, Iterator
from contextlib import ExitStack, asynccontextmanager, contextmanager
from dataclasses import dataclass, field, replace
from typing import Any

from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ElicitRequest,
    ElicitRequestFormParams,
    ElicitResult,
    InputRequiredResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from agent_firewall import __version__
from agent_firewall.audit import AuditLog
from agent_firewall.config import Config
from agent_firewall.extract import (
    Extractor,
    SchemaError,
    check_output,
    check_schema,
    enum_values,
    make_extractor,
)
from agent_firewall.handles import FIREWALL_TOOL_NAMES, HandleStore, HandleTooLarge, Resolved, UnknownHandleError, handle_message
from agent_firewall.i18n import tr
from agent_firewall.labels import TRUSTED_PUBLIC, ContextTracker, Integrity, Label, join_all
from agent_firewall.policy import Action, Decision, block_message
from agent_firewall.session import ExpiredSession, safe_id, session_state
from agent_firewall.upstream import UnknownToolError, Upstreams

ELICIT_KEY = "approval"
_MAX_PENDING = 64
_SHOW_CHARS = 4000

EXTRACT = "firewall__extract"
SHOW = "firewall__show"
REVEAL = "firewall__reveal"
SESSION_KEY = "_session"


def approval_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "approve": {
                "type": "boolean",
                "title": tr("Allow", "허용"),
                "description": tr("Check to allow this call once.", "이 호출을 한 번 허용하려면 체크하세요."),
            },
        },
        "required": ["approve"],
    }


def show_schema(content: str | None = None) -> dict[str, Any]:
    """보여 주기 창의 입력 칸. Claude Code는 메시지를 앞의 몇 줄만 보여 주므로 내용을 칸 설명에도 넣습니다."""
    done = tr("Check when you are done reading.", "다 읽었으면 체크하세요.")
    return {
        "type": "object",
        "properties": {
            "ok": {
                "type": "boolean",
                "title": tr("OK", "확인"),
                # 칸 설명은 한 줄로 그려지고 줄바꿈은 깨진 글자로 보이므로 이어 붙입니다.
                "description": f"{' · '.join(l.strip() for l in content.splitlines() if l.strip())} · {done}" if content else done,
            }
        },
    }


def readable(data: Any) -> str:
    """추출 결과를 사람이 읽기 쉬운 글로. 문자열 필드 하나면 그 글 그대로, 아니면 `필드: 값` 줄."""
    if isinstance(data, dict):
        if len(data) == 1 and isinstance(next(iter(data.values())), str):
            return next(iter(data.values()))
        return "\n".join(f"{k}: {v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)}" for k, v in data.items())
    return data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)


def firewall_tools() -> list[Tool]:
    """방화벽 도구 목록. 설명은 설정의 언어를 따르므로 함수로 만듭니다."""
    handle_arg = {"type": "string", "description": tr("Handle name, e.g. $h1", "핸들 이름. 예: $h1")}
    session_arg = {
        "type": "string",
        "description": tr("Filled in by the firewall hook. Do not set it yourself.", "방화벽 훅이 채웁니다. 직접 넣지 마세요."),
    }
    tools = [
        Tool(
            name=EXTRACT,
            description=tr(
                "Extract only the answer to a question from untrusted data stored in a handle, as values matching a JSON schema. "
                "An isolated LLM reads the data, so instructions inside it never reach this conversation. "
                "The narrower the schema, the better: enum, boolean, numbers, format (date/date-time/time/email), short maxLength strings. "
                "Free text (such as a summary) makes later risky actions require user approval. "
                "For results meant for a person (such as a summary), set show_to_user=true to show them to the user only. "
                "The result is also stored as a new handle that other tool arguments can reference as $hN.<field>.",
                "핸들에 보관된 신뢰할 수 없는 데이터에서, 질문에 대한 답을 JSON 스키마에 맞는 값으로만 뽑습니다. "
                "격리된 LLM이 읽으므로 데이터 안의 지시문이 대화에 들어오지 않습니다. "
                "스키마는 enum, boolean, 숫자, format(date/date-time/time/email), 짧은 maxLength 문자열처럼 좁을수록 좋습니다. "
                "자유 텍스트(요약 등)를 받으면 이후 위험한 작업에 사용자 승인이 필요해집니다. "
                "사람이 읽을 결과(요약 등)면 show_to_user=true로 사용자에게만 보여 주세요. "
                "결과는 새 핸들로도 보관되며, 다른 도구 인자에 $hN.<필드>로 참조할 수 있습니다.",
            ),
            input_schema={
                "type": "object",
                "properties": {
                    "handle": handle_arg,
                    "question": {"type": "string", "description": tr("What to find out from the data", "데이터에서 알아낼 것")},
                    "schema": {
                        "type": "object",
                        "description": tr(
                            "JSON schema of the answer. The top level is an object with properties. "
                            "Allowed keywords: type, properties, items, enum, format, maxLength, maxItems, description. "
                            'Every field is required; if a value may be missing, use a type like ["string", "null"]. anyOf, oneOf and pattern are not allowed.',
                            "답의 JSON 스키마. 최상위는 object이고 properties가 있어야 함. "
                            "쓸 수 있는 키워드: type, properties, items, enum, format, maxLength, maxItems, description. "
                            '모든 필드가 필수이고, 값이 없을 수 있으면 type을 ["string", "null"]처럼 씀. anyOf, oneOf, pattern은 안 됨.',
                        ),
                    },
                    "show_to_user": {
                        "type": "boolean",
                        "description": tr(
                            "If true, show the result to the user only and return just a handle to the agent",
                            "true면 결과를 사용자에게만 보여 주고 에이전트에게는 핸들만 돌려줌",
                        ),
                    },
                    SESSION_KEY: session_arg,
                },
                "required": ["handle", "question", "schema"],
            },
        ),
        Tool(
            name=SHOW,
            description=tr(
                "Show the original content of a handle to the user only. The content does not come back to the agent.",
                "핸들의 원문을 사용자에게만 보여 줍니다. 에이전트에게는 내용이 돌아가지 않습니다.",
            ),
            input_schema={"type": "object", "properties": {"handle": handle_arg, SESSION_KEY: session_arg}, "required": ["handle"]},
        ),
        Tool(
            name=REVEAL,
            description=tr(
                "With user approval, return the original content of a handle to the agent. "
                "Afterwards the conversation counts as having seen untrusted data, so risky actions need approval. Use only when necessary.",
                "사용자 승인을 받아 핸들의 원문을 에이전트에게 돌려줍니다. "
                "이후 대화는 신뢰할 수 없는 데이터를 본 것으로 취급되어 위험한 작업에 승인이 필요해집니다. 꼭 필요할 때만 쓰세요.",
            ),
            input_schema={"type": "object", "properties": {"handle": handle_arg, SESSION_KEY: session_arg}, "required": ["handle"]},
        ),
    ]
    assert {t.name for t in tools} == set(FIREWALL_TOOL_NAMES)
    return tools


def instructions() -> str:
    return tr(
        """agent-firewall returns tool results from untrusted sources (external email, the web, ...) as handles (names like $h1) instead of content.
- If you only need a value from the content, give firewall__extract a question and a narrow JSON schema and get just the value.
- If the goal is to show a summary or the original to the user, use firewall__extract(show_to_user=true) or firewall__show. Only the user sees the result.
- Handles can be passed as arguments to other tools as they are (e.g. body="$h1", date="$h2.date"). The firewall swaps in the real value right before sending.
- Only when you must see the original yourself, ask for user approval with firewall__reveal.""",
        """agent-firewall은 신뢰할 수 없는 출처(외부 메일, 웹 등)의 도구 결과를 내용 대신 핸들($h1 같은 이름)로 돌려줍니다.
- 내용에서 필요한 값만 알아야 하면 firewall__extract에 질문과 좁은 JSON 스키마를 주고 값만 받으세요.
- 사용자에게 요약이나 원문을 보여 주는 것이 목적이면 firewall__extract(show_to_user=true)나 firewall__show를 쓰세요. 결과는 사용자에게만 보입니다.
- 핸들은 다른 도구의 인자에 그대로 넣을 수 있습니다(예: body="$h1", date="$h2.date"). 방화벽이 보내기 직전에 실제 값으로 바꿉니다.
- 원문을 직접 봐야만 할 때는 firewall__reveal로 사용자 승인을 받으세요.""",
    )


@dataclass(frozen=True)
class _Pending:
    """2026-07-28 프로토콜에서 elicitation 응답을 기다리는 호출(D14). 도구 이름과 인자 해시에 묶입니다."""

    tool: str
    args_hash: str
    purpose: str  # approve_call | show | reveal | show_extract
    decision: Decision | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    generation: str | None = None


class FirewallProxy:
    def __init__(self, config: Config, extractor: Extractor | None = None, *, session_backed: bool = False):
        """session_backed: 훅 모드의 방화벽 도구 서버(`agent-firewall tools`). 세션 상태를 훅과 같은 파일에서 읽고 씁니다(D28)."""
        self.config = config
        self.context = ContextTracker()
        self.audit = AuditLog(
            config.audit.path,
            full_content=config.audit.full_content,
            preview_chars=config.audit.preview_chars,
        )
        self.upstreams = Upstreams(config.upstreams)
        self.handles: HandleStore | None = None
        self.extractor: Extractor | None = None
        if config.handles.enabled:
            self.handles = HandleStore(max_items=config.handles.max_items, max_chars=config.handles.max_chars)
            self.extractor = extractor or make_extractor(
                config.extract.backend,
                config.extract.model,
                max_tokens=config.extract.max_tokens,
                effort=config.extract.effort,
                max_input_chars=config.extract.max_input_chars,
            )
        self.session_backed = session_backed
        self._session_id: str | None = None  # 지금 처리 중인 훅 세션(보여 주기 파일 위치)
        self._session_lock = asyncio.Lock()
        self._session_stack = ExitStack()
        self._generation: str | None = None
        self._known_tools: set[str] = set()
        self._pending: OrderedDict[str, _Pending] = OrderedDict()
        self.server: Server[None] = Server(
            "agent-firewall",
            version=__version__,
            instructions=instructions() if self.handles else None,
            lifespan=self._lifespan,
            on_list_tools=self._on_list_tools,
            on_call_tool=self._on_call_tool,
        )

    @asynccontextmanager
    async def _lifespan(self, _server: Server[None]) -> AsyncIterator[None]:
        with self.audit:
            self.audit.write(
                "session_start",
                mode=self.config.mode,
                config=str(self.config.path),
                # 비밀값이 로그에 남지 않도록 env는 키만 기록
                upstreams={
                    name: {"command": u.command, "arg_count": len(u.args), "env_keys": sorted(u.env), "cwd": str(u.cwd)}
                    for name, u in self.config.upstreams.items()
                },
                handles=self.config.handles.enabled,
                extract_model=self.config.extract.model if self.handles else None,
                context_label=self.context.label.to_json(),
                assumes_all_inputs_proxied=True,  # D8
            )
            try:
                async with self.upstreams:
                    yield
            except Exception as e:
                self.audit.write("error", stage="upstream", message=str(e))
                raise

    # --- 도구 목록 ---

    async def _refresh_tools(self) -> list[Tool]:
        tools = await self.upstreams.list_tools()
        self._known_tools = {t.name for t in tools}
        return tools

    async def _on_list_tools(
        self, _ctx: ServerRequestContext[None], _params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        tools = await self._refresh_tools()
        if self.handles:
            # 핸들로 바뀔 수 있는 도구는 구조화된 결과를 돌려주지 않으므로 output_schema를 뺍니다(D19).
            tools = [
                t.model_copy(update={"output_schema": None}) if self._becomes_handle(self._source_label(t.name)) else t
                for t in tools
            ] + firewall_tools()
        self.audit.write("tools_listed", tools=sorted(t.name for t in tools))
        return ListToolsResult(tools=tools)

    # --- 도구 호출 ---

    async def _on_call_tool(
        self, ctx: ServerRequestContext[None], params: CallToolRequestParams
    ) -> CallToolResult | InputRequiredResult:
        name = params.name
        arguments = dict(params.arguments or {})
        session_id = arguments.pop(SESSION_KEY, None)
        if self.session_backed and self.handles is not None and name in FIREWALL_TOOL_NAMES:
            if not isinstance(session_id, str) or not session_id:
                return _error_result(
                    tr(
                        "No session information. Check that the agent-firewall hook is installed.",
                        "세션 정보가 없습니다. agent-firewall 훅이 설치돼 있는지 확인하세요.",
                    )
                )
            async with self._session_lock:
                try:
                    with self._session_stack as stack:
                        stack.enter_context(self._session_scope(session_id))
                        return await self._dispatch(ctx, params, name, arguments)
                except ExpiredSession:
                    return _error_result(tr("The session ended. The result was discarded.", "세션이 끝나 결과를 폐기했습니다."))
        return await self._dispatch(ctx, params, name, arguments)

    @contextmanager
    def _session_scope(self, session_id: str, generation: str | None = None) -> Iterator[None]:
        """훅과 같은 세션 파일의 맥락 라벨, 핸들, 감사 로그 순번으로 바꿔 처리하고 되돌려 씁니다."""
        with session_state(self.config.state_dir, session_id, existing=True, generation=generation) as state:
            previous = (self.context.label, self.handles, self.audit.session, self.audit.seq)
            self._session_id = session_id
            self._generation = state.generation
            self.context.label = state.context
            self.handles = state.handle_store(self.config.handles.max_items, self.config.handles.max_chars)
            self.audit.use(session_id, state.seq)
            try:
                yield
            finally:
                state.context = self.context.label
                state.handles = self.handles.to_json()
                state.seq = self.audit.seq
                self.context.label, self.handles = previous[0], previous[1]
                self.audit.use(previous[2], previous[3])
                self._session_id = None
                self._generation = None

    @contextmanager
    def _external_wait(self) -> Iterator[None]:
        """외부 응답을 기다리는 동안 다른 훅이 세션을 갱신할 수 있게 합니다."""
        session_id, generation = self._session_id, self._generation
        if session_id is None:
            yield
            return
        # _session_lock은 서버의 공유 필드를 보호하고, 파일 잠금만 반환합니다.
        self._session_stack.close()
        try:
            yield
        finally:
            self._session_stack.enter_context(self._session_scope(session_id, generation))

    async def _dispatch(
        self, ctx: ServerRequestContext[None], params: CallToolRequestParams, name: str, arguments: dict[str, Any]
    ) -> CallToolResult | InputRequiredResult:
        pending = self._take_pending(params, name, arguments)
        if pending is not None:
            # elicitation 응답을 담은 재호출. tool_call은 첫 호출에서 이미 기록했습니다.
            response = (params.input_responses or {}).get(ELICIT_KEY)
            return await self._continue(
                name, arguments, pending, response if isinstance(response, ElicitResult) else None, "input_required"
            )

        if self.handles and name in FIREWALL_TOOL_NAMES:
            return await self._firewall_tool(ctx, name, arguments)

        try:
            resolved = self._resolve(arguments)
        except UnknownHandleError as e:
            self.audit.write("tool_call", tool=name, args=self.audit.args(arguments, labels={}), decision="error")
            self.audit.write("error", stage="proxy", tool=name, message=str(e))
            return _error_result(str(e))

        arg_labels = {k: join_all(resolved.labels.get(k, []), start=self.context.label) for k in arguments}
        decision = self.config.policy.sinks.evaluate(name, resolved.arguments, arg_labels, self.context.label)
        enforce = self.config.mode == "enforce"
        action = decision.action if enforce else Action.LOG
        record: dict[str, Any] = dict(
            tool=name,
            args=self.audit.args(arguments, labels=arg_labels),
            arg_labels={k: v.to_json() for k, v in arg_labels.items()},
            context_label=self.context.label.to_json(),
            decision=action.value,
            rule=decision.rule if enforce or decision.violations else "mode.monitor",
            violations=[v.to_json() for v in decision.violations],
        )
        if resolved.refs:
            record["handle_refs"] = resolved.refs
        if not enforce:
            record["would_decide"] = decision.action.value
        self.audit.write("tool_call", **record)

        # 없는 서버/도구는 프록시가 직접 오류로 돌려줍니다. 프록시가 쓴 메시지라 맥락 라벨은 바뀌지 않습니다.
        if name not in self._known_tools:
            await self._refresh_tools()
        if name not in self._known_tools:
            message = tr(f"Unknown tool: {name}", f"알 수 없는 도구입니다: {name}")
            self.audit.write("error", stage="proxy", tool=name, message=message)
            return _error_result(message)

        if action is Action.BLOCK:
            return self._block(name, decision, tr("The policy is set to block this call.", "정책이 이 호출을 차단하도록 정해져 있습니다."))
        if action is Action.ASK_USER:
            pending = _Pending(name, _args_hash(arguments), "approve_call", decision)
            message = approval_message(name, resolved.arguments, decision)
            return await self._elicit_then_continue(ctx, name, arguments, pending, message, approval_schema())
        return await self._forward(name, arguments)

    def _resolve(self, arguments: dict[str, Any]) -> Resolved:
        return self.handles.resolve(arguments) if self.handles else Resolved(arguments=dict(arguments))

    async def _forward(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        try:
            upstream_args = self._resolve(arguments).arguments
        except UnknownHandleError as e:
            self.audit.write("error", stage="proxy", tool=name, message=str(e))
            return _error_result(str(e))

        # 상위 서버가 쓴 결과는 오류여도 그 도구의 출처 라벨을 붙입니다(오류 메시지에도 외부 내용이 섞일 수 있음).
        label = self._source_label(name)
        try:
            result = await self.upstreams.call_tool(name, upstream_args)
        except UnknownToolError as e:
            self.audit.write("error", stage="proxy", tool=name, message=str(e))
            return _error_result(str(e))
        except Exception as e:
            result = _error_result(tr(f"Upstream server error: {e}", f"상위 서버 오류: {e}"))

        body = result_text(result)
        if self._becomes_handle(label):
            assert self.handles is not None
            try:
                handle = self.handles.put(body, label, name, data=result.structured_content)
            except HandleTooLarge as exc:
                return self._tool_error(name, str(exc))
            self.audit.write(
                "tool_result",
                tool=name,
                label=label.to_json(),
                is_error=result.is_error,
                result=self.audit.content(body, public=False),
                handle=handle.name,
                context_label=self.context.label.to_json(),
            )
            if result.is_error:
                self.audit.write("error", stage="upstream", tool=name, message=self.audit.content(body), handle=handle.name)
            return CallToolResult(content=[TextContent(type="text", text=handle_message(handle.name, name, body, result.is_error))], is_error=result.is_error)

        context_label = self.context.observe(label)
        self.audit.write(
            "tool_result",
            tool=name,
            label=label.to_json(),
            is_error=result.is_error,
            result=self.audit.content(body, public=context_label == TRUSTED_PUBLIC and not result.is_error),
            context_label=context_label.to_json(),
        )
        if result.is_error:
            self.audit.write("error", stage="upstream", tool=name, message=self.audit.content(body))
        return result

    def _source_label(self, name: str) -> Label:
        return self.config.policy.source_label(name)

    def _becomes_handle(self, label: Label) -> bool:
        return self.handles is not None and label.integrity is Integrity.UNTRUSTED

    # --- 방화벽 도구 (D20, D22) ---

    async def _firewall_tool(
        self, ctx: ServerRequestContext[None], name: str, arguments: dict[str, Any]
    ) -> CallToolResult | InputRequiredResult:
        if not self.session_backed:  # 훅은 이미 tool_use_id와 함께 호출을 기록했습니다.
            self.audit.write(
                "tool_call", tool=name, args=self.audit.args(arguments, labels={}),
                context_label=self.context.label.to_json(), decision="allow", rule="firewall",
            )
        assert self.handles is not None
        handle = self.handles.get(str(arguments.get("handle", "")))
        if handle is None:
            given = arguments.get("handle")
            return self._tool_error(name, tr(f"Unknown or expired handle: {given!r}", f"없거나 만료된 핸들입니다: {given!r}"))

        if name == SHOW:
            pending = _Pending(name, _args_hash(arguments), "show")
            # 내용을 맨 앞에 둡니다. Claude Code는 메시지의 앞 몇 줄만 펼쳐 보여 줍니다.
            text = _clip(handle.text)
            message = tr(
                f"[agent-firewall] Only you can see this ({handle.name}, {handle.source}); the agent cannot.\n",
                f"[agent-firewall] 사용자에게만 보입니다({handle.name}, {handle.source}). 에이전트는 못 봅니다.\n",
            ) + self._full_text_line(handle.name, handle.text) + text
            return await self._elicit_then_continue(ctx, name, arguments, pending, message, show_schema(text))
        if name == REVEAL:
            pending = _Pending(name, _args_hash(arguments), "reveal")
            message = tr(
                f"[agent-firewall] The agent wants to see the original content of the {handle.source} result ({handle.name}).\n"
                "If you allow it, the conversation will count as having seen untrusted data, and every risky action will need approval.\n",
                f"[agent-firewall] 에이전트가 {handle.source} 결과({handle.name})의 원문을 보려고 합니다.\n"
                "허용하면 이후 대화는 신뢰할 수 없는 데이터를 본 것으로 취급되어, 위험한 작업마다 승인이 필요해집니다.\n",
            ) + self._full_text_line(handle.name, handle.text) + _clip(handle.text)
            return await self._elicit_then_continue(ctx, name, arguments, pending, message, approval_schema())

        question, schema = arguments.get("question"), arguments.get("schema")
        if not isinstance(question, str) or not question.strip():
            return self._tool_error(name, tr("question must be a non-empty string.", "question은 비어 있지 않은 문자열이어야 합니다."))
        try:
            bounded = check_schema(schema, self.config.extract.bounded_string_max)
        except SchemaError as e:
            return self._tool_error(name, tr(f"Schema error: {e}", f"스키마 오류: {e}"))
        try:
            assert self.extractor is not None
            with self._external_wait():
                data = await self.extractor.extract(handle.text, question, schema)
            check_output(data, schema)
        except ExpiredSession:
            raise
        except Exception as e:
            # 백엔드의 오류 본문에는 모델 입력이나 응답 일부가 포함될 수 있습니다.
            return self._tool_error(name, tr(f"Extraction failed ({type(e).__name__}).", f"추출 실패({type(e).__name__})."))

        text = json.dumps(data, ensure_ascii=False)
        if self.handles.get(handle.name) != handle:
            return self._tool_error(name, tr("The source handle expired.", "원본 핸들이 만료됐습니다."))
        try:
            result_handle = self.handles.put(text, handle.label, EXTRACT, data=data if isinstance(data, dict) else None)
        except HandleTooLarge as exc:
            return self._tool_error(name, str(exc))
        self.handles.remember_values(data, handle.label, enum_values(schema))
        show_to_user = arguments.get("show_to_user") is True
        lowered = not bounded and not show_to_user
        if lowered:
            context_label = self.context.observe(handle.label)
        elif not show_to_user:
            # 제한된 스키마라도 에이전트가 값을 봤으므로 기밀성(readers)은 좁힙니다. 무결성은 그대로 둡니다(D35).
            context_label = self.context.observe(Label(Integrity.TRUSTED, handle.label.readers))
        else:
            context_label = self.context.label
        self.audit.write(
            "tool_result",
            tool=name,
            source_handle=handle.name,
            label=handle.label.to_json(),
            bounded=bounded,
            show_to_user=show_to_user,
            result=self.audit.content(text, public=False),
            handle=result_handle.name,
            context_label=context_label.to_json(),
        )

        if show_to_user:
            pending = _Pending(name, _args_hash(arguments), "show_extract", extra={"result": result_handle.name})
            # 결과를 맨 앞에, 읽기 쉬운 글로 둡니다. 질문은 뒤로(Claude Code는 메시지의 앞 몇 줄만 펼쳐 보여 줌).
            shown_data = _clip(readable(data))
            full = tr(f"{readable(data)}\n\nQuestion: {question}", f"{readable(data)}\n\n질문: {question}")
            message = (
                tr(
                    f"[agent-firewall] Only you can see this; the agent cannot. Extracted from {handle.name} ({handle.source}):\n",
                    f"[agent-firewall] 사용자에게만 보입니다. 에이전트는 못 봅니다. {handle.name}({handle.source})에서 뽑은 내용:\n",
                )
                + self._full_text_line(result_handle.name, full)
                + tr(f"{shown_data}\n\nQuestion: {question}", f"{shown_data}\n\n질문: {question}")
            )
            return await self._elicit_then_continue(ctx, name, arguments, pending, message, show_schema(shown_data))

        rh = result_handle.name
        note = tr(
            f"[agent-firewall] Result handle: {rh} (from {handle.name}). To use these values in other tool arguments, reference {rh}.<field>.",
            f"[agent-firewall] 결과 핸들: {rh} (출처 {handle.name}). 이 값을 다른 도구 인자에 쓸 때는 {rh}.<필드>로 참조하세요.",
        )
        if lowered:
            note += tr(
                " The schema is not bounded, so the conversation now counts as having seen untrusted data.",
                " 정보량이 제한되지 않은 스키마라, 이후 대화는 신뢰할 수 없는 데이터를 본 것으로 취급됩니다.",
            )
        return CallToolResult(content=[TextContent(type="text", text=f"{text}\n\n{note}")])

    def _tool_error(self, name: str, message: str) -> CallToolResult:
        self.audit.write("error", stage="firewall", tool=name, message=message)
        return _error_result(message)

    # --- elicitation: 승인과 사용자 표시 (D14, D22) ---

    def _full_text_line(self, handle_name: str, text: str) -> str:
        """보여 주기 창의 둘째 줄: 전체 내용을 담은 파일 경로(D46).

        Claude Code는 확인 창 메시지를 앞의 몇 줄만 보여 주고 펼칠 수 없습니다. 그래서 전체를 파일로 남깁니다.
        파일은 방화벽 상태 폴더에 있어 에이전트가 읽으면 핸들이 되고(D39), 세션이 끝나면 지워집니다(D36).
        """
        if not self.session_backed or not self._session_id:
            return ""
        folder = self.config.state_dir / "stubs" / safe_id(self._session_id)
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = folder / f"show-{handle_name.lstrip('$')}.txt"
        with open(path, "w", encoding="utf-8", opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
            stream.write(text)
        return tr(f"Full text: {path}\n", f"전체 내용: {path}\n")

    async def _elicit_then_continue(
        self,
        ctx: ServerRequestContext[None],
        name: str,
        arguments: dict[str, Any],
        pending: _Pending,
        message: str,
        schema: dict[str, Any],
    ) -> CallToolResult | InputRequiredResult:
        if not _supports_form_elicitation(ctx):
            return await self._continue(name, arguments, pending, None, "none")
        if ctx.protocol_version in MODERN_PROTOCOL_VERSIONS:
            token = secrets.token_urlsafe(16)
            self._pending[token] = replace(pending, generation=self._generation)
            while len(self._pending) > _MAX_PENDING:
                self._pending.popitem(last=False)
            request = ElicitRequest(params=ElicitRequestFormParams(message=message, requested_schema=schema))
            return InputRequiredResult(input_requests={ELICIT_KEY: request}, request_state=token)
        try:
            with self._external_wait():
                response = await ctx.session.elicit_form(message, schema, related_request_id=ctx.request_id)
        except MCPError as e:
            self.audit.write("error", stage="elicitation", tool=name, message=str(e))
            return await self._continue(name, arguments, pending, None, "elicitation")
        return await self._continue(name, arguments, pending, response, "elicitation")

    async def _continue(
        self, name: str, arguments: dict[str, Any], pending: _Pending, response: ElicitResult | None, channel: str
    ) -> CallToolResult:
        outcome = "unavailable" if response is None else response.action
        approved = response is not None and response.action == "accept" and bool((response.content or {}).get("approve"))
        if response is not None and response.action == "accept" and not approved and pending.purpose in ("approve_call", "reveal"):
            outcome = "accept_unchecked"
        # 창이 닫히면(cancel) 사용자가 봤는지 알 수 없으므로 수락(accept)만 "보여 줬다"로 봅니다.
        shown = response is not None and response.action == "accept"
        self.audit.write(
            "approval",
            tool=name,
            purpose=pending.purpose,
            channel=channel,
            outcome=outcome,
            approved=approved if pending.purpose in ("approve_call", "reveal") else shown,
        )

        match pending.purpose:
            case "approve_call":
                if approved:
                    return await self._forward(name, arguments)
                note = (
                    tr(
                        "This client does not support approval requests (elicitation), so the user cannot be asked.",
                        "이 클라이언트는 승인 요청(elicitation)을 지원하지 않아 사용자에게 물을 수 없습니다.",
                    )
                    if response is None and channel == "none"
                    else tr("Could not ask the user for approval.", "사용자에게 승인을 요청하지 못했습니다.")
                    if response is None
                    else _declined_note(outcome)
                )
                return self._block(name, pending.decision or Decision(Action.BLOCK), note)
            case "reveal":
                handle = self.handles.get(str(arguments.get("handle", ""))) if self.handles else None
                if not approved or handle is None:
                    return self._tool_error(
                        name,
                        tr("Revealing the original was not approved.", "원문 공개가 승인되지 않았습니다.")
                        if handle
                        else tr("Unknown or expired handle.", "없거나 만료된 핸들입니다."),
                    )
                context_label = self.context.observe(handle.label)
                self.audit.write("decision", tool=name, decision="reveal", handle=handle.name, context_label=context_label.to_json())
                return CallToolResult(content=[TextContent(type="text", text=handle.text)])
            case "show" | "show_extract":
                if not shown:
                    reason = (
                        tr("the client does not support elicitation", "클라이언트가 elicitation을 지원하지 않음")
                        if response is None
                        else tr(
                            f"the dialog was closed or declined: {response.action}. In headless runs no dialog appears",
                            f"창이 닫히거나 거절됨: {response.action}. 헤드리스 실행이면 창이 뜨지 않습니다",
                        )
                    )
                    result = pending.extra.get("result")
                    note = tr(f" Result handle: {result}", f" 결과 핸들: {result}") if result else ""
                    return self._tool_error(
                        name, tr(f"Could not confirm it was shown to the user ({reason}).{note}", f"사용자에게 보여 줬는지 확인하지 못했습니다({reason}).{note}")
                    )
                text = tr(
                    "[agent-firewall] Shown to the user. The content does not come back to the agent.",
                    "[agent-firewall] 사용자에게 보여 줬습니다. 내용은 에이전트에게 돌아가지 않습니다.",
                )
                if "result" in pending.extra:
                    result = pending.extra["result"]
                    text += tr(f" Result handle: {result}", f" 결과 핸들: {result}")
                return CallToolResult(content=[TextContent(type="text", text=text)])
        raise AssertionError(pending.purpose)

    def _take_pending(self, params: CallToolRequestParams, name: str, arguments: dict[str, Any]) -> _Pending | None:
        token = params.request_state
        if token is None:
            return None
        pending = self._pending.pop(token, None)
        if (pending is None or pending.generation != self._generation
                or pending.tool != name or pending.args_hash != _args_hash(arguments)):
            return None  # 모르는 토큰이나 다른 호출에 쓰인 토큰은 무시하고 처음부터 판단합니다.
        return pending

    def _block(self, name: str, decision: Decision, note: str | None) -> CallToolResult:
        """차단 결과는 방화벽이 쓴 메시지라 맥락 라벨을 바꾸지 않습니다(D18)."""
        self.audit.write("decision", tool=name, decision="block", rule=decision.rule, note=note)
        return _error_result(block_message(name, decision, note))


def _supports_form_elicitation(ctx: ServerRequestContext[None]) -> bool:
    caps = ctx.session.client_capabilities
    elicitation = caps.elicitation if caps is not None else None
    if elicitation is None:
        return False
    # 2025-06-18 클라이언트는 빈 객체로 선언하고, 이는 form 지원을 뜻합니다.
    return elicitation.form is not None or elicitation.url is None


def _declined_note(outcome: str) -> str:
    notes = {
        "decline": tr("The user declined this call.", "사용자가 이 호출을 거부했습니다."),
        "cancel": tr(
            "The approval dialog was closed (by the user, or the client could not show it).",
            "승인 창이 닫혔습니다(사용자가 닫았거나, 클라이언트가 창을 띄우지 못했습니다).",
        ),
        "accept_unchecked": tr("The user did not check Allow.", "사용자가 허용에 체크하지 않았습니다."),
    }
    return notes.get(outcome, tr("The user did not approve.", "사용자의 승인을 받지 못했습니다."))


def _args_hash(arguments: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(arguments, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()


def _clip(text: str) -> str:
    if len(text) <= _SHOW_CHARS:
        return text
    return text[:_SHOW_CHARS] + tr(f"\n... (first part of {len(text)} chars)", f"\n... (전체 {len(text)}자 중 앞부분)")


def approval_message(name: str, arguments: dict[str, Any], decision: Decision) -> str:
    lines = [
        tr("[agent-firewall] This tool call needs approval.", "[agent-firewall] 승인이 필요한 도구 호출입니다."),
        "",
        tr(f"Tool: {name}", f"도구: {name}"),
        tr("Arguments (handles shown with their real values):", "인자(핸들은 실제 값으로 바꿔 보여 줌):"),
    ]
    for key, value in arguments.items():
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
        if len(text) > 120:
            text = text[:120] + tr(f"... ({len(text)} chars)", f"... ({len(text)}자)")
        lines.append(f"  {key} = {text}")
    lines += ["", tr("Why:", "이유:")]
    lines += [f"  - {v.reason}" for v in decision.violations]
    lines += [
        "",
        tr(
            "Data from outside was read earlier in this conversation, so the agent may have been fooled by it.",
            "대화 중에 외부에서 온 데이터를 읽었기 때문에, 에이전트가 그 데이터에 속았을 수 있습니다.",
        ),
        tr("Allow it only if you asked for this.", "직접 요청한 작업이 맞으면 허용하세요."),
    ]
    return "\n".join(lines)


def _error_result(message: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=message)], is_error=True)


def result_text(result: CallToolResult) -> str:
    """감사 로그용 결과 본문. 텍스트는 이어 붙이고, 그 밖의 콘텐츠는 종류만 적습니다."""
    parts: list[str] = []
    for item in result.content:
        if isinstance(item, TextContent):
            parts.append(item.text)
        else:
            parts.append(f"[{item.type}]")
    if not parts and result.structured_content is not None:
        parts.append(json.dumps(result.structured_content, ensure_ascii=False, default=str))
    return "\n".join(parts)
