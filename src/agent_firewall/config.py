"""설정 파일과 정책 읽기, 검증.

잘못된 설정은 프록시를 띄우기 전에 `ConfigError`로 거부합니다.
상대 경로(`audit.path`, `upstreams.*.cwd`, `policy` 파일 경로)는 설정 파일이 있는 폴더 기준입니다.
상위 서버의 `cwd`를 정하지 않으면 설정 파일 폴더에서 실행합니다.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from agent_firewall.calendar_scope import CalendarScope
from agent_firewall.i18n import LANGUAGES, set_language, tr
from agent_firewall.labels import Integrity, Label, Readers
from agent_firewall.policy import Action, SinkPolicy, parse_action, parse_sinks
from agent_firewall.transaction_scope import TransactionScope

SEPARATOR = "__"
BUILTIN_SERVER = "builtin"  # 훅 모드의 내장 도구: builtin__Bash 등 (D27)
RESERVED_SERVER_NAMES = frozenset({"firewall", BUILTIN_SERVER})  # firewall__extract 등 방화벽 자체 도구용 (3단계)
_SERVER_NAME = re.compile(r"^[A-Za-z0-9_-]+$")
_MODES = frozenset({"monitor", "enforce"})  # monitor: 판단을 기록만 함(D17), enforce: 실제로 차단/승인

# 정책에 없는 도구의 결과 (05_결정기록 D4)
CONSERVATIVE_SOURCE = Label(Integrity.UNTRUSTED, Readers.of("user"))


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class UpstreamConfig:
    name: str
    command: str
    args: list[str]
    env: dict[str, str]
    cwd: Path


@dataclass(frozen=True)
class AuditConfig:
    path: Path
    full_content: bool = False
    preview_chars: int = 0


@dataclass(frozen=True)
class HandlesConfig:
    enabled: bool = False
    max_items: int = 256
    max_chars: int = 1_000_000


@dataclass(frozen=True)
class ExtractConfig:
    backend: str = "auto"  # D44: auto, api, claude-code
    model: str = "claude-opus-5-5"  # D21
    max_tokens: int = 16000
    effort: str | None = None
    bounded_string_max: int = 64  # D20
    max_input_chars: int = 200_000


_EFFORTS = ("low", "medium", "high", "xhigh", "max")
_BACKENDS = ("auto", "api", "claude-code")

# 내장 도구 규칙의 기본값 (D27). 명령은 첫 단어(또는 첫 두 단어)로 비교합니다.
DEFAULT_FETCH_COMMANDS = (
    "curl", "wget", "http", "https", "gh", "git clone", "git pull", "git fetch", "lynx", "w3m",
    "invoke-webrequest", "invoke-restmethod", "iwr", "irm",
)
DEFAULT_EGRESS_COMMANDS = (
    "curl", "wget", "http", "https", "gh", "git push", "scp", "sftp", "ftp", "rsync", "ssh", "nc", "ncat", "telnet",
    "invoke-webrequest", "invoke-restmethod", "iwr", "irm", "send-mailmessage",
)
DEFAULT_SECRET_NAMES = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa", "id_ed25519", "id_ecdsa",
    ".npmrc", ".pypirc", ".netrc", ".git-credentials", "credentials", "*.kdbx",
)
DEFAULT_SECRET_DIRS = ("~/.ssh", "~/.aws", "~/.azure", "~/.config/gcloud", "~/.kube", "~/.docker", "~/.gnupg")
# 외부에서 들어온 문서: 내용을 공격자가 썼을 수 있으므로 비신뢰 입력으로 봅니다(D34).
DEFAULT_UNTRUSTED_NAMES = (
    "*.pdf", "*.doc", "*.docx", "*.xls", "*.xlsx", "*.ppt", "*.pptx", "*.odt", "*.ods", "*.rtf", "*.eml", "*.msg", "*.epub",
)
DEFAULT_UNTRUSTED_DIRS = ("~/Downloads",)


@dataclass(frozen=True)
class BuiltinsConfig:
    fetch_commands: tuple[str, ...] = DEFAULT_FETCH_COMMANDS
    egress_commands: tuple[str, ...] = DEFAULT_EGRESS_COMMANDS
    secret_names: tuple[str, ...] = DEFAULT_SECRET_NAMES
    secret_dirs: tuple[str, ...] = DEFAULT_SECRET_DIRS
    untrusted_names: tuple[str, ...] = DEFAULT_UNTRUSTED_NAMES
    untrusted_dirs: tuple[str, ...] = DEFAULT_UNTRUSTED_DIRS


@dataclass(frozen=True)
class PolicyConfig:
    principals: dict[str, list[str]] = field(default_factory=dict)
    default_source: Label = CONSERVATIVE_SOURCE
    sources: dict[str, Label] = field(default_factory=dict)
    sinks: SinkPolicy = field(default_factory=SinkPolicy)

    def source_label(self, tool: str) -> Label:
        return self.sources.get(tool, self.default_source)


@dataclass(frozen=True)
class Config:
    upstreams: dict[str, UpstreamConfig]
    audit: AuditConfig
    mode: str
    policy: PolicyConfig
    path: Path
    handles: HandlesConfig = field(default_factory=HandlesConfig)
    extract: ExtractConfig = field(default_factory=ExtractConfig)
    builtins: BuiltinsConfig = field(default_factory=BuiltinsConfig)
    state_dir: Path = field(default_factory=lambda: Path.home() / ".agent-firewall" / "sessions")
    language: str = "en"  # 사용자와 에이전트에게 보이는 메시지 언어(D30)
    policy_path: Path | None = None  # 정책을 별도 파일로 둔 경우(자기 보호 대상, D39)
    calendar_scope: CalendarScope | None = None  # 훅 전용, 한 세션의 일정 한 건(D57)
    transaction_scope: TransactionScope | None = None  # 훅 전용, 예약 거래 한 건(D61)


CONFIG_ENV = "AGENT_FIREWALL_CONFIG"
USER_CONFIG = Path.home() / ".agent-firewall" / "config.yaml"


def bundled_config_path() -> Path:
    """패키지에 들어 있는 기본 설정(Claude Code 훅 모드, D31)."""
    return Path(__file__).resolve().parent / "defaults" / "config.yaml"


def resolve_config_path(given: str | Path | None = None) -> Path:
    """설정 파일 찾는 순서: 명시한 경로, 환경변수 AGENT_FIREWALL_CONFIG, ~/.agent-firewall/config.yaml, 기본 설정(D31)."""
    if given:
        return Path(given)
    env = os.environ.get(CONFIG_ENV)
    if env:
        return Path(env)
    if USER_CONFIG.is_file():
        return USER_CONFIG
    return bundled_config_path()


def load_config(path: str | Path) -> Config:
    path = Path(path).resolve()
    data = _load_yaml(path)
    return parse_config(data, base_dir=path.parent, path=path)


def parse_config(data: Any, *, base_dir: Path, path: Path | None = None) -> Config:
    # 메시지 언어를 가장 먼저 정해서 설정 오류도 그 언어로 알립니다(D30).
    language = data.get("language", "en") if isinstance(data, dict) else "en"
    if language not in LANGUAGES:
        set_language("en")
        raise ConfigError(f"language must be one of {', '.join(LANGUAGES)}: {language!r}")
    set_language(language)
    root = _mapping(data, tr("config file", "설정 파일"))
    _check_keys(
        root,
        tr("config file", "설정 파일"),
        required={"version", "audit"},
        optional={"upstreams", "mode", "policy", "handles", "extract", "builtins", "state", "language",
                  "calendar_scope", "transaction_scope"},
    )
    if root["version"] != 1:
        version = root["version"]
        raise ConfigError(tr(f"version must be 1: {version!r}", f"version은 1이어야 합니다: {version!r}"))

    mode = root.get("mode", "monitor")
    if mode not in _MODES:
        raise ConfigError(tr(f"mode must be one of {sorted(_MODES)}: {mode!r}", f"mode는 {sorted(_MODES)} 중 하나여야 합니다: {mode!r}"))

    # 훅 모드(D26)는 상위 서버를 띄우지 않으므로 upstreams가 없어도 됩니다.
    upstreams = _parse_upstreams(root["upstreams"], base_dir) if "upstreams" in root else {}
    audit = _parse_audit(root["audit"], base_dir)

    policy_data = root.get("policy", {})
    policy_path: Path | None = None
    if isinstance(policy_data, str):
        policy_path = _resolve(policy_data, base_dir)
        policy_data = _load_yaml(policy_path)
    policy = _parse_policy(policy_data, set(upstreams) if upstreams else None)
    scope = None
    if "calendar_scope" in root:
        if upstreams or mode != "enforce":
            raise ConfigError(tr("calendar_scope requires hook enforcement.", "calendar_scope는 훅 강제 모드 전용입니다."))
        try:
            scope = CalendarScope.parse(root["calendar_scope"])
        except ValueError:
            raise ConfigError(tr("Invalid calendar_scope.", "calendar_scope 설정이 올바르지 않습니다.")) from None

    transaction = None
    if "transaction_scope" in root:
        if upstreams or mode != "enforce":
            raise ConfigError(tr("transaction_scope requires hook enforcement.", "transaction_scope는 훅 강제 모드 전용입니다."))
        try:
            transaction = TransactionScope.parse(root["transaction_scope"])
        except ValueError:
            raise ConfigError(tr("Invalid transaction_scope.", "transaction_scope 설정이 올바르지 않습니다.")) from None

    return Config(
        upstreams=upstreams,
        audit=audit,
        mode=mode,
        policy=policy,
        path=path or base_dir,
        handles=_parse_handles(root.get("handles")),
        extract=_parse_extract(root.get("extract")),
        builtins=_parse_builtins(root.get("builtins")),
        state_dir=_parse_state_dir(root.get("state"), base_dir),
        language=language,
        policy_path=policy_path,
        calendar_scope=scope,
        transaction_scope=transaction,
    )


def _parse_builtins(data: Any) -> BuiltinsConfig:
    builtins = _mapping(data, "builtins")
    keys = ("fetch_commands", "egress_commands", "secret_names", "secret_dirs", "untrusted_names", "untrusted_dirs")
    _check_keys(builtins, "builtins", optional=set(keys))
    values: dict[str, tuple[str, ...]] = {}
    for key in keys:
        if key in builtins:
            items = builtins[key]
            if not isinstance(items, list) or not all(isinstance(i, str) and i.strip() for i in items):
                raise ConfigError(tr(f"builtins.{key} must be a list of non-empty strings.", f"builtins.{key}는 비어 있지 않은 문자열 목록이어야 합니다."))
            values[key] = tuple(i.strip().lower() if key.endswith("commands") else i.strip() for i in items)
    return BuiltinsConfig(**values)


def _parse_state_dir(data: Any, base_dir: Path) -> Path:
    state = _mapping(data, "state")
    _check_keys(state, "state", optional={"dir"})
    if "dir" not in state:
        return Path.home() / ".agent-firewall" / "sessions"
    if not isinstance(state["dir"], str) or not state["dir"]:
        raise ConfigError(tr("state.dir must be a non-empty string.", "state.dir는 비어 있지 않은 문자열이어야 합니다."))
    return _resolve(state["dir"], base_dir)


def _parse_handles(data: Any) -> HandlesConfig:
    handles = _mapping(data, "handles")
    _check_keys(handles, "handles", optional={"enabled", "max_items", "max_chars"})
    enabled = handles.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError(tr("handles.enabled must be true or false.", "handles.enabled는 true 또는 false여야 합니다."))
    return HandlesConfig(
        enabled=enabled,
        max_items=_positive_int(handles, "max_items", 256, "handles"),
        max_chars=_positive_int(handles, "max_chars", 1_000_000, "handles"),
    )


def _parse_extract(data: Any) -> ExtractConfig:
    extract = _mapping(data, "extract")
    _check_keys(extract, "extract", optional={"backend", "model", "max_tokens", "effort", "bounded_string_max", "max_input_chars"})
    backend = extract.get("backend", ExtractConfig.backend)
    if backend not in _BACKENDS:
        backends = ', '.join(_BACKENDS)
        raise ConfigError(tr(f"extract.backend must be one of {backends}: {backend!r}", f"extract.backend는 {backends} 중 하나여야 합니다: {backend!r}"))
    model = extract.get("model", ExtractConfig.model)
    if not isinstance(model, str) or not model:
        raise ConfigError(tr("extract.model must be a non-empty string.", "extract.model은 비어 있지 않은 문자열이어야 합니다."))
    effort = extract.get("effort")
    if effort is not None and effort not in _EFFORTS:
        efforts = ', '.join(_EFFORTS)
        raise ConfigError(tr(f"extract.effort must be one of {efforts}: {effort!r}", f"extract.effort는 {efforts} 중 하나여야 합니다: {effort!r}"))
    return ExtractConfig(
        backend=backend,
        model=model,
        max_tokens=_positive_int(extract, "max_tokens", 16000, "extract"),
        effort=effort,
        bounded_string_max=_positive_int(extract, "bounded_string_max", 64, "extract"),
        max_input_chars=_positive_int(extract, "max_input_chars", 200_000, "extract"),
    )


def _positive_int(data: dict[str, Any], key: str, default: int, where: str) -> int:
    value = data.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ConfigError(tr(f"{where}.{key} must be a positive integer.", f"{where}.{key}는 양의 정수여야 합니다."))
    return value


def _parse_upstreams(data: Any, base_dir: Path) -> dict[str, UpstreamConfig]:
    servers = _mapping(data, "upstreams")
    if not servers:
        raise ConfigError(tr("upstreams needs at least one server.", "upstreams에 상위 서버가 하나 이상 있어야 합니다."))
    result: dict[str, UpstreamConfig] = {}
    for name, spec in servers.items():
        where = f"upstreams.{name}"
        if not isinstance(name, str) or not _SERVER_NAME.match(name):
            raise ConfigError(tr(f"{where}: server names may only use letters, digits, '_' and '-'.", f"{where}: 서버 이름은 영문, 숫자, '_', '-'만 쓸 수 있습니다."))
        if SEPARATOR in name:
            raise ConfigError(tr(f"{where}: server names cannot contain '{SEPARATOR}'.", f"{where}: 서버 이름에 '{SEPARATOR}'를 쓸 수 없습니다(D3)."))
        if name in RESERVED_SERVER_NAMES:
            raise ConfigError(tr(f"{where}: '{name}' is reserved by the firewall.", f"{where}: '{name}'은 방화벽이 쓰는 예약된 이름입니다."))
        spec = _mapping(spec, where)
        _check_keys(spec, where, required={"command"}, optional={"args", "env", "cwd"})

        command = spec["command"]
        if not isinstance(command, str) or not command:
            raise ConfigError(tr(f"{where}.command must be a non-empty string.", f"{where}.command는 비어 있지 않은 문자열이어야 합니다."))
        args = spec.get("args") or []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise ConfigError(tr(f"{where}.args must be a list of strings.", f"{where}.args는 문자열 목록이어야 합니다."))
        env = spec.get("env") or {}
        if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
            raise ConfigError(tr(f"{where}.env must map strings to strings.", f"{where}.env는 문자열 키와 문자열 값의 매핑이어야 합니다."))
        cwd = spec.get("cwd")
        if cwd is not None and not isinstance(cwd, str):
            raise ConfigError(tr(f"{where}.cwd must be a string.", f"{where}.cwd는 문자열이어야 합니다."))

        result[name] = UpstreamConfig(
            name=name,
            command=command,
            args=list(args),
            env=dict(env),
            cwd=_resolve(cwd, base_dir) if cwd else base_dir,
        )
    return result


def _parse_audit(data: Any, base_dir: Path) -> AuditConfig:
    audit = _mapping(data, "audit")
    _check_keys(audit, "audit", required={"path"}, optional={"full_content", "preview_chars"})
    if not isinstance(audit["path"], str) or not audit["path"]:
        raise ConfigError(tr("audit.path must be a non-empty string.", "audit.path는 비어 있지 않은 문자열이어야 합니다."))
    full_content = audit.get("full_content", False)
    if not isinstance(full_content, bool):
        raise ConfigError(tr("audit.full_content must be true or false.", "audit.full_content는 true 또는 false여야 합니다."))
    preview_chars = audit.get("preview_chars", 0)
    if not isinstance(preview_chars, int) or isinstance(preview_chars, bool) or preview_chars < 0:
        raise ConfigError(tr("audit.preview_chars must be a non-negative integer.", "audit.preview_chars는 0 이상의 정수여야 합니다."))
    return AuditConfig(path=_resolve(audit["path"], base_dir), full_content=full_content, preview_chars=preview_chars)


def _parse_policy(data: Any, servers: set[str] | None) -> PolicyConfig:
    policy = _mapping(data, "policy")
    _check_keys(policy, "policy", optional={"version", "principals", "defaults", "sources", "sinks"})

    principals: dict[str, list[str]] = {}
    for name, identities in _mapping(policy.get("principals", {}), "policy.principals").items():
        if not isinstance(identities, list) or not all(isinstance(i, str) and i for i in identities):
            raise ConfigError(tr(f"policy.principals.{name} must be a list of identity strings.", f"policy.principals.{name}는 신원 문자열 목록이어야 합니다."))
        principals[name] = list(identities)

    defaults = _mapping(policy.get("defaults", {}), "policy.defaults")
    _check_keys(defaults, "policy.defaults", optional={"source", "sink"})
    default_source = _label(defaults["source"], "policy.defaults.source") if "source" in defaults else CONSERVATIVE_SOURCE

    default_sink = _mapping(defaults.get("sink", {}), "policy.defaults.sink")
    _check_keys(default_sink, "policy.defaults.sink", optional={"on_violation"})
    default_action = Action.ASK_USER  # D4
    if "on_violation" in default_sink:
        try:
            default_action = parse_action(default_sink["on_violation"], "policy.defaults.sink.on_violation")
        except ValueError as e:
            raise ConfigError(str(e)) from None

    sources: dict[str, Label] = {}
    for tool, spec in _mapping(policy.get("sources", {}), "policy.sources").items():
        where = f"policy.sources.{tool}"
        _check_tool_name(tool, where, servers)
        sources[tool] = _label(spec, where)

    sinks_data = _mapping(policy.get("sinks", {}), "policy.sinks")
    for tool in sinks_data:
        _check_tool_name(tool, f"policy.sinks.{tool}", servers)
    try:
        sinks = parse_sinks(sinks_data)
    except ValueError as e:
        raise ConfigError(f"policy.{e}") from None

    return PolicyConfig(
        principals=principals,
        default_source=default_source,
        sources=sources,
        sinks=SinkPolicy(sinks=sinks, default_action=default_action, principals=principals),
    )


def _check_tool_name(tool: Any, where: str, servers: set[str] | None) -> None:
    """servers가 None이면(훅 모드) 서버 이름은 검사하지 않습니다(D27)."""
    server, sep, _ = str(tool).partition(SEPARATOR)
    if not sep:
        raise ConfigError(tr(f"{where}: tool names must look like '<server>{SEPARATOR}<tool>'.", f"{where}: 도구 이름은 '<서버>{SEPARATOR}<도구>' 형식이어야 합니다."))
    if servers is not None and server != BUILTIN_SERVER and server not in servers:
        raise ConfigError(tr(f"{where}: server '{server}' is not in upstreams.", f"{where}: upstreams에 없는 서버 '{server}'입니다."))


def _label(data: Any, where: str) -> Label:
    try:
        return Label.from_json(data)
    except ValueError as e:
        raise ConfigError(f"{where}: {e}") from None


def _load_yaml(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8") as f:
            return yaml.safe_load(f)
    except OSError as e:
        raise ConfigError(tr(f"Cannot read file: {path} ({e.strerror})", f"파일을 읽을 수 없습니다: {path} ({e.strerror})")) from None
    except yaml.YAMLError as e:
        raise ConfigError(tr(f"Invalid YAML: {path}\n{e}", f"YAML 형식 오류: {path}\n{e}")) from None


def _resolve(value: str, base_dir: Path) -> Path:
    p = Path(value).expanduser()
    return p if p.is_absolute() else (base_dir / p).resolve()


def _mapping(data: Any, where: str) -> dict[Any, Any]:
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(tr(f"{where} must be a mapping.", f"{where}는 매핑이어야 합니다."))
    return data


def _check_keys(data: dict[Any, Any], where: str, *, required: set[str] = frozenset(), optional: set[str] = frozenset()) -> None:
    missing = required - set(data)
    if missing:
        keys = ', '.join(sorted(missing))
        raise ConfigError(tr(f"{where} is missing required keys: {keys}", f"{where}에 필수 항목이 없습니다: {keys}"))
    unknown = set(data) - required - optional
    if unknown:
        keys = ', '.join(sorted(map(str, unknown)))
        raise ConfigError(tr(f"{where} has unknown keys: {keys}", f"{where}에 알 수 없는 항목이 있습니다: {keys}"))
