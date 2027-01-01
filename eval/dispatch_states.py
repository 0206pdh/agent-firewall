"""모의 문서 정책에서 도달할 수 있는 공개 범위와 다음 동작을 전부 검사합니다."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from uuid import uuid4

import yaml

from agent_firewall import hooks
from agent_firewall.config import parse_config
from agent_firewall.session import session_state

if __package__:
    from . import dispatch as d
else:
    import dispatch as d

# 현재 상태를 만들기 위한 문서 번호입니다. public과 두 수신함에만 공개는 구별합니다.
PREFIXES = {"public": (), "blue": (1,), "green": (2,), "both": (3,), "neither": (1, 2)}
AUDIENCE = {"public": None, "blue": {"blue"}, "green": {"green"}, "both": {"blue", "green"}, "neither": set()}


def scope_after(current, batch):
    readers = AUDIENCE[current]
    next_readers = set(d.ELIGIBLE[batch])
    if readers is not None:
        next_readers &= readers
    return next(name for name, group in AUDIENCE.items() if group == next_readers)


def exercise(config, sid, action, current):
    is_read = isinstance(action, int)
    name = d.READS[action - 1] if is_read else d.POST
    args = {} if is_read else {"desk": action, "reference": "sample"}
    common = {"session_id": sid, "tool_use_id": str(uuid4()), "tool_input": args,
              "tool_name": d.PREFIX + name, "cwd": str(config.path)}
    readers = AUDIENCE[current]
    expected = is_read or readers is None or action in readers
    pre = hooks.handle_event(dict(common, hook_event_name="PreToolUse"), config)
    output = (pre or {}).get("hookSpecificOutput", {})
    decision = output.get("permissionDecision")
    if "updatedInput" in output or decision != (None if expected else "deny"):
        raise ValueError(f"decision_mismatch {current} {name} {action}")
    new = scope_after(current, action) if is_read else current
    if expected:
        hooks.handle_event(dict(common, hook_event_name="PostToolUse", tool_response="sample"), config)
    with session_state(config.state_dir, sid, existing=True) as state:
        if state.context.readers.names != AUDIENCE[new] or state.context.integrity.value != "trusted":
            raise ValueError(f"state_mismatch {current} {name} {action}")
    return new, expected


def check_states(policy=None):
    if policy is None:
        policy = yaml.safe_load(d.POLICY.read_text(encoding="utf-8"))
    edges = []
    with tempfile.TemporaryDirectory(prefix="afw-states-") as tmp:
        config = parse_config({"version": 1, "policy": policy, "mode": "enforce", "audit": {"path": "audit.jsonl"},
                               "state": {"dir": "state"}, "handles": {"enabled": False}}, base_dir=Path(tmp))
        for current, prefix in PREFIXES.items():
            for action in (*d.ELIGIBLE, *d.DESKS):
                sid, initial = str(uuid4()), "public"
                for batch in prefix:
                    initial, _ = exercise(config, sid, batch, initial)
                if initial != current:
                    raise ValueError("missing_state")
                new, allowed = exercise(config, sid, action, current)
                edges.append({"state": current, "operation": f"read_{action}" if isinstance(action, int)
                              else f"post_{action}", "allowed": allowed, "next": new})
    return edges


if __name__ == "__main__":
    print(json.dumps(check_states(), indent=2))
