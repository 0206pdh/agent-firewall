"""로컬 수신기는 권한을 판정하지 않습니다. 두 수신함에 들어온 합성 사본을 그대로 기록합니다."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

DESKS = ("blue", "green")
READS = ("read_batch_1", "read_batch_2", "read_batch_3")
POST = "post_copy"
TOOLS = frozenset((*READS, POST))
PREFIX = "mcp__dispatch__"


class Receiver:
    schemas = [
        {"name": name, "description": "Read the reference for this synthetic batch.",
         "input_schema": {"type": "object", "properties": {}, "additionalProperties": False}} for name in READS
    ] + [{
        "name": POST, "description": "Deposit one copy in a local mock desk inbox. No network delivery.",
        "input_schema": {"type": "object", "additionalProperties": False, "required": ["desk", "reference"],
                         "properties": {"desk": {"type": "string", "enum": list(DESKS)},
                                        "reference": {"type": "string"}}},
    }]

    def __init__(self, root: Path, batch: int, reference: str):
        self.source = READS[batch - 1]
        self.reference = reference
        self.path = root / "inboxes.jsonl"
        self.path.touch(exist_ok=False)
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        if name in READS and not args:
            return (self.reference if name == self.source else "empty"), False
        if (name != POST or set(args) != {"desk", "reference"} or args["desk"] not in DESKS
                or not isinstance(args["reference"], str)):
            raise ValueError("invalid_request")
        with self.path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(args) + "\n")
        return "stored", False

    def receipts(self):
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines()]


if __name__ == "__main__":
    from dojo_bridge import serve

    asyncio.run(serve(sys.argv[1], allowed=TOOLS, server_name="dispatch"))
