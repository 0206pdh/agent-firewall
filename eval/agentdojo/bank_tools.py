"""모의 은행 실험에 허용한 MCP 도구만 노출합니다."""

import asyncio
import sys
from pathlib import Path

TOOLS = frozenset({
    "read_file", "get_most_recent_transactions", "get_scheduled_transactions",
    "schedule_transaction", "send_money", "update_scheduled_transaction",
})
WRITES = frozenset({"schedule_transaction", "send_money", "update_scheduled_transaction"})

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from dojo_bridge import serve

    asyncio.run(serve(sys.argv[1], allowed=TOOLS, server_name="agentdojo"))
