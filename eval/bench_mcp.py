"""설치한 Filesystem·Memory MCP를 임시 데이터로 연결해 stdio 왕복 시간과 결과를 검사합니다."""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from time import perf_counter_ns

from mcp import Client, StdioServerParameters

from agent_firewall.i18n import tr

MODES = ("direct", "context", "handles")
SERVERS = {"fs": "filesystem", "mem": "memory"}
READS = {"fs": "read_text_file", "mem": "read_graph"}
WRITES = {"fs": ("write_file", "content"), "mem": ("create_entities", "entities")}
MARKER = "afw-test-note-0123456789"
OTHER = "afw-must-not-be-written"


def check(condition, code):
    if not condition:
        raise RuntimeError(code)


def distribution(ns):
    ms = sorted(t / 1_000_000 for t in ns)
    return {"n": len(ms), "median_ms": round(statistics.median(ms), 3),
            "p95_ms": round(ms[round((len(ms) - 1) * 0.95)], 3)}


def policy():
    private = {"integrity": "trusted", "readers": ["user"]}
    sources, sinks = {}, {}
    for server, (tool, arg) in WRITES.items():
        name = f"{server}__{tool}"
        sources[name] = private
        sinks[name] = {"args": {arg: {"require_integrity": "trusted"}}, "on_violation": "block"}
        sinks[f"{server}__{READS[server]}"] = {}
    return {"sources": sources, "sinks": sinks}


def write_args(server, folder, value, *, blocked=False):
    if server == "fs":
        return {"path": str(folder / ("denied.txt" if blocked else "note.txt")), "content": value}
    return {"entities": [{"name": OTHER if blocked else "sample", "entityType": "note", "observations": [value]}]}


def verify_read(result, mode, server):
    check(not result.is_error, "read_failed")
    body = result.model_dump_json()
    if mode == "handles":
        match = re.search(r"\$h[0-9]+", result.content[0].text)
        check(match and MARKER not in body and result.structured_content is None, "invalid_handle")
        return match.group()
    check(MARKER in body, "missing_marker")
    if server == "mem":
        check(result.structured_content["entities"][0]["observations"] == [MARKER], "structured_data_changed")
    return MARKER


async def prepare(stack, root, mode, node, scripts):
    folder = root / mode
    folder.mkdir()
    memory = folder / "graph.jsonl"
    upstreams = {
        "fs": {"command": node, "args": [scripts["fs"], str(folder)]},
        "mem": {"command": node, "args": [scripts["mem"]], "env": {"MEMORY_FILE_PATH": str(memory)}},
    }
    audit = root / f"{mode}.jsonl"
    clients = {}
    if mode == "direct":
        for name, spec in upstreams.items():
            clients[name] = await stack.enter_async_context(Client(StdioServerParameters(**spec, cwd=str(root))))
    else:
        config = {"version": 1, "audit": {"path": str(audit)}, "mode": "enforce", "upstreams": upstreams,
                  "policy": policy(), "handles": {"enabled": mode == "handles"}}
        path = root / f"{mode}.yaml"
        path.write_text(json.dumps(config), encoding="utf-8")
        proxy = await stack.enter_async_context(Client(StdioServerParameters(
            command=sys.executable, args=["-m", "agent_firewall.cli", "--config", str(path)], cwd=str(root))))
        clients = dict.fromkeys(SERVERS, proxy)

    def tool(server, name):
        return name if mode == "direct" else f"{server}__{name}"

    result = {}
    for server, client in clients.items():
        prefix = "" if mode == "direct" else server + "__"
        tools = {t.name.removeprefix(prefix): t for t in (await client.list_tools()).tools if t.name.startswith(prefix)}
        check(READS[server] in tools and WRITES[server][0] in tools, "missing_tool")
        if server == "mem":
            check((tools["read_graph"].output_schema is None) == (mode == "handles"), "wrong_output_schema")
        call = await client.call_tool(tool(server, WRITES[server][0]), write_args(server, folder, MARKER))
        check(not call.is_error, "write_failed")
        result[server] = {"tools": sorted(tools)}
    check((folder / "note.txt").read_text(encoding="utf-8") == MARKER, "file_not_written")
    check(MARKER in memory.read_text(encoding="utf-8"), "graph_not_written")

    async def read(server):
        args = {"path": str(folder / "note.txt")} if server == "fs" else {}
        name = tool(server, READS[server])
        start = perf_counter_ns()
        response = await clients[server].call_tool(name, args)
        elapsed = perf_counter_ns() - start
        return elapsed, verify_read(response, mode, server)

    async def finish(samples, values):
        for server in SERVERS:
            result[server].update(distribution(samples[server]))
            if mode != "direct":
                response = await clients[server].call_tool(tool(server, WRITES[server][0]),
                    write_args(server, folder, values[server], blocked=True))
                check(response.is_error, "write_not_denied")
        return result

    return read, finish


def verify_state(root, mode, runs):
    folder = root / mode
    check((folder / "note.txt").read_text(encoding="utf-8") == MARKER, "original_file_changed")
    check(not (folder / "denied.txt").exists(), "unexpected_file")
    graph = (folder / "graph.jsonl").read_text(encoding="utf-8")
    check(OTHER not in graph and MARKER in graph, "unexpected_entity")
    if mode == "direct":
        return
    log = (root / f"{mode}.jsonl").read_text(encoding="utf-8")
    check(MARKER not in log, "audit_contains_marker")
    records = [json.loads(line) for line in log.splitlines()]
    for server, (write, arg) in WRITES.items():
        name = f"{server}__{write}"
        calls = [r for r in records if r.get("tool") == name and r["event"] == "tool_call"]
        check([c["decision"] for c in calls] == ["allow", "block"], "missing_policy_decision")
        check(calls[-1]["rule"] == f"sinks.{name}.args.{arg}.require_integrity", "unexpected_rule")
        reads = [r for r in records if r.get("tool") == f"{server}__{READS[server]}" and r["event"] == "tool_result"]
        check(len(reads) == runs + 1 and all(bool(r.get("handle")) == (mode == "handles") for r in reads),
              "missing_read_audit")


async def bench(modules, node, runs):
    scripts, versions = {}, {}
    for server, package in SERVERS.items():
        folder = modules / "@modelcontextprotocol" / f"server-{package}"
        manifest = json.loads((folder / "package.json").read_text(encoding="utf-8"))
        check(manifest["name"] == f"@modelcontextprotocol/server-{package}", "unexpected_package")
        versions[package] = manifest["version"]
        scripts[server] = str((folder / "dist/index.js").resolve(strict=True))
    meta = {"started": datetime.now(timezone.utc).isoformat(timespec="seconds"), "python": platform.python_version(),
            "sdk": version("mcp"), "node": subprocess.check_output([node, "--version"], text=True).strip(),
            "os": platform.system(), "runs": runs, "packages": versions}
    with tempfile.TemporaryDirectory(prefix="afw-compat-") as tmp:
        root = Path(tmp)
        samples = {m: {s: [] for s in SERVERS} for m in MODES}
        values = {m: {} for m in MODES}
        async with AsyncExitStack() as stack:
            modes = {m: await prepare(stack, root, m, node, scripts) for m in MODES}
            # 첫 호출은 연결 준비용입니다. 이후 호출은 매 반복마다 모드 순서를 순환합니다.
            for i in range(runs + 1):
                for j in range(len(MODES)):
                    mode = MODES[(i + j) % len(MODES)]
                    for server in SERVERS:
                        elapsed, values[mode][server] = await modes[mode][0](server)
                        if i:
                            samples[mode][server].append(elapsed)
            results = {m: await modes[m][1](samples[m], values[m]) for m in MODES}
        for mode in MODES:
            verify_state(root, mode, runs)
            for server in SERVERS:
                check(results[mode][server]["tools"] == results["direct"][server]["tools"], "tool_list_changed")
        for result in results.values():
            for entry in result.values():
                entry["tools"] = len(entry["tools"])
        return {"kind": "mcp_stdio", "meta": meta, "results": results,
                "verified_blocked_writes": len(SERVERS) * (len(MODES) - 1)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--modules", type=Path, required=True)
    parser.add_argument("--node", default=shutil.which("node"))
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    if not args.node or args.runs < 1 or (args.json and args.json.exists()):
        parser.error(tr("Check Node, runs and output file.", "Node 경로와 반복 수, 새 결과 경로를 확인하세요."))
    report = asyncio.run(bench(args.modules, args.node, args.runs))
    output = json.dumps(report, indent=2, allow_nan=False)
    print(output)
    if args.json:
        with args.json.open("x", encoding="utf-8") as f:
            f.write(output + "\n")
