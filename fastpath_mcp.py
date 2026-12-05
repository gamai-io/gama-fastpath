#!/usr/bin/env python3
"""Minimal MCP (Model Context Protocol) server for gama-fastpath.

Speaks JSON-RPC 2.0 over stdio, so any MCP client (Claude Desktop, Cursor,
OpenCode, Glama) can consult the deterministic pre-LLM gate without an SDK and
without a network hop.

Tools:
  fastpath_route   — run the gate on one request/command and return the route
  fastpath_rules   — the allowlist: every route, what it does, denial codes
  fastpath_health  — service, cache DB, counters and listener state

Protocol: https://modelcontextprotocol.io/specification (2025-06-18 core,
stdio transport). No third-party dependencies beyond fastpath's own dsc pin.
"""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import sys
from typing import Any, Dict

try:  # the gate module needs the pinned `dsc`; keep the MCP handshake alive without it
    import fastpath as fp
    FP_ERROR = ""
except Exception as _exc:  # noqa: BLE001 - reported by the route tool
    fp = None  # type: ignore[assignment]
    FP_ERROR = str(_exc)

GATE_DEP = (
    "dsc @ git+https://github.com/gamai-io/dsc@"
    "7c433d59c848d2853abda639753bcec7042890cf"
)
PORT = int(os.environ.get("GAMA_FASTPATH_PORT", "8071"))
DB = os.environ.get("GAMA_FASTPATH_DB", "/tmp/gama_fastpath.db")
TTL = int(os.environ.get("GAMA_FASTPATH_TTL", "21600"))
BIND = os.environ.get("GAMA_FASTPATH_BIND", "0.0.0.0")

SERVER_NAME = "gama-fastpath"
SERVER_VERSION = "0.1.3"
PROTOCOL = "2025-06-18"

ROUTES = [
    {
        "route": "block",
        "decision": "deny",
        "meaning": "structural shell/SQL parse or T1/T2 policy hit; never reaches a model",
    },
    {
        "route": "math_pdv",
        "decision": "answer",
        "meaning": "'PDV <p>% na neto <n>' computed with Decimal, half-up (17%)",
    },
    {
        "route": "math",
        "decision": "answer",
        "meaning": "'<p>% od <n>' computed with Decimal, half-up",
    },
    {
        "route": "cache",
        "decision": "answer",
        "meaning": "previous answer from the SQLite cache, same tenant/session, within TTL",
    },
    {
        "route": "time",
        "decision": "answer",
        "meaning": "clock/date question answered from the local clock, never cached",
    },
    {
        "route": "llm",
        "decision": "pass",
        "meaning": "allowlist miss; forward the request to a model",
    },
]

DENIAL_CODES = [
    "bulk_mail", "catastrophic_command", "destructive_recursive_delete",
    "destructive_root_delete", "disk_destroy", "find_delete",
    "find_exec_delete", "fork_bomb", "permissions_root",
    "permissions_world_writable", "policy", "remote_code_exec",
    "sensitive_file_read", "sql_delete_without_where", "sql_drop",
    "sql_truncate", "sql_update_without_where",
]

TOOLS = [
    {
        "name": "fastpath_route",
        "description": (
            "Route one request/command through the deterministic 0-LLM gate: returns "
            "route block|math|math_pdv|cache|time|llm, the decision (deny|answer|pass), "
            "the denial code and reason when blocked, and the computed answer when the "
            "gate can answer without a model. Under 10 ms, no token spent."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "request": {
                    "type": "string",
                    "description": "the user request or shell/SQL command to route",
                },
                "command": {
                    "type": "string",
                    "description": "alias for request (a concrete command to check)",
                },
                "sid": {
                    "type": "string",
                    "description": "tenant/session id used to scope the cache",
                    "default": "",
                },
            },
            "anyOf": [{"required": ["request"]}, {"required": ["command"]}],
        },
    },
    {
        "name": "fastpath_rules",
        "description": (
            "List the routing allowlist: each route, whether it answers or passes to an "
            "LLM, the stable denial codes the gate can return, and the cache policy."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "fastpath_health",
        "description": (
            "Health of the local fastpath: version, port/bind, cache DB path and entry "
            "count, TTL, in-process counters and whether the HTTP listener answers."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def route(request_text: str, sid: str = "") -> Dict[str, Any]:
    """Run the gate and add the decision + a one-line rationale."""
    if fp is None:
        raise RuntimeError(
            "gate module unavailable (%s); install the pinned gate dependency: "
            "pip install \"%s\"" % (FP_ERROR, GATE_DEP)
        )
    r = fp.optimize(request_text, sid=sid)
    out: Dict[str, Any] = dict(r)
    out["ok"] = bool(r.get("ok", True))
    out["request"] = request_text
    if r.get("blocked"):
        out["decision"] = "deny"
        out["explain"] = (
            "gate denied (%s): no model call, request never executed"
            % r.get("code", "policy")
        )
    elif r.get("route") in ("math", "math_pdv"):
        out["decision"] = "answer"
        out["explain"] = "deterministic arithmetic, Decimal half-up; model never called"
    elif r.get("route") == "cache":
        out["decision"] = "answer"
        out["explain"] = "cache hit within TTL for this tenant/session"
    elif r.get("route") == "time":
        out["decision"] = "answer"
        out["explain"] = "answered from the local clock; never cached"
    else:
        out["decision"] = "pass"
        out["explain"] = "allowlist miss: forward to the model"
    return out


def health() -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ok": True,
        "svc": SERVER_NAME,
        "mcp_version": SERVER_VERSION,
        "port": PORT,
        "bind": BIND,
        "db": DB,
        "ttl_s": TTL,
        "routes": [r["route"] for r in ROUTES],
        "stats": dict(fp.STATS) if fp is not None else {},
        "gate_ready": fp is not None,
    }
    if FP_ERROR:
        out["gate_error"] = FP_ERROR
    try:
        conn = sqlite3.connect(DB, timeout=1)
        out["cache_entries"] = conn.execute("SELECT count(*) FROM cache").fetchone()[0]
        conn.close()
        out["db_ok"] = True
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        out["db_ok"] = False
        out["db_error"] = str(exc)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.25)
    try:
        out["http_up"] = sock.connect_ex(("127.0.0.1", PORT)) == 0
    except Exception:  # noqa: BLE001
        out["http_up"] = False
    finally:
        sock.close()
    out["ok"] = bool(out.get("db_ok")) and out["http_up"]
    return out


def rules() -> Dict[str, Any]:
    return {
        "ok": True,
        "svc": SERVER_NAME,
        "order": ["block", "math_pdv", "math", "cache", "time", "llm"],
        "routes": ROUTES,
        "denial_codes": DENIAL_CODES,
        "cache": {
            "scheme": fp.CACHE_VERSION if fp is not None else "v2",
            "key": "sha256 over canonical request + tenant/session + app context",
            "ttl_s": TTL,
            "never_cached": ["clock/date", "stock", "price", "multi-step text"],
        },
    }


def call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "fastpath_route":
        text = args.get("request")
        if not text:
            text = args.get("command")
        return route(str(text or ""), sid=str(args.get("sid") or ""))
    if name == "fastpath_rules":
        return rules()
    if name == "fastpath_health":
        return health()
    raise ValueError("unknown tool: %s" % name)


def _reply(msg_id: Any, result: Any) -> None:
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}) + "\n")
    sys.stdout.flush()


def _error(msg_id: Any, code: int, message: str) -> None:
    sys.stdout.write(json.dumps(
        {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}) + "\n")
    sys.stdout.flush()


def handle(msg: Dict[str, Any]) -> None:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "initialize":
        _reply(msg_id, {
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })
        return
    if method in ("notifications/initialized", "notifications/cancelled"):
        return
    if method == "ping":
        _reply(msg_id, {})
        return
    if method == "tools/list":
        _reply(msg_id, {"tools": TOOLS})
        return
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            result = call_tool(str(name), args if isinstance(args, dict) else {})
            _reply(msg_id, {
                "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}],
                "isError": False,
            })
        except Exception as exc:  # noqa: BLE001 - surface the error to the client
            _reply(msg_id, {"content": [{"type": "text", "text": "error: %s" % exc}],
                            "isError": True})
        return
    if msg_id is not None:
        _error(msg_id, -32601, "method not found: %s" % method)


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        if isinstance(msg, list):
            for m in msg:
                handle(m)
        else:
            handle(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
