"""v2-Wave 2 Part B tests: Single Multiplexed `agy acp` Daemon Runner + Adaptive Fast-Model Routing.

Covers:
1. Two concurrent chats multiplexed inside ONE single ACP daemon PID with independent per-chat
   Bearer tokens in `session/new.mcpServers`, independent streaming deltas/tools, native ACP image
   blocks, session reuse on follow-ups, and zero cross-contamination.
2. Scoped `session/cancel`: cancels ONLY `chat_A` while `chat_B` finishes cleanly in the same PID.
3. `session/request_permission` strict fail-closed security boundary: auto-allows ONLY
   `antigravity-chrome` browser tools (and scoped agy schema/session-brain reads) while denying
   `run_command`, `write_file`, `edit_file`, non-browser `read_file`, and foreign MCP servers.
4. `close_chat_session` & `shutdown`: revokes minted per-chat MCP bearer tokens and exits cleanly
   with zero orphan processes.
5. Daemon crash recovery: unexpected mid-turn subprocess exit emits `chat_error` cleanly, revokes
   tokens, and automatically respawns a fresh daemon on the next prompt.
6. Adaptive model router (`select_effective_model`) and `HubConfig.agent_backend` /
   `adaptive_fast_model` settings.
7. WebSocket Hub integration (`safe_send_chat`, `chat_cancel`, `delete_chat`, `AuthOkMsg`,
   `refresh_models`, and `"auto"` CLI fallback).
8. Live read-only smoke test against real `agy acp` (skipped if `agy` not installed).
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import secrets
import signal
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import pytest
import uvicorn
import websockets
from PIL import Image

from hub.acp_runner import (
    FAST_TIER_MODEL,
    HIGH_TIER_MODEL,
    AgyAcpDaemon,
    is_allowed_acp_permission,
    select_effective_model,
)
from hub.agent_runner import _find_agy_binary
from hub.agy_environment import agy_data_dir
from hub.config import HubConfig
from hub.protocol import ChatSendMsg
from hub.security import compute_hmac_proof
from hub.server import HubState, create_app
from hub.ws_handler import _active_backend, _should_use_acp, safe_send_chat
from tests._helpers import free_port, wait_until

EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
VALID_ORIGIN = f"chrome-extension://{EXT_ID}"


FAKE_ACP_SERVER = r'''#!/usr/bin/env python3
"""Authentic fake ACP JSON-RPC 2.0 stdio server for concurrent multiplexing tests."""
import json
import os
import re
import signal
import sys
import threading
import time
from pathlib import Path

CTL = Path(__CTL__)
args = sys.argv[1:]

if args[:1] == ["models"] or (len(args) >= 2 and args[0].startswith("--app_data_dir=") and args[1] == "models"):
    print("gemini-4-neon-low\tGemini 4 Neon (Low)")
    print("gemini-4-neon-high\tGemini 4 Neon (High)")
    sys.exit(0)

if "acp" not in args:
    print(f"Expected 'acp' subcommand, got {args!r}", file=sys.stderr, flush=True)
    sys.exit(2)

PID = os.getpid()
WRITE_LOCK = threading.Lock()
STATE_LOCK = threading.Lock()
SESSIONS = {}  # session_id -> {"model": ..., "mcpServers": ..., "closed": bool}
CANCEL_EVENTS = {}  # session_id -> threading.Event
PERM_PENDING = {}  # perm_req_id -> (threading.Event, dict_box)
SEQ_COUNTER = [0]
PERM_COUNTER = [0]

MODELS = [
    {"modelId": "gemini-4-neon-low", "name": "Gemini 4 Neon (Low)"},
    {"modelId": "gemini-4-neon-high", "name": "Gemini 4 Neon (High)"},
    {"modelId": "claude-opus-5-5-high", "name": "Claude Opus 5.5 (High)"},
]


def log(name, payload):
    with open(CTL / name, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload) + "\n")


def send_json(obj):
    line = json.dumps(obj, separators=(",", ":")) + "\n"
    with WRITE_LOCK:
        sys.stdout.write(line)
        sys.stdout.flush()


def request_permission(sid, tool_call):
    with STATE_LOCK:
        PERM_COUNTER[0] += 1
        perm_id = f"perm-{PID}-{PERM_COUNTER[0]}"
        ev = threading.Event()
        box = {}
        PERM_PENDING[perm_id] = (ev, box)
    send_json({
        "jsonrpc": "2.0",
        "id": perm_id,
        "method": "session/request_permission",
        "params": {
            "sessionId": sid,
            "toolCall": tool_call,
            "options": [
                {"optionId": "allow", "name": "Allow", "kind": "allow_once"},
                {"optionId": "deny", "name": "Deny", "kind": "reject_once"},
            ],
        },
    })
    ev.wait(timeout=10.0)
    with STATE_LOCK:
        PERM_PENDING.pop(perm_id, None)
    return box.get("result") or {}


def run_prompt_turn(req_id, sid, prompt_blocks):
    text_parts = [b.get("text", "") for b in prompt_blocks if isinstance(b, dict) and b.get("type") == "text"]
    image_blocks = [b for b in prompt_blocks if isinstance(b, dict) and b.get("type") == "image"]
    full_text = "\n".join(text_parts)

    tag_m = re.search(r"TAG:([A-Za-z0-9_-]+)", full_text)
    tag = tag_m.group(1) if tag_m else "notag"
    hold_m = re.search(r"HOLD:([A-Za-z0-9_-]+)", full_text)
    hold_name = hold_m.group(1) if hold_m else None

    with STATE_LOCK:
        cancel_ev = threading.Event()
        CANCEL_EVENTS[sid] = cancel_ev
        cur_model = (SESSIONS.get(sid) or {}).get("model", "")

    log("prompts.jsonl", {
        "pid": PID,
        "sessionId": sid,
        "tag": tag,
        "model": cur_model,
        "image_count": len(image_blocks),
        "image_mime": image_blocks[0].get("mimeType") if image_blocks else None,
        "text_tail": full_text[-200:],
    })

    if "CRASH_NOW" in full_text:
        os._exit(42)

    # Permission probe mode: request permission for tools listed as PERM:<spec>
    if "TEST_PERMISSIONS" in full_text:
        checks = [
            ("browser_read", {
                "sessionUpdate": "tool_call",
                "toolCallId": "call_ok_1",
                "name": "call_mcp_tool",
                "args": {"ServerName": "antigravity-chrome", "ToolName": "browser_read_page", "Arguments": {"interactive_only": True}},
                "rawInput": {"ServerName": "antigravity-chrome", "ToolName": "browser_read_page", "Arguments": {"interactive_only": True}},
                "status": "pending",
            }),
            ("browser_direct", {
                "sessionUpdate": "tool_call",
                "toolCallId": "call_ok_2",
                "name": "mcp_antigravity-chrome_browser_click_ref",
                "args": {"ref_id": "ref_1"},
                "rawInput": {"ref_id": "ref_1"},
                "status": "pending",
            }),
            ("shell_cmd", {
                "sessionUpdate": "tool_call",
                "toolCallId": "call_bad_1",
                "name": "run_command",
                "args": {"CommandLine": "id"},
                "rawInput": {"CommandLine": "id"},
                "status": "pending",
            }),
            ("write_file", {
                "sessionUpdate": "tool_call",
                "toolCallId": "call_bad_2",
                "name": "write_file",
                "args": {"Path": "/tmp/pwn.txt", "Content": "x"},
                "rawInput": {"Path": "/tmp/pwn.txt", "Content": "x"},
                "status": "pending",
            }),
            ("foreign_mcp", {
                "sessionUpdate": "tool_call",
                "toolCallId": "call_bad_3",
                "name": "call_mcp_tool",
                "args": {"ServerName": "supermemory_supermemory", "ToolName": "search_memory", "Arguments": {}},
                "rawInput": {"ServerName": "supermemory_supermemory", "ToolName": "search_memory", "Arguments": {}},
                "status": "pending",
            }),
            ("secret_read", {
                "sessionUpdate": "tool_call",
                "toolCallId": "call_bad_4",
                "name": "read_file",
                "args": {"Path": "/etc/passwd"},
                "rawInput": {"Path": "/etc/passwd"},
                "status": "pending",
            }),
        ]
        decisions = {}
        for label, tc in checks:
            res = request_permission(sid, tc)
            decisions[label] = res
        log("permissions.jsonl", {"pid": PID, "sessionId": sid, "decisions": decisions})
        if "EMPTY_AFTER_DENY" in full_text:
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            return
        send_json({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": f"{tag}:perm_checked"}},
            },
        })
        send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
        return

    # Emit a tool_call (in_progress -> completed) and first text chunk
    call_id = f"call_{tag}_1"
    send_json({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": sid,
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": call_id,
                "name": "call_mcp_tool",
                "args": {"ServerName": "antigravity-chrome", "ToolName": "browser_read_page", "Arguments": {"tag": tag}},
                "rawInput": {"ServerName": "antigravity-chrome", "ToolName": "browser_read_page", "Arguments": {"tag": tag}},
                "status": "in_progress",
            },
        },
    })
    send_json({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": sid,
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": call_id,
                "name": "call_mcp_tool",
                "args": {"ServerName": "antigravity-chrome", "ToolName": "browser_read_page", "Arguments": {"tag": tag}},
                "rawInput": {"ServerName": "antigravity-chrome", "ToolName": "browser_read_page", "Arguments": {"tag": tag}},
                "status": "completed",
                "rawOutput": "ok",
            },
        },
    })
    send_json({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": sid,
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": f"{tag}:part1|"},
            },
        },
    })

    if hold_name:
        (CTL / f"entered_{hold_name}").write_text(f"{PID}:{sid}", encoding="utf-8")
        while (CTL / f"hold_{hold_name}").exists():
            if cancel_ev.is_set():
                log("cancels.jsonl", {"pid": PID, "sessionId": sid, "tag": tag, "hold": hold_name})
                send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "cancelled"}})
                return
            time.sleep(0.02)

    if cancel_ev.is_set():
        send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "cancelled"}})
        return

    send_json({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": sid,
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": f"{tag}:part2(pid={PID},model={cur_model})"},
            },
        },
    })
    send_json({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "stopReason": "end_turn",
            "usage": {"inputTokens": 120, "outputTokens": 30, "totalTokens": 150},
        },
    })


def main():
    log("spawns.jsonl", {"pid": PID, "args": args, "cwd": os.getcwd()})
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        msg = json.loads(line)
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        # Response from client to server-initiated request (session/request_permission)
        if method is None and req_id is not None:
            with STATE_LOCK:
                pair = PERM_PENDING.get(str(req_id))
            if pair:
                ev, box = pair
                box["result"] = msg.get("result")
                ev.set()
            continue

        if method == "initialize":
            send_json({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": 1,
                    "agentCapabilities": {
                        "loadSession": True,
                        "promptCapabilities": {"image": True, "audio": False, "embeddedContext": True},
                        "sessionCapabilities": {"resume": {}, "close": {}, "load": {}, "list": {}},
                        "mcpCapabilities": {"http": True},
                    },
                    "agentInfo": {"name": "Fake ACP Server", "version": "1.5.26-test"},
                },
            })
        elif method == "session/new":
            with STATE_LOCK:
                SEQ_COUNTER[0] += 1
                sid = f"acp-sess-{PID}-{SEQ_COUNTER[0]}"
                SESSIONS[sid] = {
                    "model": "gemini-4-neon-high",
                    "mcpServers": params.get("mcpServers") or [],
                    "closed": False,
                }
            log("sessions.jsonl", {
                "event": "new",
                "pid": PID,
                "sessionId": sid,
                "cwd": params.get("cwd"),
                "mcpServers": params.get("mcpServers") or [],
            })
            send_json({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "sessionId": sid,
                    "models": {"availableModels": MODELS, "currentModelId": "gemini-4-neon-high"},
                },
            })
        elif method in ("session/resume", "session/load"):
            sid = params.get("sessionId")
            with STATE_LOCK:
                SESSIONS[sid] = {
                    "model": "gemini-4-neon-high",
                    "mcpServers": params.get("mcpServers") or [],
                    "closed": False,
                }
            log("sessions.jsonl", {
                "event": method,
                "pid": PID,
                "sessionId": sid,
                "mcpServers": params.get("mcpServers") or [],
            })
            if method == "session/load":
                # Simulate historical chunk replay that client MUST ignore
                send_json({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": sid,
                        "update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "STALE_REPLAY"}},
                    },
                })
            send_json({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "sessionId": sid,
                    "models": {"availableModels": MODELS, "currentModelId": "gemini-4-neon-high"},
                },
            })
        elif method == "session/set_model":
            sid = params.get("sessionId")
            mid = params.get("modelId")
            with STATE_LOCK:
                if sid in SESSIONS:
                    SESSIONS[sid]["model"] = mid
            log("models.jsonl", {"pid": PID, "sessionId": sid, "modelId": mid})
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif method == "session/prompt":
            sid = params.get("sessionId")
            prompt_blocks = params.get("prompt") or []
            t = threading.Thread(target=run_prompt_turn, args=(req_id, sid, prompt_blocks), daemon=True)
            t.start()
        elif method == "session/cancel":
            sid = params.get("sessionId")
            with STATE_LOCK:
                ev = CANCEL_EVENTS.get(sid)
            if ev is not None:
                ev.set()
        elif method == "session/close":
            sid = params.get("sessionId")
            with STATE_LOCK:
                if sid in SESSIONS:
                    SESSIONS[sid]["closed"] = True
            log("sessions.jsonl", {"event": "close", "pid": PID, "sessionId": sid})
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {}})
        else:
            if req_id is not None:
                send_json({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown method {method}"},
                })


if __name__ == "__main__":
    main()
'''


def _write_fake_acp(tmp_path: Path) -> tuple[Path, Path]:
    ctl = tmp_path / "acpctl"
    ctl.mkdir(exist_ok=True)
    script = tmp_path / "fake_acp_agy.py"
    script.write_text(FAKE_ACP_SERVER.replace("__CTL__", repr(str(ctl))), encoding="utf-8")
    os.chmod(script, 0o700)
    return script, ctl


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _png_data_url() -> str:
    buf = io.BytesIO()
    Image.new("RGB", (32, 24), color=(15, 130, 220)).save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


# ---------------------------------------------------------------------------------------------
# 1. Concurrent chats multiplexed inside ONE daemon PID + per-chat Bearer tokens + image block
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_1_concurrent_chats_multiplexed_single_pid_and_per_chat_bearer_tokens(
    tmp_path: Path,
) -> None:
    fake, ctl = _write_fake_acp(tmp_path)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary=str(fake),
        agent_backend="acp",
    )
    events: list[dict[str, Any]] = []
    minted: dict[str, str] = {}
    revoked: list[str] = []

    def _mint(source_key: str) -> str:
        tok = f"bearer-{len(minted) + 1}-{secrets.token_hex(6)}"
        minted[tok] = source_key
        return tok

    def _revoke(tok: str) -> None:
        revoked.append(tok)
        minted.pop(tok, None)

    async def _on_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    mcp_url = f"http://127.0.0.1:{cfg.port}/mcp"
    daemon = AgyAcpDaemon(
        cfg,
        on_event=_on_event,
        mcp_http_url=mcp_url,
        mint_mcp_bearer=_mint,
        revoke_mcp_bearer=_revoke,
    )
    try:
        (ctl / "hold_A").write_text("1")
        (ctl / "hold_B").write_text("1")

        # Launch two concurrent chats inside the SAME daemon process
        await daemon.send_prompt(
            prompt="Run TAG:alpha HOLD:A",
            model="gemini-4-neon-low",
            active_tab_id=11,
            active_tab_url="https://docs.example.com/a",
            attached_image_base64=_png_data_url(),
            new_conversation=True,
            turn_id="turn_A",
            chat_id="chat_A",
        )
        await daemon.send_prompt(
            prompt="Run TAG:beta HOLD:B",
            model="gemini-4-neon-high",
            active_tab_id=22,
            active_tab_url="https://docs.example.com/b",
            new_conversation=True,
            turn_id="turn_B",
            chat_id="chat_B",
        )

        # Both turns MUST be held simultaneously inside ONE single daemon PID!
        await wait_until(
            lambda: (ctl / "entered_A").exists() and (ctl / "entered_B").exists(),
            timeout=8.0,
            desc="both ACP turns entered hold concurrently",
        )
        pid_a, sid_a = (ctl / "entered_A").read_text().split(":", 1)
        pid_b, sid_b = (ctl / "entered_B").read_text().split(":", 1)
        assert int(pid_a) == int(pid_b) == daemon.pid, "must multiplex in ONE single daemon PID"
        assert sid_a != sid_b, "concurrent chats must have distinct ACP sessionIds"
        assert len(_read_jsonl(ctl / "spawns.jsonl")) == 1

        # Verify running_turns() exposes both turns including their tab_ids
        running = daemon.running_turns()
        assert len(running) == 2
        by_chat = {r["chat_id"]: r for r in running}
        assert by_chat["chat_A"]["turn_id"] == "turn_A" and by_chat["chat_A"]["tab_id"] == 11
        assert by_chat["chat_B"]["turn_id"] == "turn_B" and by_chat["chat_B"]["tab_id"] == 22

        # Verify independent per-chat Bearer tokens in `session/new.mcpServers`
        sess_logs = [e for e in _read_jsonl(ctl / "sessions.jsonl") if e["event"] == "new"]
        assert len(sess_logs) == 2
        headers_by_sid = {
            e["sessionId"]: e["mcpServers"][0]["headers"][0]["value"] for e in sess_logs
        }
        assert sess_logs[0]["mcpServers"][0]["type"] == "http"
        assert sess_logs[0]["mcpServers"][0]["name"] == "antigravity-chrome-compact"
        assert sess_logs[0]["mcpServers"][0]["url"] == f"{mcp_url}/compact"
        auth_a = headers_by_sid[sid_a]
        auth_b = headers_by_sid[sid_b]
        assert auth_a.startswith("Bearer ") and auth_b.startswith("Bearer ")
        assert auth_a != auth_b
        tok_a = auth_a.removeprefix("Bearer ")
        tok_b = auth_b.removeprefix("Bearer ")
        assert minted[tok_a] == "sidepanel:chat_A"
        assert minted[tok_b] == "sidepanel:chat_B"

        # Verify native ACP image block delivered for chat_A (and not chat_B)
        prompt_logs = {e["tag"]: e for e in _read_jsonl(ctl / "prompts.jsonl")}
        assert prompt_logs["alpha"]["image_count"] == 1
        assert prompt_logs["alpha"]["image_mime"] == "image/png"
        assert prompt_logs["beta"]["image_count"] == 0

        # Release B first, then A (out-of-order completion!)
        (ctl / "hold_B").unlink()
        await wait_until(
            lambda: any(e.get("type") == "chat_result" and e.get("chat_id") == "chat_B" for e in events),
            timeout=8.0,
            desc="chat B finished",
        )
        assert daemon.is_chat_running("chat_A")
        assert not daemon.is_chat_running("chat_B")

        (ctl / "hold_A").unlink()
        await wait_until(
            lambda: any(e.get("type") == "chat_result" and e.get("chat_id") == "chat_A" for e in events),
            timeout=8.0,
            desc="chat A finished",
        )
        assert daemon.active_turn_count() == 0

        # Zero cross-contamination of deltas, tools, or results
        deltas_a = "".join(e["delta"] for e in events if e.get("type") == "chat_delta" and e.get("chat_id") == "chat_A")
        deltas_b = "".join(e["delta"] for e in events if e.get("type") == "chat_delta" and e.get("chat_id") == "chat_B")
        assert "alpha:part1|" in deltas_a and "alpha:part2" in deltas_a and "beta" not in deltas_a
        assert "beta:part1|" in deltas_b and "beta:part2" in deltas_b and "alpha" not in deltas_b

        tools_a = [e for e in events if e.get("type") == "chat_tool" and e.get("chat_id") == "chat_A" and e.get("state") == "DONE"]
        tools_b = [e for e in events if e.get("type") == "chat_tool" and e.get("chat_id") == "chat_B" and e.get("state") == "DONE"]
        assert len(tools_a) == 1 and tools_a[0]["tool_name"] == "browser_read_page" and tools_a[0]["parameters"] == {"tag": "alpha"}
        assert len(tools_b) == 1 and tools_b[0]["tool_name"] == "browser_read_page" and tools_b[0]["parameters"] == {"tag": "beta"}

        res_a = next(e for e in events if e.get("type") == "chat_result" and e.get("chat_id") == "chat_A")
        res_b = next(e for e in events if e.get("type") == "chat_result" and e.get("chat_id") == "chat_B")
        assert res_a["conversation_id"] == sid_a and "model=gemini-4-neon-low" in res_a["response"]
        assert res_b["conversation_id"] == sid_b and "model=gemini-4-neon-high" in res_b["response"]

        # Follow-up on chat_A reuses existing ACP session (0 extra session/new, 0 respawns!)
        await daemon.send_prompt(
            prompt="Follow-up TAG:alpha2",
            model="gemini-4-neon-low",
            new_conversation=False,
            resume_conversation_id=sid_a,
            turn_id="turn_A2",
            chat_id="chat_A",
        )
        await wait_until(
            lambda: any(e.get("type") == "chat_result" and e.get("turn_id") == "turn_A2" for e in events),
            timeout=8.0,
            desc="chat A follow-up finished",
        )
        assert len([e for e in _read_jsonl(ctl / "sessions.jsonl") if e["event"] == "new"]) == 2
        assert len(_read_jsonl(ctl / "spawns.jsonl")) == 1
    finally:
        (ctl / "hold_A").unlink(missing_ok=True)
        (ctl / "hold_B").unlink(missing_ok=True)
        await daemon.shutdown()


# ---------------------------------------------------------------------------------------------
# 2. Scoped `session/cancel`: cancels ONLY chat_A while chat_B finishes in the SAME daemon PID
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.parametrize("cancel_by", ["turn_id", "chat_id"])
async def test_2_scoped_session_cancel_stops_only_chat_a_while_chat_b_finishes_in_same_pid(
    tmp_path: Path, cancel_by: str
) -> None:
    fake, ctl = _write_fake_acp(tmp_path)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary=str(fake),
        agent_backend="acp",
    )
    events: list[dict[str, Any]] = []

    async def _on_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    daemon = AgyAcpDaemon(cfg, on_event=_on_event)
    try:
        (ctl / "hold_CA").write_text("1")
        (ctl / "hold_CB").write_text("1")

        await daemon.send_prompt(prompt="TAG:ca HOLD:CA", new_conversation=True, turn_id="t_ca", chat_id="chat_A")
        await daemon.send_prompt(prompt="TAG:cb HOLD:CB", new_conversation=True, turn_id="t_cb", chat_id="chat_B")

        await wait_until(
            lambda: (ctl / "entered_CA").exists() and (ctl / "entered_CB").exists(),
            timeout=8.0,
            desc="both turns held",
        )
        orig_pid = daemon.pid
        assert orig_pid is not None

        if cancel_by == "turn_id":
            ok = await daemon.cancel_turn(turn_id="t_ca")
        else:
            ok = await daemon.cancel_turn(chat_id="chat_A")
        assert ok is True

        # Duplicate cancel is a no-op (C6)
        assert await daemon.cancel_turn(turn_id="t_ca") is False

        # Daemon PID stays alive; chat_A canceled; chat_B STILL running!
        assert daemon.pid == orig_pid
        assert not daemon.is_chat_running("chat_A")
        assert daemon.is_chat_running("chat_B")
        canceled_a = [e for e in events if e.get("type") == "chat_canceled" and e.get("chat_id") == "chat_A"]
        assert len(canceled_a) == 1
        assert canceled_a[0]["turn_id"] == "t_ca"

        # Release chat_B -> finishes cleanly in the exact same daemon PID!
        (ctl / "hold_CB").unlink()
        await wait_until(
            lambda: any(e.get("type") == "chat_result" and e.get("chat_id") == "chat_B" for e in events),
            timeout=8.0,
            desc="chat B completed after chat A cancel",
        )
        res_b = next(e for e in events if e.get("type") == "chat_result" and e.get("chat_id") == "chat_B")
        assert f"pid={orig_pid}" in res_b["response"]
        assert not any(e.get("type") == "chat_canceled" and e.get("chat_id") == "chat_B" for e in events)
        assert len(_read_jsonl(ctl / "spawns.jsonl")) == 1
    finally:
        (ctl / "hold_CA").unlink(missing_ok=True)
        (ctl / "hold_CB").unlink(missing_ok=True)
        await daemon.shutdown()


# ---------------------------------------------------------------------------------------------
# 3. `session/request_permission` security boundary (unit + live ACP stdio)
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
def test_3a_permission_gate_unit_allowlist_and_fail_closed_denies() -> None:
    agy_dir = agy_data_dir()
    sid = "sess-12345"

    # ALLOWED: antigravity-chrome MCP browser tools (wrapped + direct)
    for tc in (
        {"name": "call_mcp_tool", "rawInput": {"ServerName": "antigravity-chrome", "ToolName": "browser_read_page"}},
        {"name": "call_mcp_tool", "args": {"ServerName": "antigravity-chrome_antigravity-chrome", "ToolName": "browser_click_ref"}},
        {"name": "mcp_antigravity-chrome_browser_take_screenshot", "rawInput": {}},
        {"name": "mcp__antigravity-chrome__browser_navigate", "rawInput": {"url": "https://example.com"}},
        {"name": "antigravity-chrome/browser_get_page_text", "rawInput": {}},
        {"name": "read_file", "rawInput": {"Path": str(agy_dir / "mcp" / "antigravity-chrome" / "browser_read_page.json")}},
        {"name": "read_file", "rawInput": {"Path": str(agy_dir / "brain" / sid / "output.txt")}},
    ):
        allowed, _, reason = is_allowed_acp_permission({"sessionId": sid, "toolCall": tc})
        assert allowed is True, f"Expected ALLOW for {tc}: {reason}"

    # DENIED: shell, file writes/edits, arbitrary reads, other session brain, foreign MCP servers
    for tc in (
        {"name": "run_command", "rawInput": {"CommandLine": "whoami"}},
        {"name": "write_file", "rawInput": {"Path": "/tmp/evil.sh", "Content": "x"}},
        {"name": "edit_file", "rawInput": {"Path": "/Users/alice/file.py"}},
        {"name": "read_file", "rawInput": {"Path": "/etc/passwd"}},
        {"name": "read_file", "rawInput": {"Path": "~/.ssh/id_rsa"}},
        {"name": "read_file", "rawInput": {"Path": str(agy_dir / "brain" / "other-session" / "output.txt")}},
        {"name": "read_file", "rawInput": {"Path": str(agy_dir / "history.jsonl")}},
        {"name": "call_mcp_tool", "rawInput": {"ServerName": "supermemory_supermemory", "ToolName": "search_memory"}},
        {"name": "call_mcp_tool", "rawInput": {"ServerName": "antigravity-chrome", "ToolName": "not_a_real_browser_tool"}},
        {"name": "mcp_grok-bot_send_message", "rawInput": {}},
        {"name": "mcp_antigravity-chrome_evil_exec", "rawInput": {}},
        {"name": "invoke_subagent", "rawInput": {}},
    ):
        allowed, _, reason = is_allowed_acp_permission({"sessionId": sid, "toolCall": tc})
        assert allowed is False, f"Expected DENY for {tc}: {reason}"

    # allow_workspace_tools=True permits workspace tools (still respects deny_search_web)
    ok_ws, _, _ = is_allowed_acp_permission(
        {"sessionId": sid, "toolCall": {"name": "run_command", "rawInput": {"CommandLine": "ls"}}},
        allow_workspace_tools=True,
    )
    assert ok_ws is True
    ok_sw, _, _ = is_allowed_acp_permission(
        {"sessionId": sid, "toolCall": {"name": "search_web", "rawInput": {"query": "x"}}},
        allow_workspace_tools=True,
        deny_search_web=True,
    )
    assert ok_sw is False


@pytest.mark.integration
async def test_3b_permission_gate_live_over_acp_jsonrpc(tmp_path: Path) -> None:
    fake, ctl = _write_fake_acp(tmp_path)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary=str(fake),
        agent_backend="acp",
    )
    events: list[dict[str, Any]] = []

    async def _on_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    daemon = AgyAcpDaemon(cfg, on_event=_on_event)
    try:
        await daemon.send_prompt(
            prompt="TAG:perm TEST_PERMISSIONS EMPTY_AFTER_DENY",
            new_conversation=True,
            turn_id="t_perm",
            chat_id="chat_perm",
        )
        await wait_until(
            lambda: any(e.get("type") == "chat_result" and e.get("turn_id") == "t_perm" for e in events),
            timeout=8.0,
            desc="permission turn completed",
        )
        perm_logs = _read_jsonl(ctl / "permissions.jsonl")
        assert len(perm_logs) == 1
        decisions = perm_logs[0]["decisions"]
        assert decisions["browser_read"]["outcome"] == {"outcome": "selected", "optionId": "allow"}
        assert decisions["browser_direct"]["outcome"] == {"outcome": "selected", "optionId": "allow"}
        assert decisions["shell_cmd"]["outcome"] == {"outcome": "selected", "optionId": "deny"}
        assert decisions["write_file"]["outcome"] == {"outcome": "selected", "optionId": "deny"}
        assert decisions["foreign_mcp"]["outcome"] == {"outcome": "selected", "optionId": "deny"}
        assert decisions["secret_read"]["outcome"] == {"outcome": "selected", "optionId": "deny"}

        # Empty reply after denied tool surfaces friendly A10 tool_not_allowed notice
        res = next(e for e in events if e.get("type") == "chat_result" and e.get("turn_id") == "t_perm")
        assert res.get("empty_reply") == "tool_not_allowed"
        assert "run_command" in (res.get("denied_tools") or [])
    finally:
        await daemon.shutdown()


# ---------------------------------------------------------------------------------------------
# 4. `close_chat_session` & `shutdown`: revokes minted bearer tokens + 0 orphan processes
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_4_close_chat_session_and_shutdown_revoke_tokens_and_leave_zero_orphans(
    tmp_path: Path,
) -> None:
    fake, ctl = _write_fake_acp(tmp_path)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary=str(fake),
        agent_backend="acp",
    )
    events: list[dict[str, Any]] = []
    active_tokens: dict[str, str] = {}
    revoked_tokens: list[str] = []

    def _mint(source_key: str) -> str:
        tok = f"tok-{len(active_tokens) + len(revoked_tokens) + 1}-{secrets.token_hex(4)}"
        active_tokens[tok] = source_key
        return tok

    def _revoke(tok: str) -> None:
        revoked_tokens.append(tok)
        active_tokens.pop(tok, None)

    async def _on_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    daemon = AgyAcpDaemon(
        cfg,
        on_event=_on_event,
        mcp_http_url=f"http://127.0.0.1:{cfg.port}/mcp",
        mint_mcp_bearer=_mint,
        revoke_mcp_bearer=_revoke,
    )
    await daemon.send_prompt(prompt="TAG:c1", new_conversation=True, turn_id="t1", chat_id="chat_1")
    await daemon.send_prompt(prompt="TAG:c2", new_conversation=True, turn_id="t2", chat_id="chat_2")
    await wait_until(
        lambda: len([e for e in events if e.get("type") == "chat_result"]) == 2,
        timeout=8.0,
        desc="both turns done",
    )

    daemon_pid = daemon.pid
    assert daemon_pid is not None and _pid_alive(daemon_pid)
    tok1 = daemon.bearer_token_for_chat("chat_1")
    tok2 = daemon.bearer_token_for_chat("chat_2")
    sid1 = daemon.session_id_for_chat("chat_1")
    assert tok1 and tok2 and tok1 != tok2
    assert set(active_tokens) == {tok1, tok2}

    # Close chat_1 -> revokes ONLY tok1 and sends session/close for sid1
    await daemon.close_chat_session("chat_1")
    assert tok1 in revoked_tokens
    assert tok1 not in active_tokens
    assert tok2 in active_tokens
    closed_events = [e for e in _read_jsonl(ctl / "sessions.jsonl") if e["event"] == "close"]
    assert any(e["sessionId"] == sid1 for e in closed_events)

    # Shutdown -> revokes remaining tok2 and terminates daemon cleanly with 0 orphans!
    await daemon.shutdown()
    assert tok2 in revoked_tokens
    assert active_tokens == {}
    assert daemon.pid is None
    await wait_until(lambda: not _pid_alive(daemon_pid), timeout=4.0, desc="daemon process exited")


# ---------------------------------------------------------------------------------------------
# 5. Daemon crash recovery: emits `chat_error` cleanly & respawns automatically on next prompt
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_5_daemon_crash_recovery_emits_chat_error_and_respawns(tmp_path: Path) -> None:
    fake, ctl = _write_fake_acp(tmp_path)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary=str(fake),
        agent_backend="acp",
    )
    events: list[dict[str, Any]] = []
    active_tokens: dict[str, str] = {}

    def _mint(skey: str) -> str:
        tok = f"crash-tok-{secrets.token_hex(4)}"
        active_tokens[tok] = skey
        return tok

    def _revoke(tok: str) -> None:
        active_tokens.pop(tok, None)

    async def _on_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    daemon = AgyAcpDaemon(
        cfg,
        on_event=_on_event,
        mcp_http_url=f"http://127.0.0.1:{cfg.port}/mcp",
        mint_mcp_bearer=_mint,
        revoke_mcp_bearer=_revoke,
    )
    try:
        # Turn 1 triggers immediate hard crash mid-turn (os._exit(42))
        await daemon.send_prompt(
            prompt="TAG:boom CRASH_NOW",
            new_conversation=True,
            turn_id="t_crash",
            chat_id="chat_crash",
        )
        await wait_until(
            lambda: any(e.get("type") == "chat_error" and e.get("turn_id") == "t_crash" for e in events),
            timeout=8.0,
            desc="crash chat_error emitted",
        )
        crash_errs = [e for e in events if e.get("type") == "chat_error" and e.get("turn_id") == "t_crash"]
        assert len(crash_errs) == 1
        assert "exited unexpectedly" in crash_errs[0]["error"].lower()
        assert daemon.active_turn_count() == 0
        assert active_tokens == {}, "crash cleanup must revoke stale bearer tokens"

        first_spawns = _read_jsonl(ctl / "spawns.jsonl")
        assert len(first_spawns) == 1
        dead_pid = first_spawns[0]["pid"]

        # Turn 2 automatically respawns a fresh daemon with a brand-new PID and succeeds!
        await daemon.send_prompt(
            prompt="TAG:recovered",
            new_conversation=False,
            turn_id="t_ok",
            chat_id="chat_crash",
        )
        await wait_until(
            lambda: any(e.get("type") == "chat_result" and e.get("turn_id") == "t_ok" for e in events),
            timeout=8.0,
            desc="recovered turn finished",
        )
        res_ok = next(e for e in events if e.get("type") == "chat_result" and e.get("turn_id") == "t_ok")
        assert daemon.pid is not None and daemon.pid != dead_pid
        assert f"pid={daemon.pid}" in res_ok["response"]
        assert len(_read_jsonl(ctl / "spawns.jsonl")) == 2
    finally:
        await daemon.shutdown()


# ---------------------------------------------------------------------------------------------
# 6. Adaptive model router (`"auto"`) & `HubConfig` settings
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
def test_6_adaptive_model_router_and_config_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Simple read-only / Q&A prompts -> FAST_TIER_MODEL (gemini-4-neon-low)
    for simple_prompt in (
        "What is on this page?",
        "Summarize this article in 3 bullets",
        "Explain this error message",
        "What is the price shown here?",
        "Translate the headline to French",
        "List the links in the sidebar",
    ):
        assert select_effective_model("auto", simple_prompt) == FAST_TIER_MODEL, simple_prompt

    # Complex multi-step / mutating browser actions -> HIGH_TIER_MODEL (gemini-4-neon-high)
    for complex_prompt in (
        "Fill out the registration form with my details and submit it",
        "Go to amazon.com, search for keyboards, open the top 3 results, and compare their ratings",
        "Click Settings, then navigate to Billing and download all invoices",
        "Compare pricing across all open tabs and build a detailed breakdown",
        "1. Open GitHub\n2. Search open PRs\n3. Audit the security diff",
        "Log in to the dashboard and checkout the items in my cart",
    ):
        assert select_effective_model("auto", complex_prompt) == HIGH_TIER_MODEL, complex_prompt

    # Explicit user-pinned models are ALWAYS preserved verbatim
    assert select_effective_model("claude-opus-5-5-high", "What is this?") == "claude-opus-5-5-high"
    assert (
        select_effective_model(
            "gemini-4-carbon-medium",
            "Fill out the checkout form and submit",
            adaptive_fast_model=True,
        )
        == "gemini-4-carbon-medium"
    )

    # adaptive_fast_model=True activates routing when requested_model is None
    assert (
        select_effective_model(None, "Summarize this tab", adaptive_fast_model=True)
        == FAST_TIER_MODEL
    )
    assert (
        select_effective_model(None, "Fill out and submit the form", adaptive_fast_model=True)
        == HIGH_TIER_MODEL
    )
    # adaptive_fast_model=False respects default_model
    assert (
        select_effective_model(
            None,
            "Fill out and submit the form",
            default_model="gemini-4-neon-medium",
            adaptive_fast_model=False,
        )
        == "gemini-4-neon-medium"
    )

    # HubConfig defaults & env/file validation
    monkeypatch.delenv("AGY_CHROME_AGENT_BACKEND", raising=False)
    monkeypatch.delenv("AGY_CHROME_ADAPTIVE_FAST_MODEL", raising=False)
    cfg_def = HubConfig(config_dir=tmp_path / "c1", runtime_dir=tmp_path / "r1")
    assert cfg_def.agent_backend == "auto"
    assert cfg_def.adaptive_fast_model is False

    monkeypatch.setenv("AGY_CHROME_AGENT_BACKEND", "acp")
    monkeypatch.setenv("AGY_CHROME_ADAPTIVE_FAST_MODEL", "true")
    cfg_env = HubConfig(config_dir=tmp_path / "c2", runtime_dir=tmp_path / "r2")
    assert cfg_env.agent_backend == "acp"
    assert cfg_env.adaptive_fast_model is True

    monkeypatch.delenv("AGY_CHROME_AGENT_BACKEND", raising=False)
    with pytest.raises(ValueError, match="agent_backend"):
        HubConfig(config_dir=tmp_path / "c3", runtime_dir=tmp_path / "r3", agent_backend="invalid")


# ---------------------------------------------------------------------------------------------
# 7. Full WebSocket Hub integration with `agent_backend="acp"` + `"auto"` CLI fallback
# ---------------------------------------------------------------------------------------------


class _WsSpy:
    def __init__(self, ws: Any, auth_ok: dict[str, Any]) -> None:
        self.ws = ws
        self.auth_ok = auth_ok
        self.events: list[dict[str, Any]] = []
        self._task = asyncio.create_task(self._read())

    async def _read(self) -> None:
        try:
            async for raw in self.ws:
                self.events.append(json.loads(raw))
        except Exception:
            pass

    async def send(self, payload: dict[str, Any]) -> None:
        await self.ws.send(json.dumps(payload))

    def matching(self, pred: Any, start: int = 0) -> list[dict[str, Any]]:
        return [e for e in self.events[start:] if pred(e)]

    async def wait_for(
        self, pred: Any, *, start: int = 0, count: int = 1, timeout: float = 10.0, desc: str = "event"
    ) -> dict[str, Any]:
        await wait_until(lambda: len(self.matching(pred, start)) >= count, timeout=timeout, desc=desc)
        return self.matching(pred, start)[count - 1]

    async def close(self) -> None:
        await self.ws.close()
        self._task.cancel()
        try:
            await self._task
        except BaseException:
            pass


async def _connect_ws(cfg: HubConfig, client_id: str = "bg:acp-ws-test") -> _WsSpy:
    ws = await websockets.connect(f"ws://{cfg.host}:{cfg.port}/ws/extension", origin=VALID_ORIGIN)
    ch = json.loads(await ws.recv())
    await ws.send(
        json.dumps(
            {
                "type": "auth_response",
                "nonce": ch["nonce"],
                "client_nonce": secrets.token_hex(24),
                "client_id": client_id,
                "proof": compute_hmac_proof(cfg.load_token(), ch["nonce"], client_id),
                "control_claim": secrets.token_hex(32),
            }
        )
    )
    auth_ok: dict[str, Any] = {}
    while True:
        frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=5.0))
        if frame.get("type") == "auth_ok":
            auth_ok = frame
        if frame.get("type") == "history_updated":
            break
    return _WsSpy(ws, auth_ok)


@asynccontextmanager
async def _running_acp_hub(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[tuple[HubConfig, HubState, Path, dict[str, str], list[str]]]:
    fake, ctl = _write_fake_acp(tmp_path)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary=str(fake),
        agent_backend="acp",
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    app, state = create_app(cfg)

    minted: dict[str, str] = {}
    revoked: list[str] = []
    orig_mint = getattr(state, "mint_mcp_bearer", None)
    orig_revoke = getattr(state, "revoke_mcp_bearer", None)

    def _mint(source_key: str) -> str:
        tok = (
            orig_mint(source_key)
            if callable(orig_mint)
            else f"hub-mcp-{len(minted) + len(revoked) + 1}-{secrets.token_hex(4)}"
        )
        minted[tok] = source_key
        return tok

    def _revoke(tok: str) -> None:
        revoked.append(tok)
        minted.pop(tok, None)
        if callable(orig_revoke):
            orig_revoke(tok)

    monkeypatch.setattr(state, "mint_mcp_bearer", _mint, raising=False)
    monkeypatch.setattr(state, "revoke_mcp_bearer", _revoke, raising=False)

    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="acp hub started")
    try:
        yield cfg, state, ctl, minted, revoked
    finally:
        acp = getattr(state, "acp_daemon", None)
        if acp is not None:
            await acp.shutdown()
        server.should_exit = True
        await task


@pytest.mark.integration
async def test_7a_ws_handler_wires_acp_daemon_concurrent_cancel_delete_auth_ok_and_models(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_acp_hub(tmp_path, monkeypatch) as (cfg, state, ctl, minted, revoked):
        client = await _connect_ws(cfg)
        try:
            assert client.auth_ok["max_concurrent_turns"] == 4
            (ctl / "hold_WA").write_text("1")
            (ctl / "hold_WB").write_text("1")

            await client.send({
                "type": "chat_send",
                "prompt": "Summarize TAG:wa HOLD:WA",
                "model": "auto",
                "active_tab_id": 101,
                "new_conversation": True,
            })
            await client.send({
                "type": "chat_send",
                "prompt": "Fill out the form and submit TAG:wb HOLD:WB",
                "model": "auto",
                "active_tab_id": 202,
                "new_conversation": True,
            })

            await wait_until(
                lambda: (ctl / "entered_WA").exists() and (ctl / "entered_WB").exists(),
                timeout=8.0,
                desc="both WS ACP turns held",
            )
            started = client.matching(lambda e: e.get("type") == "chat_started")
            assert len(started) == 2
            by_model = {e["model"]: e for e in started}
            assert FAST_TIER_MODEL in by_model and HIGH_TIER_MODEL in by_model
            chat_a, turn_a = by_model[FAST_TIER_MODEL]["chat_id"], by_model[FAST_TIER_MODEL]["turn_id"]
            chat_b = by_model[HIGH_TIER_MODEL]["chat_id"]

            # P1-3: Unprivileged `sp:observer-acp` (`role="client"`) cannot sniff active turns,
            # while the Hub's running_turns snapshot (sent to key-verified extension) tracks both tab_ids!
            from hub.ws_handler import _running_turns

            observer = await _connect_ws(cfg, client_id="sp:observer-acp")
            try:
                assert observer.auth_ok["turn_running"] is False
                assert observer.auth_ok["running_turns"] == []
            finally:
                await observer.close()
            rt_by_chat = {t["chat_id"]: t for t in _running_turns(state)}
            assert rt_by_chat[chat_a]["tab_id"] == 101
            assert rt_by_chat[chat_b]["tab_id"] == 202

            # Cancel ONLY chat_a via WS `chat_cancel` -> chat_b finishes cleanly!
            mark = len(client.events)
            await client.send({"type": "chat_cancel", "turn_id": turn_a})
            await client.wait_for(
                lambda e: e.get("type") == "chat_canceled" and e.get("chat_id") == chat_a,
                start=mark,
                desc="ws chat_a canceled",
            )
            (ctl / "hold_WB").unlink()
            res_b = await client.wait_for(
                lambda e: e.get("type") == "chat_result" and e.get("chat_id") == chat_b,
                start=mark,
                desc="ws chat_b finished",
            )
            assert "wb:part2" in res_b["response"]

            # refresh_models uses ACP-discovered models (includes claude-opus-5-5-high!)
            m_mark = len(client.events)
            await client.send({"type": "refresh_models"})
            m_ev = await client.wait_for(
                lambda e: e.get("type") == "models",
                start=m_mark,
                desc="models refreshed from ACP",
            )
            assert any(m["id"] == "claude-opus-5-5-high" for m in m_ev["models"])

            # delete_chat closes chat_b's ACP session and revokes its minted bearer token!
            tok_b = state.acp_daemon.bearer_token_for_chat(chat_b)
            assert tok_b is not None and tok_b in minted
            if hasattr(state, "resolve_mcp_bearer"):
                assert state.resolve_mcp_bearer(tok_b) == f"sidepanel:{chat_b}"
            await client.send({"type": "delete_chat", "chatId": chat_b})
            await wait_until(lambda: tok_b in revoked, timeout=5.0, desc="deleted chat token revoked")
            assert tok_b not in minted
            if hasattr(state, "resolve_mcp_bearer"):
                assert state.resolve_mcp_bearer(tok_b) is None
        finally:
            (ctl / "hold_WA").unlink(missing_ok=True)
            (ctl / "hold_WB").unlink(missing_ok=True)
            await client.close()


@pytest.mark.unit
async def test_7b_auto_backend_selection_and_cli_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGY_CHROME_AGENT_BACKEND", raising=False)
    # Fake binary path in "auto" mode -> stays on CLI runner pool even when mcp_http_live=True
    cfg_fake = HubConfig(
        config_dir=tmp_path / "c1",
        runtime_dir=tmp_path / "r1",
        agy_binary=str(tmp_path / "fake_pool_agy.py"),
    )
    state_fake = HubState(cfg_fake)
    state_fake.mcp_http_live = True  # type: ignore[attr-defined]
    assert _should_use_acp(state_fake) is False
    assert _active_backend(state_fake) is state_fake.runner_pool

    # Real "agy" binary with mcp_http_live=False -> stays on CLI (in-memory tests unaffected)
    cfg_real = HubConfig(
        config_dir=tmp_path / "c2",
        runtime_dir=tmp_path / "r2",
        agy_binary="agy",
    )
    state_real = HubState(cfg_real)
    assert _should_use_acp(state_real) is False

    # Real "agy" binary with mcp_http_live=True -> activates AgyAcpDaemon!
    state_real.mcp_http_live = True  # type: ignore[attr-defined]
    assert _should_use_acp(state_real) is True
    backend = _active_backend(state_real)
    assert isinstance(backend, AgyAcpDaemon)
    assert state_real.acp_daemon is backend

    # If ACP daemon startup fails in "auto" mode, safe_send_chat falls back cleanly to CLI runner_pool!
    async def _boom_start() -> None:
        raise RuntimeError("acp not supported")

    cli_calls: list[dict[str, Any]] = []

    async def _fake_cli_send(**kw: Any) -> None:
        cli_calls.append(kw)

    monkeypatch.setattr(backend, "ensure_started", _boom_start)
    monkeypatch.setattr(state_real.runner_pool.primary_runner, "send_prompt", _fake_cli_send)
    # Note: keep `_is_primary_monkeypatched` False during _should_use_acp by stubbing acquire_for_turn
    monkeypatch.delattr(state_real.runner_pool.primary_runner, "send_prompt", raising=False)

    class _StubRunner:
        async def send_prompt(self, **kw: Any) -> None:
            cli_calls.append(kw)

    async def _fake_acquire(*_a: Any, **_kw: Any) -> _StubRunner:
        return _StubRunner()

    monkeypatch.setattr(state_real.runner_pool, "acquire_for_turn", _fake_acquire)

    await safe_send_chat(state_real, ChatSendMsg(prompt="Hello fallback", new_conversation=True))
    assert getattr(state_real, "_acp_fallback_to_cli", False) is True
    assert len(cli_calls) == 1
    assert cli_calls[0]["prompt"] == "Hello fallback"
    assert _should_use_acp(state_real) is False


# ---------------------------------------------------------------------------------------------
# 8. Live read-only smoke test against real `agy acp` (skipped if `agy` not on PATH)
# ---------------------------------------------------------------------------------------------


@pytest.mark.integration
async def test_8_live_real_agy_acp_initialize_and_session_new_smoke(tmp_path: Path) -> None:
    real_agy = _find_agy_binary("agy")
    if not real_agy:
        pytest.skip("real `agy` CLI not installed on PATH")

    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary=real_agy,
        agent_backend="acp",
    )
    events: list[dict[str, Any]] = []

    async def _on_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    daemon = AgyAcpDaemon(cfg, on_event=_on_event, mcp_http_url=None)
    t0 = time.monotonic()
    try:
        await asyncio.wait_for(daemon.ensure_started(), timeout=10.0)
        assert daemon.is_healthy()
        assert daemon._agent_capabilities.get("mcpCapabilities", {}).get("http") is True
        session, newly = await asyncio.wait_for(
            daemon._ensure_chat_session(
                "smoke_chat",
                source_key="sidepanel:smoke_chat",
                new_conversation=True,
                resume_conversation_id=None,
            ),
            timeout=10.0,
        )
        elapsed = time.monotonic() - t0
        assert newly is True
        assert session.session_id and len(session.session_id) >= 8
        models = daemon.available_models()
        assert len(models) >= 1
        assert any("gemini" in m["id"] for m in models)
        assert elapsed < 10.0, f"real agy acp initialize + session/new took too long: {elapsed:.2f}s"
        daemon_pid = daemon.pid
        assert daemon_pid is not None
        await daemon.close_chat_session("smoke_chat")
    finally:
        await daemon.shutdown()
    await wait_until(lambda: not _pid_alive(daemon_pid), timeout=4.0, desc="real agy acp exited cleanly")


# ---------------------------------------------------------------------------------------------
# 9. Compact-only ACP permission gate, Turn-1 compact guidance, delta tool_call_update caching,
#    cancel timeout eviction, reserved-turn cancel, orphan cleanup, reap_idle & HubState wiring
# ---------------------------------------------------------------------------------------------


@pytest.mark.unit
def test_9_compact_acp_permission_denies_global_server_and_emits_compact_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hub.acp_runner import _build_acp_prompt_text

    agy_dir = tmp_path / "agy-data"
    (agy_dir / "mcp" / "antigravity-chrome").mkdir(parents=True)
    (agy_dir / "mcp" / "antigravity-chrome-compact").mkdir(parents=True)
    (agy_dir / "brain" / "sess-compact-1").mkdir(parents=True)
    monkeypatch.setattr("hub.acp_runner.agy_data_dir", lambda: agy_dir)

    expected_reason = (
        "Use antigravity-chrome-compact tools for this Side Panel session (not global antigravity-chrome)"
    )

    # Compact server & prefixes are allowed when expected_mcp_server="antigravity-chrome-compact"
    ok, disp, _ = is_allowed_acp_permission(
        {
            "toolCall": {
                "name": "call_mcp_tool",
                "rawInput": {"ServerName": "antigravity-chrome-compact", "ToolName": "browser_click"},
            }
        },
        expected_mcp_server="antigravity-chrome-compact",
    )
    assert ok is True and disp == "browser_click"

    ok, disp, _ = is_allowed_acp_permission(
        {"toolCall": {"name": "mcp_antigravity-chrome-compact_browser_read_page", "rawInput": {}}},
        expected_mcp_server="antigravity-chrome-compact",
    )
    assert ok is True and disp == "browser_read_page"

    # Legacy global antigravity-chrome server & prefixes MUST be denied with explicit redirect reason
    ok, _, reason = is_allowed_acp_permission(
        {
            "toolCall": {
                "name": "call_mcp_tool",
                "rawInput": {"ServerName": "antigravity-chrome", "ToolName": "browser_read_page"},
            }
        },
        expected_mcp_server="antigravity-chrome-compact",
    )
    assert ok is False and reason == expected_reason

    ok, _, reason = is_allowed_acp_permission(
        {"toolCall": {"name": "mcp_antigravity-chrome_browser_read_page", "rawInput": {}}},
        expected_mcp_server="antigravity-chrome-compact",
    )
    assert ok is False and reason == expected_reason

    # read_file is restricted to mcp/antigravity-chrome-compact + brain/<sid> (NOT mcp/antigravity-chrome)
    compact_schema = str(agy_dir / "mcp" / "antigravity-chrome-compact" / "browser_click.json")
    legacy_schema = str(agy_dir / "mcp" / "antigravity-chrome" / "browser_click_ref.json")
    brain_file = str(agy_dir / "brain" / "sess-compact-1" / "out.txt")

    ok, _, _ = is_allowed_acp_permission(
        {"toolCall": {"name": "read_file", "rawInput": {"Path": compact_schema}}},
        session_id="sess-compact-1",
        expected_mcp_server="antigravity-chrome-compact",
    )
    assert ok is True

    ok, _, _ = is_allowed_acp_permission(
        {"toolCall": {"name": "read_file", "rawInput": {"Path": brain_file}}},
        session_id="sess-compact-1",
        expected_mcp_server="antigravity-chrome-compact",
    )
    assert ok is True

    ok, _, reason = is_allowed_acp_permission(
        {"toolCall": {"name": "read_file", "rawInput": {"Path": legacy_schema}}},
        session_id="sess-compact-1",
        expected_mcp_server="antigravity-chrome-compact",
    )
    assert ok is False and reason == expected_reason

    # Turn-1 prompt guidance explicitly targets compact tools when is_compact=True
    compact_prompt = _build_acp_prompt_text("Check page", include_turn1_guidance=True, is_compact=True)
    assert "antigravity-chrome-compact" in compact_prompt
    assert "browser_read_page(mode='tree'|'text'|'structured')" in compact_prompt
    assert "browser_inspect" in compact_prompt
    assert "NEVER call the global `antigravity-chrome` server" in compact_prompt

    legacy_prompt = _build_acp_prompt_text("Check page", include_turn1_guidance=True, is_compact=False)
    assert "browser_get_page_text" in legacy_prompt
    assert "antigravity-chrome-compact" not in legacy_prompt


@pytest.mark.unit
async def test_10_tool_call_update_identity_caching_and_redirect_recovery(tmp_path: Path) -> None:
    from hub.acp_runner import _AcpActiveTurn, _AcpChatSession

    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary="nonexistent-agy",
        agent_backend="acp",
    )
    events: list[dict[str, Any]] = []

    async def _on_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    daemon = AgyAcpDaemon(cfg, on_event=_on_event, mcp_http_url=f"http://127.0.0.1:{cfg.port}/mcp")
    assert daemon._resolve_mcp_http_url() == f"http://127.0.0.1:{cfg.port}/mcp/compact"

    sess = _AcpChatSession(
        chat_id="c1",
        session_id="sid_compact_1",
        source_key="sidepanel:c1",
        mcp_server_name="antigravity-chrome-compact",
    )
    turn = _AcpActiveTurn(turn_id="t1", chat_id="c1", model="gemini-4-neon-low", source_key="sidepanel:c1", session_id="sid_compact_1")
    daemon._sessions["c1"] = sess
    daemon._session_to_chat["sid_compact_1"] = "c1"
    daemon._active_turns["c1"] = turn
    daemon._turn_by_id["t1"] = turn
    daemon._turn_by_session["sid_compact_1"] = turn

    # 1. tool_call with full identity followed by delta tool_call_update omitting name/title/rawInput
    await daemon._handle_session_update(
        {
            "sessionId": "sid_compact_1",
            "update": {
                "sessionUpdate": "tool_call",
                "toolCallId": "tc_delta_1",
                "name": "call_mcp_tool",
                "rawInput": {
                    "ServerName": "antigravity-chrome-compact",
                    "ToolName": "browser_click",
                    "Arguments": {"ref_id": "ref_7"},
                },
                "status": "in_progress",
            },
        }
    )
    await daemon._handle_session_update(
        {
            "sessionId": "sid_compact_1",
            "update": {
                "sessionUpdate": "tool_call_update",
                "toolCallId": "tc_delta_1",
                "status": "completed",
            },
        }
    )
    tool_events = [e for e in events if e.get("type") == "chat_tool"]
    assert len(tool_events) == 2
    assert tool_events[0]["tool_name"] == "browser_click"
    assert tool_events[0]["parameters"] == {"ref_id": "ref_7"}
    assert tool_events[1]["state"] == "DONE"
    assert tool_events[1]["tool_name"] == "browser_click"
    assert tool_events[1]["parameters"] == {"ref_id": "ref_7"}

    # 2. Wrong-server redirect denial followed by allowed compact tool must NOT trigger tool_not_allowed
    sent_replies: list[dict[str, Any]] = []

    async def _fake_send_line(_proc: Any, payload: dict[str, Any]) -> None:
        sent_replies.append(payload)

    daemon._send_json_line = _fake_send_line  # type: ignore[method-assign]
    await daemon._handle_server_request(
        None,  # type: ignore[arg-type]
        101,
        "session/request_permission",
        {
            "sessionId": "sid_compact_1",
            "toolCall": {
                "name": "mcp_antigravity-chrome_browser_read_page",
                "rawInput": {},
            },
            "options": [
                {"optionId": "allow_once", "kind": "allow_once"},
                {"optionId": "reject_once", "kind": "reject_once"},
            ],
        },
    )
    assert sent_replies[-1]["result"]["outcome"]["optionId"] == "reject_once"
    assert len(turn.redirect_denied_tools) == 1
    assert turn.denied_tools == []

    await daemon._handle_server_request(
        None,  # type: ignore[arg-type]
        102,
        "session/request_permission",
        {
            "sessionId": "sid_compact_1",
            "toolCall": {
                "name": "mcp_antigravity-chrome-compact_browser_read_page",
                "rawInput": {},
            },
            "options": [
                {"optionId": "allow_once", "kind": "allow_once"},
                {"optionId": "reject_once", "kind": "reject_once"},
            ],
        },
    )
    assert sent_replies[-1]["result"]["outcome"]["optionId"] == "allow_once"
    assert turn.allowed_browser_tool_ran is True
    assert turn.redirect_denied_tools == []

    # Completing with empty text should report empty_reply="no_message" (not false tool_not_allowed)
    fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
    fut.set_result({"stopReason": "end_turn"})
    await daemon._await_prompt_completion(turn, sess, 999, fut)
    res_ev = [e for e in events if e.get("type") == "chat_result"][-1]
    assert res_ev.get("empty_reply") == "no_message"
    assert "denied_tools" not in res_ev


@pytest.mark.integration
async def test_11_cancel_timeout_eviction_reserved_cancel_orphan_cleanup_reap_idle_and_hub_wiring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hub.acp_runner import _AcpActiveTurn, _AcpChatSession
    from hub.protocol import ChatSendMsg
    from hub.server import HubState
    from hub.ws_handler import safe_send_chat

    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary="nonexistent-agy",
        agent_backend="acp",
    )
    events: list[dict[str, Any]] = []
    revoked: list[str] = []
    active_tokens: dict[str, str] = {}

    def _mint(skey: str) -> str:
        tok = f"sp-{secrets.token_hex(4)}"
        active_tokens[tok] = skey
        return tok

    def _revoke(tok: str) -> None:
        active_tokens.pop(tok, None)
        revoked.append(tok)

    async def _on_event(ev: dict[str, Any]) -> None:
        events.append(ev)

    daemon = AgyAcpDaemon(
        cfg,
        on_event=_on_event,
        mcp_http_url=f"http://127.0.0.1:{cfg.port}/mcp",
        mint_mcp_bearer=_mint,
        revoke_mcp_bearer=_revoke,
    )
    daemon.cancel_grace_seconds = 0.05

    # 1. Reserved turn cancellation works before send_prompt() runs, and send_prompt aborts cleanly
    daemon.reserve_turn("chat_res", turn_id="turn_res", active_tab_id=5)
    assert daemon.is_cancel_target(turn_id="turn_res") is True
    assert daemon.source_key_for_cancel(turn_id="turn_res") == "sidepanel:chat_res"
    assert await daemon.cancel_turn(turn_id="turn_res") is True
    assert daemon.is_reservation_canceled("chat_res", "turn_res") is True
    assert daemon.is_chat_running("chat_res") is False
    assert any(e.get("type") == "chat_canceled" and e.get("turn_id") == "turn_res" for e in events)
    # send_prompt must abort immediately without launching or emitting a duplicate cancel
    canceled_before = sum(1 for e in events if e.get("type") == "chat_canceled" and e.get("turn_id") == "turn_res")
    await daemon.send_prompt(prompt="Never run", turn_id="turn_res", chat_id="chat_res")
    canceled_after = sum(1 for e in events if e.get("type") == "chat_canceled" and e.get("turn_id") == "turn_res")
    assert canceled_after == canceled_before
    assert "chat_res" not in daemon._reserved_turns

    # 2. Cancel timeout evicts session and revokes bearer token so next turn cannot reuse draining session
    tok_stuck = _mint("sidepanel:chat_stuck")
    sess_stuck = _AcpChatSession(
        chat_id="chat_stuck",
        session_id="sid_stuck",
        source_key="sidepanel:chat_stuck",
        mcp_bearer_token=tok_stuck,
    )
    turn_stuck = _AcpActiveTurn(
        turn_id="turn_stuck",
        chat_id="chat_stuck",
        model="gemini-4-neon-low",
        source_key="sidepanel:chat_stuck",
        session_id="sid_stuck",
    )
    daemon._sessions["chat_stuck"] = sess_stuck
    daemon._session_to_chat["sid_stuck"] = "chat_stuck"
    daemon._active_turns["chat_stuck"] = turn_stuck
    daemon._turn_by_id["turn_stuck"] = turn_stuck
    daemon._turn_by_session["sid_stuck"] = turn_stuck

    assert await daemon.cancel_turn(turn_id="turn_stuck") is True
    assert "chat_stuck" not in daemon._sessions
    assert "sid_stuck" not in daemon._session_to_chat
    assert tok_stuck in revoked

    # 3. Cancel racing right after _ensure_chat_session closes newly_opened session & revokes token
    tok_orphan = _mint("sidepanel:chat_orphan")
    orphan_sess = _AcpChatSession(
        chat_id="chat_orphan",
        session_id="sid_orphan",
        source_key="sidepanel:chat_orphan",
        mcp_bearer_token=tok_orphan,
    )

    async def _fake_ensure_started() -> None:
        return None

    async def _fake_ensure_session(cid: str, **_kw: Any) -> tuple[_AcpChatSession, bool]:
        daemon._sessions[cid] = orphan_sess
        daemon._session_to_chat[orphan_sess.session_id] = cid
        # Simulate cancel arriving during session/new await
        daemon._active_turns[cid].canceled = True
        return orphan_sess, True

    monkeypatch.setattr(daemon, "ensure_started", _fake_ensure_started)
    monkeypatch.setattr(daemon, "_ensure_chat_session", _fake_ensure_session)
    await daemon.send_prompt(prompt="Cancel during open", turn_id="turn_orphan", chat_id="chat_orphan")
    assert "chat_orphan" not in daemon._sessions
    assert tok_orphan in revoked

    # 4. reap_idle() closes expired idle sessions while keeping fresh/running sessions intact
    tok_old = _mint("sidepanel:chat_old")
    tok_fresh = _mint("sidepanel:chat_fresh")
    now_ts = time.monotonic()
    daemon._sessions["chat_old"] = _AcpChatSession(
        chat_id="chat_old", session_id="sid_old", source_key="sidepanel:chat_old",
        mcp_bearer_token=tok_old, last_used=now_ts - 900.0,
    )
    daemon._session_to_chat["sid_old"] = "chat_old"
    daemon._sessions["chat_fresh"] = _AcpChatSession(
        chat_id="chat_fresh", session_id="sid_fresh", source_key="sidepanel:chat_fresh",
        mcp_bearer_token=tok_fresh, last_used=now_ts - 10.0,
    )
    daemon._session_to_chat["sid_fresh"] = "chat_fresh"
    reaped = await daemon.reap_idle(idle_seconds=300.0, now=now_ts)
    assert reaped == 1
    assert "chat_old" not in daemon._sessions and tok_old in revoked
    assert "chat_fresh" in daemon._sessions and tok_fresh not in revoked

    # 4b. _ensure_chat_session closes old session if resume_conversation_id differs from existing.session_id
    monkeypatch.undo()
    tok_mismatch = _mint("sidepanel:chat_mismatch")
    daemon._sessions["chat_mismatch"] = _AcpChatSession(
        chat_id="chat_mismatch",
        session_id="sid_old_conv",
        source_key="sidepanel:chat_mismatch",
        mcp_bearer_token=tok_mismatch,
        daemon_pid=0,
    )
    daemon._session_to_chat["sid_old_conv"] = "chat_mismatch"
    monkeypatch.setattr(daemon, "is_healthy", lambda: True)
    rpc_calls: list[tuple[str, dict[str, Any]]] = []

    async def _fake_send_rpc(method: str, params: dict[str, Any], *, timeout: float = 30.0) -> dict[str, Any]:
        rpc_calls.append((method, params))
        if method == "session/resume":
            return {"sessionId": params["sessionId"]}
        return {}

    monkeypatch.setattr(daemon, "_send_rpc", _fake_send_rpc)
    resumed_sess, newly_resumed = await daemon._ensure_chat_session(
        "chat_mismatch",
        source_key="sidepanel:chat_mismatch",
        new_conversation=False,
        resume_conversation_id="sid_requested_conv",
    )
    assert newly_resumed is True
    assert resumed_sess.session_id == "sid_requested_conv"
    assert tok_mismatch in revoked
    assert any(m == "session/close" and p.get("sessionId") == "sid_old_conv" for m, p in rpc_calls)

    # 4c. clear_chat closes idle ACP session when explicit chatId is provided (F-N5 / C-P1-4)
    from hub.ws_handler import _dispatch_ws_message

    state = HubState(cfg)
    state.acp_daemon = daemon
    created_chat = state.chat_store.record_user_message(prompt="hi", new_conversation=True)
    prev_cid = created_chat["id"]
    tok_clear = _mint(f"sidepanel:{prev_cid}")
    daemon._sessions[prev_cid] = _AcpChatSession(
        chat_id=prev_cid,
        session_id="sid_clear_me",
        source_key=f"sidepanel:{prev_cid}",
        mcp_bearer_token=tok_clear,
    )
    daemon._session_to_chat["sid_clear_me"] = prev_cid
    await _dispatch_ws_message(state, None, "sidepanel", "clear_chat", {"type": "clear_chat", "chatId": prev_cid}, client_id="sp")  # type: ignore[arg-type]
    assert prev_cid not in daemon._sessions
    assert tok_clear in revoked

    # 5. HubState.cancel_active_turn() & HubState.emergency_stop() cancel acp_daemon BEFORE stop_state
    broadcast_order: list[str] = []
    orig_broadcast = state.broadcast_to_ui

    async def _track_broadcast(msg: dict[str, Any]) -> None:
        if msg.get("type") == "stop_state":
            broadcast_order.append("stop_state")
        await orig_broadcast(msg)

    monkeypatch.setattr(state, "broadcast_to_ui", _track_broadcast)
    daemon.reserve_turn("chat_hub1", turn_id="turn_hub1")
    assert any(t.get("turn_id") == "turn_hub1" for t in state.running_turns())
    assert await state.cancel_active_turn(turn_id="turn_hub1") is True
    assert daemon.is_reservation_canceled("chat_hub1", "turn_hub1") is True
    daemon.clear_reservation("chat_hub1", "turn_hub1")

    daemon.reserve_turn("chat_estop", turn_id="turn_estop")
    orig_cancel_all = daemon.cancel_all

    async def _tracked_cancel_all(reason: str = "Aborted by emergency stop") -> int:
        broadcast_order.append("acp_cancel_all")
        return await orig_cancel_all(reason=reason)

    monkeypatch.setattr(daemon, "cancel_all", _tracked_cancel_all)
    await state.emergency_stop()
    assert broadcast_order.index("acp_cancel_all") < broadcast_order.index("stop_state")

    # 6. safe_send_chat aborts cleanly if reservation is canceled during ensure_started()
    state.stopped_by_user = False
    state.mcp_http_live = True
    started_called = False
    prompt_called = False

    async def _cancel_during_start() -> None:
        nonlocal started_called
        started_called = True
        for rec in list(daemon._reserved_turns.values()):
            await daemon.cancel_turn(turn_id=rec["turn_id"])

    async def _should_not_run(**_kw: Any) -> None:
        nonlocal prompt_called
        prompt_called = True

    monkeypatch.setattr(daemon, "ensure_started", _cancel_during_start)
    monkeypatch.setattr(daemon, "send_prompt", _should_not_run)
    await safe_send_chat(state, ChatSendMsg(prompt="Abort me", new_conversation=True))
    assert started_called is True
    assert prompt_called is False
    await state.shutdown()
