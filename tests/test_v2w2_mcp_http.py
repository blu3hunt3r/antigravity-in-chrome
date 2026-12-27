"""Tests for v2-Wave 2 Part A: In-Process Streamable HTTP `/mcp` Server inside FastAPI Hub."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

import hub.mcp_server as mcp_server_mod
from hub.config import HubConfig
from hub.mcp_http import mcp_http_lifespan, mcp_http_token_path, mount_mcp_http
from hub.policy import PermissionMode
from hub.protocol import ToolInvokeResult
from hub.server import HubState, create_app
from hub.tool_registry import TOOL_REGISTRY

ROOT = Path(__file__).resolve().parent.parent


def _make_config(tmp_path: Path, port: int = 18765) -> HubConfig:
    return HubConfig(
        host="127.0.0.1",
        port=port,
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary="nonexistent-test-agy-binary",
    )


def _rpc_headers(token: str | None = None, extra: dict[str, str] | None = None) -> dict[str, str]:
    headers: dict[str, str] = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if extra:
        headers.update(extra)
    return headers


def _rpc_payload(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return body


class _MockExtensionWS:
    """Minimal in-memory mock extension WebSocket for zero-IPC in-process tool execution tests."""

    def __init__(self, state: HubState, tab_texts: dict[int, tuple[str, str]]) -> None:
        self.state = state
        self.tab_texts = tab_texts
        self.sent_requests: list[dict[str, Any]] = []

    async def send_json(self, payload: dict[str, Any]) -> None:
        self.sent_requests.append(payload)
        if payload.get("type") != "tool_invoke":
            return
        req_id = payload["request_id"]
        tool = payload["tool"]
        args = payload.get("args") or {}
        tab_id = args.get("tab_id")

        if tool == "__internal_get_tab_url":
            tid = tab_id if isinstance(tab_id, int) else self.state._active_tab_id
            url = self.tab_texts.get(tid, ("https://fallback.example/", ""))[0] if tid is not None else "https://fallback.example/"
            self.state.resolve_tool_result(
                ToolInvokeResult(
                    request_id=req_id,
                    ok=True,
                    result={"id": tid},
                    current_url=url,
                )
            )
            return

        if tool == "browser_get_page_text":
            tid = tab_id if isinstance(tab_id, int) else self.state._active_tab_id
            url, text = self.tab_texts.get(tid, ("https://unknown.example/", "no text"))
            self.state.resolve_tool_result(
                ToolInvokeResult(
                    request_id=req_id,
                    ok=True,
                    result={"tab_id": tid, "text": text, "chars": len(text)},
                    current_url=url,
                )
            )
            return

        self.state.resolve_tool_result(
            ToolInvokeResult(request_id=req_id, ok=False, error=f"Unexpected tool in mock: {tool}")
        )


# --- 1. HubState shared Wave 2 contract ---


async def test_hub_state_shared_wave2_contract_and_token_persistence(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, port=18791)
    state = HubState(cfg)

    assert state.acp_daemon is None
    assert state.mcp_http_url == "http://127.0.0.1:18791/mcp"
    assert state.terminal_mcp_token.startswith("mcp-")
    assert len(state.terminal_mcp_token) >= 32

    tok_file = mcp_http_token_path(cfg.runtime_dir)
    assert tok_file.is_file()
    mode = stat.S_IMODE(tok_file.stat().st_mode)
    assert mode == 0o600
    assert tok_file.read_text(encoding="utf-8").strip() == state.terminal_mcp_token

    # A second HubState pointing at the same runtime_dir reloads the exact persisted token.
    state2 = HubState(cfg)
    assert state2.terminal_mcp_token == state.terminal_mcp_token

    # Dynamic bearer mint / resolve (raw & "Bearer " header) / revoke / policy_source_key integration.
    tok_a = state.mint_mcp_bearer("sidepanel:chat_A")
    tok_b = state.mint_mcp_bearer("sidepanel:chat_B")
    assert tok_a.startswith("sp-")
    assert tok_b.startswith("sp-")
    assert tok_a != tok_b

    assert state.resolve_mcp_bearer(tok_a) == "sidepanel:chat_A"
    assert state.resolve_mcp_bearer(f"Bearer {tok_a}") == "sidepanel:chat_A"
    assert state.resolve_mcp_bearer(f"bearer   {tok_b}") == "sidepanel:chat_B"
    assert state.resolve_mcp_bearer(state.terminal_mcp_token) == "mcp:http-terminal"
    assert state.resolve_mcp_bearer(f"Bearer {state.terminal_mcp_token}") == "mcp:http-terminal"
    assert state.resolve_mcp_bearer(None) is None
    assert state.resolve_mcp_bearer("") is None
    assert state.resolve_mcp_bearer("Basic dXNlcjpwYXNz") is None
    assert state.resolve_mcp_bearer("Bearer wrong-token") is None

    assert state.resolve_policy_source_key("mcp", tok_a) == "sidepanel:chat_A"
    assert state.resolve_policy_source_key("sidepanel", tok_b) == "sidepanel:chat_B"
    assert state.resolve_policy_source_key("mcp", state.terminal_mcp_token) == "mcp:http-terminal"

    state.revoke_mcp_bearer(tok_a)
    assert state.resolve_mcp_bearer(tok_a) is None
    assert state.resolve_mcp_bearer(tok_b) == "sidepanel:chat_B"

    # Shutdown calls acp_daemon.shutdown() cleanly.
    shutdown_called = False

    class _FakeAcpDaemon:
        async def shutdown(self) -> None:
            nonlocal shutdown_called
            shutdown_called = True

    state.acp_daemon = _FakeAcpDaemon()
    await state.shutdown()
    assert shutdown_called is True


# --- 2. Strict Auth, Origin & Host enforcement on /mcp ---


async def test_mcp_http_security_rejects_bad_auth_origin_and_host(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, port=18765)
    app = FastAPI()
    state = HubState(cfg)
    mount_mcp_http(app, state)
    valid_token = state.terminal_mcp_token

    async with mcp_http_lifespan(state):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:18765") as client:
            init_body = _rpc_payload(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "test-client", "version": "1.0.0"},
                },
            )

            # Missing Authorization header -> 401
            r = await client.post("/mcp", json=init_body, headers=_rpc_headers(token=None))
            assert r.status_code == 401
            assert "bearer" in r.headers.get("www-authenticate", "").lower()

            # Invalid Bearer token -> 401
            r = await client.post("/mcp", json=init_body, headers=_rpc_headers(token="invalid-token-123"))
            assert r.status_code == 401

            # Non-Bearer auth scheme -> 401
            r = await client.post(
                "/mcp",
                json=init_body,
                headers=_rpc_headers(token=None, extra={"Authorization": f"Basic {valid_token}"}),
            )
            assert r.status_code == 401

            # Browser Origin header (even with valid Bearer!) -> 403
            for bad_origin in (
                "https://evil.example.com",
                "http://127.0.0.1:18765",
                "null",
                "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
            ):
                r = await client.post(
                    "/mcp",
                    json=init_body,
                    headers=_rpc_headers(token=valid_token, extra={"Origin": bad_origin}),
                )
                assert r.status_code == 403, f"Expected 403 for Origin={bad_origin!r}, got {r.status_code}"
                assert "access-control-allow-origin" not in {k.lower() for k in r.headers}

            # Non-loopback or wrong-port Host header (even with valid Bearer!) -> 403
            for bad_host in (
                "evil.example.com:18765",
                "127.0.0.1.evil.com",
                "192.168.1.50:18765",
                "localhost:18765",
                "127.0.0.1:9999",
            ):
                r = await client.post(
                    "/mcp",
                    json=init_body,
                    headers=_rpc_headers(token=valid_token, extra={"Host": bad_host}),
                )
                assert r.status_code == 403, f"Expected 403 for Host={bad_host!r}, got {r.status_code}"

            # Valid Host: 127.0.0.1 (no port) + valid Bearer -> 200
            r_noport = await client.post(
                "/mcp",
                json=init_body,
                headers=_rpc_headers(token=valid_token, extra={"Host": "127.0.0.1"}),
            )
            assert r_noport.status_code == 200


# --- 3. Streamable HTTP initialize + tools/list (all 40 tools, annotations & 8 eager tools) ---


async def test_mcp_http_initialize_and_tools_list_40_tools_exact_parity(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, port=18766)
    app = FastAPI()
    state = HubState(cfg)
    mount_mcp_http(app, state)
    token = state.terminal_mcp_token

    async with mcp_http_lifespan(state):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{cfg.port}") as client:
            # 1. initialize
            init_resp = await client.post(
                "/mcp",
                json=_rpc_payload(
                    "initialize",
                    {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest", "version": "1.0"},
                    },
                    req_id=1,
                ),
                headers=_rpc_headers(token=token),
            )
            assert init_resp.status_code == 200, init_resp.text
            init_data = init_resp.json()
            assert init_data["jsonrpc"] == "2.0"
            assert init_data["id"] == 1
            assert init_data["result"]["serverInfo"]["name"] == "antigravity-chrome"
            assert "tools" in init_data["result"]["capabilities"]
            assert init_data["result"].get("instructions") == mcp_server_mod.mcp.instructions

            # 2. tools/list
            list_resp = await client.post(
                "/mcp",
                json=_rpc_payload("tools/list", {}, req_id=2),
                headers=_rpc_headers(token=token),
            )
            assert list_resp.status_code == 200, list_resp.text
            list_data = list_resp.json()
            tools = list_data["result"]["tools"]
            assert len(tools) == 44

            by_name = {t["name"]: t for t in tools}
            assert set(by_name.keys()) == set(TOOL_REGISTRY.keys())

            # Verify exact 8 eager tools have _meta.antigravity/alwaysLoad == True
            eager_from_wire = {
                name
                for name, t in by_name.items()
                if isinstance(t.get("_meta"), dict) and t["_meta"].get("antigravity/alwaysLoad") is True
            }
            assert eager_from_wire == set(mcp_server_mod.EAGER_MCP_TOOLS)
            assert len(eager_from_wire) == 8

            # Verify exact ToolAnnotations match hub/mcp_server.py for EVERY tool
            orig_tools = {t.name: t for t in await mcp_server_mod.mcp.list_tools()}
            for name, wire_tool in by_name.items():
                expected_ann = orig_tools[name].annotations.model_dump(by_alias=True, exclude_none=True)
                wire_ann = wire_tool.get("annotations") or {}
                assert wire_ann == expected_ann, f"Annotation mismatch for {name}: {wire_ann} != {expected_ann}"


# --- 4. Zero-hop in-process tools/call + per-chat isolation + immediate revocation ---


async def test_mcp_http_inprocess_tools_call_zero_ipc_and_bearer_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_config(tmp_path, port=18767)
    app = FastAPI()
    state = HubState(cfg)
    mount_mcp_http(app, state)

    # Prove ZERO AF_UNIX socket exists and hub.mcp_server._ipc is NEVER touched!
    assert not cfg.socket_path.exists()

    async def _forbid_ipc(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise AssertionError("AF_UNIX HubIpcClient._ipc must NEVER be called by in-process HTTP /mcp!")

    monkeypatch.setattr(mcp_server_mod._ipc, "call_tool", _forbid_ipc)

    # Mint separate per-chat bearers + use persistent terminal bearer
    tok_a = state.mint_mcp_bearer("sidepanel:chat_A")
    tok_b = state.mint_mcp_bearer("sidepanel:chat_B")
    tok_term = state.terminal_mcp_token

    # Configure distinct policy modes: sidepanel=BALANCED, terminal=STRICT
    state.policy.mode = PermissionMode.BALANCED
    state.policy.terminal_mode = PermissionMode.STRICT
    assert state.policy.mode_for("sidepanel:chat_A") == PermissionMode.BALANCED
    assert state.policy.mode_for("sidepanel:chat_B") == PermissionMode.BALANCED
    assert state.policy.mode_for("mcp:http-terminal") == PermissionMode.STRICT

    # Wire mock in-memory extension with 3 isolated tabs (chat_A -> 101, chat_B -> 202, active/terminal -> 303)
    tab_texts = {
        101: ("https://alpha.example/docs", "Alpha workspace secret text"),
        202: ("https://beta.example/app", "Beta workspace isolated text"),
        303: ("https://terminal.example/page", "Terminal CLI active tab text"),
    }
    state._tab_urls.update({tid: url for tid, (url, _) in tab_texts.items()})
    state._chat_tab_ids["chat_A"] = 101
    state._chat_tab_ids["chat_B"] = 202
    state._active_tab_id = 303
    mock_ws = _MockExtensionWS(state, tab_texts)
    state.extension_ws = mock_ws  # type: ignore[assignment]

    async with mcp_http_lifespan(state):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{cfg.port}") as client:
            # 1. browser_update_plan isolation across chat_A, chat_B, and terminal
            res_plan_a = await client.post(
                "/mcp",
                json=_rpc_payload(
                    "tools/call",
                    {"name": "browser_update_plan", "arguments": {"steps": [{"step": "Plan A", "status": "in_progress"}]}},
                    req_id=10,
                ),
                headers=_rpc_headers(token=tok_a),
            )
            assert res_plan_a.status_code == 200, res_plan_a.text
            plan_a_json = json.loads(res_plan_a.json()["result"]["content"][0]["text"])
            assert plan_a_json["ok"] is True
            assert plan_a_json["result"]["chat_id"] == "chat_A"
            assert state.plans_by_chat["chat_A"] == [{"step": "Plan A", "status": "in_progress"}]
            assert "chat_B" not in state.plans_by_chat

            res_plan_b = await client.post(
                "/mcp",
                json=_rpc_payload(
                    "tools/call",
                    {"name": "browser_update_plan", "arguments": {"steps": [{"step": "Plan B", "status": "done"}]}},
                    req_id=11,
                ),
                headers=_rpc_headers(token=tok_b),
            )
            assert res_plan_b.status_code == 200, res_plan_b.text
            plan_b_json = json.loads(res_plan_b.json()["result"]["content"][0]["text"])
            assert plan_b_json["ok"] is True
            assert plan_b_json["result"]["chat_id"] == "chat_B"
            assert state.plans_by_chat["chat_A"] == [{"step": "Plan A", "status": "in_progress"}]
            assert state.plans_by_chat["chat_B"] == [{"step": "Plan B", "status": "done"}]

            res_plan_term = await client.post(
                "/mcp",
                json=_rpc_payload(
                    "tools/call",
                    {"name": "browser_update_plan", "arguments": {"steps": [{"step": "Terminal Plan", "status": "pending"}]}},
                    req_id=12,
                ),
                headers=_rpc_headers(token=tok_term),
            )
            assert res_plan_term.status_code == 200, res_plan_term.text
            plan_term_json = json.loads(res_plan_term.json()["result"]["content"][0]["text"])
            assert plan_term_json["ok"] is True
            assert "chat_id" not in plan_term_json["result"]

            # 2. Mocked extension-bound tool (`browser_get_page_text`) routed per bearer scope
            res_text_a = await client.post(
                "/mcp",
                json=_rpc_payload("tools/call", {"name": "browser_get_page_text", "arguments": {}}, req_id=20),
                headers=_rpc_headers(token=tok_a),
            )
            assert res_text_a.status_code == 200, res_text_a.text
            text_a = res_text_a.json()["result"]["content"][0]["text"]
            assert "Alpha workspace secret text" in text_a
            assert "<untrusted_web_content" in text_a
            assert "https://alpha.example/docs" in text_a

            res_text_b = await client.post(
                "/mcp",
                json=_rpc_payload("tools/call", {"name": "browser_get_page_text", "arguments": {}}, req_id=21),
                headers=_rpc_headers(token=tok_b),
            )
            assert res_text_b.status_code == 200, res_text_b.text
            text_b = res_text_b.json()["result"]["content"][0]["text"]
            assert "Beta workspace isolated text" in text_b
            assert "<untrusted_web_content" in text_b
            assert "https://beta.example/app" in text_b

            res_text_term = await client.post(
                "/mcp",
                json=_rpc_payload("tools/call", {"name": "browser_get_page_text", "arguments": {}}, req_id=22),
                headers=_rpc_headers(token=tok_term),
            )
            assert res_text_term.status_code == 200, res_text_term.text
            text_term = res_text_term.json()["result"]["content"][0]["text"]
            assert "Terminal CLI active tab text" in text_term
            assert "<untrusted_web_content" in text_term
            assert "https://terminal.example/page" in text_term

            # Verify audit sources & strictly isolated per-scope policy taint states
            get_text_reqs = [r for r in mock_ws.sent_requests if r.get("tool") == "browser_get_page_text"]
            assert [r["args"]["tab_id"] for r in get_text_reqs] == [101, 202, 303]
            assert [r["source"] for r in get_text_reqs] == ["sidepanel", "sidepanel", "mcp"]
            assert state.policy.source_state("sidepanel:chat_A").taint.tainted_by_untrusted is True
            assert state.policy.source_state("sidepanel:chat_A").taint.taint_sources == ["alpha.example"]
            assert state.policy.source_state("sidepanel:chat_B").taint.tainted_by_untrusted is True
            assert state.policy.source_state("sidepanel:chat_B").taint.taint_sources == ["beta.example"]
            assert state.policy.source_state("mcp:http-terminal").taint.tainted_by_untrusted is True
            assert state.policy.source_state("mcp:http-terminal").taint.taint_sources == ["terminal.example"]
            assert not cfg.socket_path.exists()

            # 2b. Concurrent multi-chat calls stay strictly isolated under asyncio.gather
            conc_a, conc_b = await asyncio.gather(
                client.post(
                    "/mcp",
                    json=_rpc_payload("tools/call", {"name": "browser_get_page_text", "arguments": {}}, req_id=25),
                    headers=_rpc_headers(token=tok_a),
                ),
                client.post(
                    "/mcp",
                    json=_rpc_payload("tools/call", {"name": "browser_get_page_text", "arguments": {}}, req_id=26),
                    headers=_rpc_headers(token=tok_b),
                ),
            )
            assert conc_a.status_code == 200 and "Alpha workspace secret text" in conc_a.json()["result"]["content"][0]["text"]
            assert conc_b.status_code == 200 and "Beta workspace isolated text" in conc_b.json()["result"]["content"][0]["text"]
            assert state.policy.source_state("sidepanel:chat_A").taint.taint_sources == ["alpha.example"]
            assert state.policy.source_state("sidepanel:chat_B").taint.taint_sources == ["beta.example"]

            # 3. Revoking tok_a IMMEDIATELY returns 401 on the very next request; tok_b & tok_term keep working
            state.revoke_mcp_bearer(tok_a)
            r_revoked = await client.post(
                "/mcp",
                json=_rpc_payload("tools/call", {"name": "browser_update_plan", "arguments": {"steps": []}}, req_id=30),
                headers=_rpc_headers(token=tok_a),
            )
            assert r_revoked.status_code == 401

            r_still_ok = await client.post(
                "/mcp",
                json=_rpc_payload("tools/call", {"name": "browser_update_plan", "arguments": {"steps": []}}, req_id=31),
                headers=_rpc_headers(token=tok_b),
            )
            assert r_still_ok.status_code == 200


# --- 5. Full create_app wiring (/health + /mcp inside FastAPI lifespan) ---


async def test_create_app_wires_health_and_mcp_http_lifespan(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, port=18768)
    app, state = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=f"http://127.0.0.1:{cfg.port}") as client:
            health = await client.get("/health")
            assert health.status_code == 200
            hdata = health.json()
            assert hdata["status"] == "ok"
            assert hdata["extension_connected"] is False
            assert hdata["mcp_http"] == {"enabled": True, "url": f"http://127.0.0.1:{cfg.port}/mcp"}

            # Stop the unix IPC socket and prove /mcp still executes directly in-process!
            await state.stop_unix_ipc()
            assert not cfg.socket_path.exists()

            resp = await client.post(
                "/mcp",
                json=_rpc_payload(
                    "tools/call",
                    {"name": "browser_update_plan", "arguments": {"steps": [{"step": "Lifespan OK", "status": "done"}]}},
                    req_id=40,
                ),
                headers=_rpc_headers(token=state.terminal_mcp_token),
            )
            assert resp.status_code == 200, resp.text
            payload = json.loads(resp.json()["result"]["content"][0]["text"])
            assert payload["ok"] is True
            assert payload["result"]["steps"] == [{"step": "Lifespan OK", "status": "done"}]


# --- 6. scripts/register_mcp.py --transport http & --transport stdio ---


def test_register_mcp_http_dry_run_and_apply_with_bearer(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    runtime_dir = tmp_path / "runtime"
    config_path = home / ".gemini" / "config" / "mcp_config.json"
    env = {
        "HOME": str(home),
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(ROOT),
        "AGY_CHROME_PORT": "18765",
        "AGY_CHROME_RUNTIME_DIR": str(runtime_dir),
    }

    # 1. --transport http --dry-run creates 0600 mcp_http_token and prints valid JSON without writing config
    dry = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "register_mcp.py"),
            "--transport",
            "http",
            "--dry-run",
            "--config-path",
            str(config_path),
            "--runtime-dir",
            str(runtime_dir),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    assert not config_path.exists(), "--dry-run must not create mcp_config.json"

    tok_file = runtime_dir / "mcp_http_token"
    assert tok_file.is_file()
    assert stat.S_IMODE(tok_file.stat().st_mode) == 0o600
    token = tok_file.read_text(encoding="utf-8").strip()
    assert token.startswith("mcp-")

    # Extract JSON block printed by --dry-run (default HTTP profile is compact -> /mcp/compact)
    start = dry.stdout.index("{")
    end = dry.stdout.rindex("}") + 1
    printed = json.loads(dry.stdout[start:end])
    entry = printed["antigravity-chrome"]
    assert entry["url"] == "http://127.0.0.1:18765/mcp/compact"
    assert entry["serverUrl"] == "http://127.0.0.1:18765/mcp/compact"
    assert entry["headers"] == {"Authorization": f"Bearer {token}"}

    # --profile full selects /mcp
    dry_full = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "register_mcp.py"),
            "--transport",
            "http",
            "--profile",
            "full",
            "--dry-run",
            "--config-path",
            str(config_path),
            "--runtime-dir",
            str(runtime_dir),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert dry_full.returncode == 0, dry_full.stderr
    full_printed = json.loads(dry_full.stdout[dry_full.stdout.index("{") : dry_full.stdout.rindex("}") + 1])
    assert full_printed["antigravity-chrome"]["url"] == "http://127.0.0.1:18765/mcp"

    # 2. --transport http --check fails before --apply
    chk_missing = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "register_mcp.py"),
            "--transport",
            "http",
            "--check",
            "--config-path",
            str(config_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert chk_missing.returncode == 1

    # 3. --transport http --apply writes 0600 config reusing the exact token and preserving other servers
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text('{"mcpServers": {"other": {"command": "uvx"}}}\n', encoding="utf-8")
    applied = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "register_mcp.py"),
            "--transport",
            "http",
            "--apply",
            "--config-path",
            str(config_path),
            "--runtime-dir",
            str(runtime_dir),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert applied.returncode == 0, applied.stderr
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o600
    written = json.loads(config_path.read_text(encoding="utf-8"))
    assert written["mcpServers"]["other"] == {"command": "uvx"}
    assert written["mcpServers"]["antigravity-chrome"]["url"] == "http://127.0.0.1:18765/mcp/compact"
    assert written["mcpServers"]["antigravity-chrome"]["headers"] == {"Authorization": f"Bearer {token}"}

    # 4. --transport http --check now succeeds (exit 0)
    chk_ok = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "register_mcp.py"),
            "--transport",
            "http",
            "--check",
            "--config-path",
            str(config_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert chk_ok.returncode == 0, chk_ok.stderr
    assert "OK:" in chk_ok.stdout


async def test_mcp_http_official_sdk_streamable_client_over_loopback_tcp(tmp_path: Path) -> None:
    """Verify full Streamable HTTP handshake + 40-tool discovery + call with the official MCP SDK over TCP."""
    import socket
    import uvicorn
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    cfg = _make_config(tmp_path, port=port)
    app, state = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    serve_task = asyncio.create_task(server.serve())
    for _ in range(60):
        if server.started:
            break
        await asyncio.sleep(0.05)
    assert server.started, "Uvicorn Hub failed to start"

    try:
        tok = state.mint_mcp_bearer("sidepanel:chat_sdk_e2e")
        async with httpx.AsyncClient(
            headers={"Authorization": f"Bearer {tok}"}, trust_env=False
        ) as http_client:
            async with streamable_http_client(state.mcp_http_url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    assert init.server_info.name == "antigravity-chrome"
                    listed = await session.list_tools()
                    assert len(listed.tools) == 44
                    res = await session.call_tool(
                        "browser_update_plan",
                        {"steps": [{"step": "Streamable HTTP SDK E2E", "status": "done"}]},
                    )
                    assert not res.is_error
                    parsed = json.loads(res.content[0].text)
                    assert parsed["ok"] is True
                    assert parsed["result"]["chat_id"] == "chat_sdk_e2e"
    finally:
        server.should_exit = True
        await serve_task

