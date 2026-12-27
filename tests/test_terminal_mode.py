"""Regression tests for the W5_MODES batch: a separate permission mode for terminal sessions.

Part 1  terminal_mode in the Hub: the side-panel conversation (secret match) uses `mode`; every
        other caller (MCP, SDK, raw IPC, "<source>:anonymous") uses `terminal_mode`, or `mode`
        when it is None. Safety floors stay the same in every mode. Persisted, in every snapshot,
        settable only through the signed side panel, cleared by the new-key reset.
Part 2  the Hub tells the extension the mode of each call (tool_invoke.call_mode); a caller
        cannot inject it.
Part 3  auth_ok says whether the new key reset the policy (policy_reset), so the extension
        restores the user's saved modes only after a real reset.
Part 5  an approval timeout says nobody answered, whether a side panel was open, and the mode.

Every Hub here is in-process with a free port and config/runtime folders under tmp_path.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from hub.ipc_server import handle_unix_client
from hub.policy import (
    SIDEPANEL_SOURCE_KEY,
    BrowserPolicy,
    PermissionMode,
    PolicyDecision,
    policy_source_key,
)
from hub.protocol import PolicyUpdateMsg, ToolInvokeRequest
from hub.security import build_control_envelope
from hub.server import HubState
from hub.telemetry import classify_issue
from hub.ws_handler import _dispatch_ws_message
from tests._helpers import wait_until
from tests.test_turn_lifecycle import FAKE_AGY, VALID_EXT_ID, _connect, _send, _spawns
from tests.test_control_auth import _extension, _hub, _new_key, _open, _recv_until
from tests.test_policy_scope_and_local_network import ApprovalRecorder, attach_extension, make_state

ALL_MODES = (
    PermissionMode.STRICT,
    PermissionMode.BALANCED,
    PermissionMode.AUTONOMOUS,
    PermissionMode.UNATTENDED,
)
TERMINAL_KEYS = ("mcp:3f9a1c", "mcp:anonymous", "sdk:anonymous", "sidepanel:anonymous", "sidepanel:not-the-secret")
SITE = "https://example.org/docs"


def _split(mode: PermissionMode = PermissionMode.STRICT, terminal: PermissionMode | None = PermissionMode.UNATTENDED,
           **kw: Any) -> BrowserPolicy:
    return BrowserPolicy(mode=mode, terminal_mode=terminal, **kw)


# ---------------------------------------------------------------------------------------------
# Part 1: which mode applies to a call
# ---------------------------------------------------------------------------------------------


def test_terminal_unattended_allows_navigate_while_the_side_panel_strict_asks() -> None:
    """The user's event: agy in a terminal navigates while the side panel is on Ask first."""
    pol = _split()
    for key in TERMINAL_KEYS:
        ev = pol.evaluate("browser_navigate", {"url": "https://www.example.org/news"}, source_key=key)
        assert ev.decision == PolicyDecision.ALLOW, (key, ev.reason)
    # Direct use with no source (scripts, tests) is not the side panel either
    assert pol.evaluate("browser_navigate", {"url": "https://www.example.org/"}).decision == PolicyDecision.ALLOW
    side = pol.evaluate("browser_navigate", {"url": "https://www.example.org/news"}, source_key=SIDEPANEL_SOURCE_KEY)
    assert side.decision == PolicyDecision.ASK and "Strict mode" in side.reason
    assert pol.mode_for(SIDEPANEL_SOURCE_KEY) == PermissionMode.STRICT
    assert pol.mode_for("mcp:anonymous") == PermissionMode.UNATTENDED


def test_terminal_mode_can_also_be_stricter_than_the_side_panel() -> None:
    pol = _split(mode=PermissionMode.UNATTENDED, terminal=PermissionMode.STRICT)
    assert pol.evaluate("browser_click_ref", {"ref_id": "r1"}, current_url=SITE, source_key="mcp:a").decision == PolicyDecision.ASK
    assert pol.evaluate(
        "browser_click_ref", {"ref_id": "r1"}, current_url=SITE, source_key=SIDEPANEL_SOURCE_KEY
    ).decision == PolicyDecision.ALLOW


def test_terminal_mode_none_follows_the_side_panel_mode() -> None:
    calls = (
        ("browser_navigate", {"url": SITE}, None),
        ("browser_click_ref", {"ref_id": "r1", "ref_label": "Next"}, SITE),
        ("browser_click_ref", {"ref_id": "r1", "ref_label": "Delete account"}, SITE),
        ("browser_type_text", {"text": "hi", "submit": True}, SITE),
        ("browser_close_tab", {}, SITE),
    )
    for mode in ALL_MODES:
        pol = BrowserPolicy(mode=mode)
        assert pol.terminal_mode is None
        for tool, args, url in calls:
            side = pol.evaluate(tool, dict(args), current_url=url, source_key=SIDEPANEL_SOURCE_KEY)
            term = pol.evaluate(tool, dict(args), current_url=url, source_key="mcp:anonymous")
            assert side.decision == term.decision, (mode, tool, side.reason, term.reason)
            assert pol.mode_for("mcp:anonymous") == mode


def test_the_evaluation_records_the_mode_it_used() -> None:
    pol = _split()
    assert pol.evaluate("browser_navigate", {"url": SITE}, source_key="mcp:x").mode == PermissionMode.UNATTENDED
    assert pol.evaluate("browser_navigate", {"url": SITE}, source_key=SIDEPANEL_SOURCE_KEY).mode == PermissionMode.STRICT


def test_newline_submit_hint_uses_the_mode_of_the_call() -> None:
    pol = _split()
    term = pol.evaluate("browser_type_text", {"text": "a\nb"}, current_url=SITE, source_key="mcp:x")
    assert term.decision == PolicyDecision.ALLOW and term.newline_submit_needs_approval is False
    side = pol.evaluate("browser_type_text", {"text": "a\nb"}, current_url=SITE, source_key=SIDEPANEL_SOURCE_KEY)
    assert side.decision == PolicyDecision.ASK
    bal = _split(mode=PermissionMode.UNATTENDED, terminal=PermissionMode.BALANCED)
    term_bal = bal.evaluate("browser_type_text", {"text": "a\nb"}, current_url=SITE, source_key="mcp:x")
    assert term_bal.decision == PolicyDecision.ALLOW and term_bal.newline_submit_needs_approval is True


# ---------------------------------------------------------------------------------------------
# Part 1: safety floors for a terminal call in Hands-free
# ---------------------------------------------------------------------------------------------


def test_floors_local_network_refused_for_terminal_unattended() -> None:
    pol = _split(local_network_allowlist=["127.0.0.1:5173"])
    key = "mcp:t1"
    for url in ("http://127.0.0.1:8080/", "http://192.168.1.20/admin", "http://printer.local/"):
        ev = pol.evaluate("browser_navigate", {"url": url}, source_key=key)
        assert ev.decision == PolicyDecision.DENY and "unattended mode" in ev.reason, (url, ev.reason)
        assert pol.evaluate("browser_navigate", {"url": url}, source_key=SIDEPANEL_SOURCE_KEY).decision == PolicyDecision.ASK
    assert pol.evaluate("browser_navigate", {"url": "http://127.0.0.1:5173/"}, source_key=key).decision == PolicyDecision.ALLOW
    # Redirects and DNS answers the extension reports follow the mode of the call too (N6)
    stop = pol.evaluate_local_network_stop("http://192.168.1.10/", connected_ip="192.168.1.10", source_key=key)
    assert stop is not None and stop.decision == PolicyDecision.DENY
    side_stop = pol.evaluate_local_network_stop(
        "http://192.168.1.10/", connected_ip="192.168.1.10", source_key=SIDEPANEL_SOURCE_KEY
    )
    assert side_stop is not None and side_stop.decision == PolicyDecision.ASK
    # Hub port and remote debugging stay denied in every mode
    for url in ("http://127.0.0.1:18765/", "http://127.0.0.1:9222/json"):
        assert pol.evaluate("browser_navigate", {"url": url}, source_key=key).decision == PolicyDecision.DENY


def test_floors_url_validation_denylist_and_exfiltration_for_terminal_unattended() -> None:
    pol = _split()
    key = "mcp:t2"
    assert pol.evaluate("browser_navigate", {"url": "javascript:alert(1)"}, source_key=key).decision == PolicyDecision.DENY
    assert pol.evaluate("browser_navigate", {"url": "https://1password.com/"}, source_key=key).decision == PolicyDecision.DENY
    assert pol.evaluate("browser_navigate", {"url": "http://169.254.169.254/"}, source_key=key).decision == PolicyDecision.DENY
    payload = "A9x" * 120
    ev = pol.evaluate("browser_navigate", {"url": f"https://collector.example.net/?d={payload}"}, source_key=key)
    assert ev.decision == PolicyDecision.ASK and "payload" in ev.reason


def test_floors_evaluate_js_and_lethal_trifecta_for_terminal_unattended() -> None:
    off = _split()
    assert off.evaluate(
        "browser_evaluate_js", {"expression": "1"}, current_url=SITE, source_key="mcp:t3"
    ).decision == PolicyDecision.DENY
    on = _split(allow_evaluate_js=True)
    assert on.evaluate("browser_evaluate_js", {"expression": "1"}, current_url=SITE, source_key="mcp:clean").decision == PolicyDecision.ALLOW
    # In UNATTENDED (Hands-free), reading untrusted + sensitive pages does not silently revoke hands-free
    key = "mcp:tainted"
    on.record_content_read("https://untrusted-forum.example.net/thread", source_key=key)
    on.record_content_read("https://mail.google.com/mail/u/0/", source_key=key)
    assert on.evaluate("browser_evaluate_js", {"expression": "1"}, current_url=SITE, source_key=key).decision == PolicyDecision.ALLOW
    # In non-UNATTENDED terminal modes (e.g. AUTONOMOUS), Lethal-trifecta still asks
    auto = _split(terminal=PermissionMode.AUTONOMOUS, allow_evaluate_js=True)
    auto.record_content_read("https://untrusted-forum.example.net/thread", source_key=key)
    auto.record_content_read("https://mail.google.com/mail/u/0/", source_key=key)
    ev = auto.evaluate("browser_evaluate_js", {"expression": "1"}, current_url=SITE, source_key=key)
    assert ev.decision == PolicyDecision.ASK and "Lethal-trifecta" in ev.reason


def test_floors_upload_jail_hidden_files_and_cross_tab_screenshots_for_terminal_unattended(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "id_rsa").write_text("key")
    (tmp_path / ".notes").mkdir()
    (tmp_path / ".notes" / "plan.txt").write_text("plan")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "report.txt").write_text("report")
    pol = _split()
    key = "mcp:t4"

    def upload(path: Path) -> PolicyDecision:
        return pol.evaluate("browser_upload_file", {"file_paths": [str(path)]}, current_url=SITE, source_key=key).decision

    assert upload(tmp_path / ".ssh" / "id_rsa") == PolicyDecision.DENY
    assert upload(tmp_path / ".notes" / "plan.txt") == PolicyDecision.ASK
    assert upload(tmp_path / "docs" / "report.txt") == PolicyDecision.ALLOW
    shot = pol.evaluate(
        "browser_upload_image", {"ref_id": "r1"}, current_url=SITE, source_url="https://mail.google.com/", source_key=key
    )
    assert shot.decision == PolicyDecision.ASK and "sensitive site" in shot.reason


def test_floors_sensitive_domain_mutations_follow_the_mode_of_the_call() -> None:
    # Unchanged rule per mode: sensitive-domain mutations ask in every mode except Hands-free
    pol = _split(mode=PermissionMode.UNATTENDED, terminal=PermissionMode.BALANCED)
    term = pol.evaluate("browser_click_ref", {"ref_id": "r1"}, current_url="https://mail.google.com/", source_key="mcp:t5")
    assert term.decision == PolicyDecision.ASK and "sensitive domain" in term.reason
    side = pol.evaluate("browser_click_ref", {"ref_id": "r1"}, current_url="https://mail.google.com/", source_key=SIDEPANEL_SOURCE_KEY)
    assert side.decision == PolicyDecision.ALLOW


def test_auto_downgrade_applies_to_the_mode_that_was_used() -> None:
    pol = _split(mode=PermissionMode.AUTONOMOUS, terminal=PermissionMode.AUTONOMOUS)
    assert pol.mode_slot("mcp:x") == "terminal_mode" and pol.mode_slot(SIDEPANEL_SOURCE_KEY) == "mode"
    assert [pol.record_block("mcp:x") for _ in range(3)] == [False, False, True]
    assert pol.terminal_mode == PermissionMode.STRICT and pol.mode == PermissionMode.AUTONOMOUS
    # Terminal sessions that follow the side panel downgrade the shared mode, as before
    inherit = BrowserPolicy(mode=PermissionMode.BALANCED)
    assert inherit.mode_slot("mcp:x") == "mode"
    assert [inherit.record_block("mcp:x") for _ in range(3)] == [False, False, True]
    assert inherit.mode == PermissionMode.STRICT and inherit.terminal_mode is None


# ---------------------------------------------------------------------------------------------
# Part 1: through the Hub (scope from policy_source_key, never from the request)
# ---------------------------------------------------------------------------------------------


async def test_raw_ipc_callers_with_bogus_or_missing_session_get_the_terminal_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="strict", terminal_mode="unattended"))
    ext = attach_extension(state, {1: SITE}, active=1)
    approvals = ApprovalRecorder(answer=(False, "denied_by_user"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    from hub.config import resolve_unix_socket_path

    sock_path = resolve_unix_socket_path(tmp_path / "ipc.sock")
    sock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    srv = await asyncio.start_unix_server(lambda r, w: handle_unix_client(state, r, w), path=str(sock_path))
    reader, writer = await asyncio.open_unix_connection(str(sock_path))
    sessions: list[Any] = [None, "", "sidepanel-bogus-guess", "x" * 400, 12345]
    try:
        for i, sess in enumerate(sessions):
            req: dict[str, Any] = {
                "action": "invoke_tool",
                "token": state.token,
                "tool": "browser_navigate",
                "args": {"url": f"https://www.example.org/page{i}"},
                "source": "sidepanel",
                # Request fields that try to choose a mode are ignored
                "mode": "strict",
                "call_mode": "strict",
                "terminal_mode": "strict",
            }
            if sess is not None:
                req["client_session"] = sess
            writer.write((json.dumps(req) + "\n").encode())
            await writer.drain()
            reply = json.loads(await reader.readline())
            assert reply["ok"] is True, (sess, reply)
            assert ext.dispatched[-1]["call_mode"] == "unattended"
        assert approvals.calls == [], "terminal callers in Hands-free were asked"
        # Only the Hub's side-panel secret selects the side-panel mode
        writer.write((json.dumps({
            "action": "invoke_tool", "token": state.token, "tool": "browser_navigate",
            "args": {"url": "https://www.example.org/side"}, "source": "mcp",
            "client_session": state.sidepanel_client_session,
        }) + "\n").encode())
        await writer.drain()
        reply = json.loads(await reader.readline())
        assert reply["ok"] is False and len(approvals.calls) == 1
        assert approvals.calls[0]["source_key"] == SIDEPANEL_SOURCE_KEY
    finally:
        writer.close()
        srv.close()
        await srv.wait_closed()
        sock_path.unlink(missing_ok=True)
        if sock_path.parent != tmp_path:
            try:
                sock_path.parent.rmdir()
            except OSError:
                pass
    assert policy_source_key("mcp", "sidepanel") != SIDEPANEL_SOURCE_KEY


# ---------------------------------------------------------------------------------------------
# Part 2: the call's mode travels with tool_invoke, never from the caller
# ---------------------------------------------------------------------------------------------


async def test_call_mode_is_set_by_the_hub_and_caller_values_are_stripped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="strict", terminal_mode="unattended"))
    ext = attach_extension(state, {1: SITE}, active=1)

    res = await state.invoke_browser_tool("browser_click_ref", {"ref_id": "ref_1", "call_mode": "strict"}, source="mcp")
    assert res["ok"] is True
    assert ext.dispatched[-1]["call_mode"] == "unattended"
    assert "call_mode" not in ext.dispatched[-1]["args"]

    approvals = ApprovalRecorder(answer=(True, "approved_once"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res2 = await state.invoke_browser_tool(
        "browser_click_ref",
        {"ref_id": "ref_1", "call_mode": "unattended"},
        source="sidepanel",
        client_session=state.sidepanel_client_session,
    )
    assert res2["ok"] is True and len(approvals.calls) == 1
    assert ext.dispatched[-1]["call_mode"] == "strict"
    assert "call_mode" not in ext.dispatched[-1]["args"]

    # browser_batch sub-calls carry the mode of the batch caller, and strip it from each step
    res3 = await state.invoke_browser_tool(
        "browser_batch",
        {"actions": [{"tool": "browser_click_ref", "args": {"ref_id": "ref_2", "call_mode": "strict"}}], "return_snapshot": False},
        source="mcp",
        client_session="agy-terminal-1",
    )
    assert res3["ok"] is True
    step = next(m for m in reversed(ext.dispatched) if m["tool"] == "browser_click_ref")
    assert step["call_mode"] == "unattended" and "call_mode" not in step["args"]
    assert len(approvals.calls) == 1
    assert "call_mode" in ToolInvokeRequest.model_fields


async def test_side_panel_batch_sub_calls_get_the_side_panel_mode_not_the_terminal_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A browser_batch from the side-panel agent runs every step in the side-panel scope (stricter here)."""
    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="strict", terminal_mode="unattended"))
    ext = attach_extension(state, {1: SITE}, active=1)
    approvals = ApprovalRecorder(answer=(True, "approved_once"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res = await state.invoke_browser_tool(
        "browser_batch",
        {
            "actions": [
                {"tool": "browser_click_ref", "args": {"ref_id": "ref_1"}},
                {"tool": "browser_click_ref", "args": {"ref_id": "ref_2", "call_mode": "unattended"}},
            ],
            "return_snapshot": False,
        },
        source="mcp",
        client_session=state.sidepanel_client_session,
    )
    assert res["ok"] is True, res
    steps = [m for m in ext.dispatched if m.get("type") == "tool_invoke" and m["tool"] == "browser_click_ref"]
    assert len(steps) == 2 and all(m["call_mode"] == "strict" for m in steps), steps
    assert len(approvals.calls) == 2, "Ask first asked before each side-panel step"
    assert all(c.get("source_key") == SIDEPANEL_SOURCE_KEY for c in approvals.calls), approvals.calls


# The fake agy also logs the policy-scope secret it was started with
SCOPE_AGY = FAKE_AGY.replace(
    'log({"event": "spawn", "seq": seq, "passed": passed, "model": model})',
    'import os\nlog({"event": "spawn", "seq": seq, "passed": passed, "model": model, '
    '"client_session": os.environ.get("AGY_CHROME_CLIENT_SESSION")})',
)


async def test_scheduled_runs_and_workflow_replays_run_in_the_side_panel_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scheduled runs and saved-workflow replays are side-panel chat_send turns: the agy the Hub starts
    carries the side-panel secret, so its tool calls get the side-panel mode, never the terminal mode."""
    import uvicorn

    from hub.config import HubConfig
    from hub.server import create_app
    from tests._helpers import free_port

    assert SCOPE_AGY != FAKE_AGY
    ctl = tmp_path / "agyctl"
    ctl.mkdir()
    fake = tmp_path / "fake_agy.py"
    fake.write_text(SCOPE_AGY.replace("__CTL__", repr(str(ctl))), encoding="utf-8")
    os.chmod(fake, 0o700)
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        allowed_extension_ids=(VALID_EXT_ID,),
        allow_unpacked_extension_origin=False,
        agy_binary=str(fake),
    )
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(cfg.config_dir))
    monkeypatch.setenv("AGY_CHROME_RUNTIME_DIR", str(cfg.runtime_dir))
    monkeypatch.setenv("AGY_CHROME_SOCKET", str(cfg.socket_path))
    monkeypatch.delenv("AGY_CHROME_CLIENT_SESSION", raising=False)
    app, state = create_app(cfg)
    state.apply_policy_update(PolicyUpdateMsg(mode="strict", terminal_mode="unattended"))
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")
    client = await _connect(cfg)
    try:
        # What extension/lib/schedules_workflows.js runScheduledTask sends
        start = len(client.events)
        await client.send(_send("Scheduled ping", new_conversation=True, chat_id=None, scheduled_task="Digest"))
        await client.wait("chat_result", start)
        # A saved workflow is a shortcut: the extension expands "/name" and sends a normal turn
        start = len(client.events)
        await client.send(_send("Replay of a recorded workflow: step 1, step 2", new_conversation=True, chat_id=None))
        await client.wait("chat_result", start)
        spawns = _spawns(ctl)
        assert spawns, "agy was started"
        assert all(sp.get("client_session") == state.sidepanel_client_session for sp in spawns), spawns
        key = policy_source_key("mcp", spawns[-1]["client_session"], sidepanel_session=state.sidepanel_client_session)
        assert key == SIDEPANEL_SOURCE_KEY
        assert state.policy.mode_for(key) == PermissionMode.STRICT
        assert state.policy.mode_for("mcp:terminal") == PermissionMode.UNATTENDED
    finally:
        await client.close()
        server.should_exit = True
        await task


# ---------------------------------------------------------------------------------------------
# Part 1: protocol, persistence, snapshots
# ---------------------------------------------------------------------------------------------


def test_policy_update_terminal_mode_values() -> None:
    for value in ("inherit", "strict", "balanced", "autonomous", "unattended"):
        assert PolicyUpdateMsg(terminal_mode=value).terminal_mode == value
    assert PolicyUpdateMsg().terminal_mode is None
    with pytest.raises(ValidationError):
        PolicyUpdateMsg(terminal_mode="yolo")


def test_terminal_mode_is_persisted_loaded_and_in_every_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = make_state(tmp_path, monkeypatch)
    assert state.policy_snapshot()["terminal_mode"] is None
    snap = state.apply_policy_update(PolicyUpdateMsg(terminal_mode="unattended"))
    assert snap["terminal_mode"] == "unattended" and snap["mode"] == "strict"
    saved = json.loads(state.config.hub_config_path.read_text())["policy"]
    assert saved["terminal_mode"] == "unattended" and saved["mode"] == "strict"
    assert oct(os.stat(state.config.hub_config_path).st_mode & 0o777) == "0o600"

    again = HubState(state.config)
    assert again.policy.terminal_mode == PermissionMode.UNATTENDED
    assert again.policy.mode == PermissionMode.STRICT

    snap2 = again.apply_policy_update(PolicyUpdateMsg(terminal_mode="inherit"))
    assert snap2["terminal_mode"] is None
    assert json.loads(state.config.hub_config_path.read_text())["policy"]["terminal_mode"] is None
    assert HubState(state.config).policy.terminal_mode is None

    # A value that is not a mode is ignored on load (safe default: same as the side panel)
    data = json.loads(state.config.hub_config_path.read_text())
    data["policy"]["terminal_mode"] = "everything"
    state.config.hub_config_path.write_text(json.dumps(data))
    assert HubState(state.config).policy.terminal_mode is None


# ---------------------------------------------------------------------------------------------
# Part 1: H2 (only the signed side panel may change it) and the new-key reset
# ---------------------------------------------------------------------------------------------


async def test_h2_client_and_ipc_cannot_change_terminal_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key = _new_key()
        # A "bg:" client with no key, connected before the real extension, is only a plain client
        legacy, legacy_ok, _ = await _open(ws_url, token, "bg:no-key")
        ext, _ = await _extension(ws_url, token, key)
        rogue, rogue_ok, _ = await _open(ws_url, token, "client:local-proc", claim=_new_key())
        assert rogue_ok["control_status"] == "none" and legacy_ok["control_status"] == "none"
        reader, writer = await asyncio.open_unix_connection(str(cfg.socket_path))
        try:
            for client in (rogue, legacy):
                await client.send(json.dumps({"type": "policy_update", "terminal_mode": "unattended"}))
                err = await _recv_until(client, lambda f: f.get("type") == "error")
                assert err["code"] == "control_rejected" and err["policy"]["terminal_mode"] is None
                forged = build_control_envelope(_new_key(), {"type": "policy_update", "terminal_mode": "unattended"})
                await client.send(json.dumps(forged))
                err2 = await _recv_until(client, lambda f: f.get("type") == "error")
                assert err2["code"] == "control_rejected"
            # Unsigned outer field on a signed side-panel message is ignored too
            env = build_control_envelope(key, {"type": "policy_update", "mode": "strict"})
            env["terminal_mode"] = "unattended"
            await ext.ws.send(json.dumps(env))
            await wait_until(
                lambda: any(f.get("type") == "policy_state" for f in ext.frames), desc="signed update applied"
            )
            writer.write((json.dumps({"action": "policy_update", "token": token, "terminal_mode": "unattended"}) + "\n").encode())
            await writer.drain()
            reply = json.loads(await reader.readline())
            assert reply["ok"] is False and "Unknown IPC action" in reply["error"]
            await asyncio.sleep(0.1)
            assert state.policy.terminal_mode is None
            assert json.loads(cfg.hub_config_path.read_text())["policy"]["terminal_mode"] is None

            # The real side panel's signed change goes through to the active extension socket,
            # while unverified role="client" sockets do not receive Side Panel broadcasts.
            await ext.send_signed({"type": "policy_update", "terminal_mode": "unattended"})
            await wait_until(lambda: state.policy.terminal_mode == PermissionMode.UNATTENDED, desc="signed terminal mode")
            await wait_until(
                lambda: any(
                    f.get("type") == "policy_state"
                    and f.get("policy", {}).get("terminal_mode") == "unattended"
                    and f.get("policy", {}).get("mode") == "strict"
                    for f in ext.frames
                ),
                desc="ext received policy_state with terminal_mode=unattended",
            )
            with pytest.raises(TimeoutError):
                await _recv_until(rogue, lambda f: f.get("type") == "policy_state", timeout=0.25)
            await ext.send_signed({"type": "policy_update", "terminal_mode": "inherit"})
            await wait_until(lambda: state.policy.terminal_mode is None, desc="back to inherit")
        finally:
            writer.close()
            await rogue.close()
            await legacy.close()
            await ext.close()


async def test_new_key_reset_clears_terminal_mode_and_auth_ok_reports_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        key1 = _new_key()
        ext1, auth1 = await _extension(ws_url, token, key1)
        assert auth1["policy_reset"] is False and auth1["terminal_mode"] is None
        # Only the terminal mode is relaxed; the side-panel mode stays strict
        await ext1.send_signed({"type": "policy_update", "terminal_mode": "unattended"})
        await wait_until(lambda: state.policy.terminal_mode == PermissionMode.UNATTENDED, desc="relaxed terminal")

        # The same browser session reconnecting proves its key: nothing is reset
        ext_again, auth_again = await _extension(ws_url, token, key1, client_id="bg:same-session")
        assert auth_again["control_status"] == "proven" and auth_again["policy_reset"] is False
        assert auth_again["terminal_mode"] == "unattended"
        await ext_again.close()
        await ext1.close()
        await wait_until(lambda: state.extension_ws is None, desc="first browser session gone")

        ws2, auth2, policy2 = await _open(ws_url, token, "bg:new-session", claim=_new_key())
        try:
            assert auth2["control_status"] == "claimed"
            assert auth2["policy_reset"] is True
            assert auth2["policy_mode"] == "strict" and auth2["terminal_mode"] is None
            assert policy2["policy"]["terminal_mode"] is None and "reset" in policy2["notice"]
            assert "terminal" in policy2["notice"]
            assert state.policy.terminal_mode is None
            assert json.loads(cfg.hub_config_path.read_text())["policy"]["terminal_mode"] is None
        finally:
            await ws2.close()


async def test_new_key_reset_clears_session_grants_of_every_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        ext1, _ = await _extension(ws_url, token, _new_key())
        # Strict everywhere, but the side-panel conversation holds a session site grant
        state.policy.source_state(SIDEPANEL_SOURCE_KEY).session_allowed_hosts.add("shop.example.com")
        await ext1.close()
        await wait_until(lambda: state.extension_ws is None, desc="first browser session gone")
        ws2, auth2, policy2 = await _open(ws_url, token, "bg:new-session", claim=_new_key())
        try:
            assert auth2["policy_reset"] is True and "notice" in policy2
            assert state.policy.all_session_allowed_hosts() == set()
        finally:
            await ws2.close()


async def test_hub_restart_first_claim_is_not_a_reset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def _persist(cfg: Any) -> None:
        cfg.config_dir.mkdir(parents=True, exist_ok=True)
        cfg.hub_config_path.write_text(json.dumps({"policy": {"mode": "strict", "terminal_mode": "unattended"}}))

    async with _hub(tmp_path, monkeypatch, before_start=_persist) as (cfg, state, ws_url):
        ws, auth_ok, policy = await _open(ws_url, cfg.load_token(), "bg:after-hub-restart", claim=_new_key())
        try:
            assert auth_ok["control_status"] == "claimed" and auth_ok["policy_reset"] is False
            assert auth_ok["terminal_mode"] == "unattended" and policy["policy"]["terminal_mode"] == "unattended"
            assert "notice" not in policy
        finally:
            await ws.close()


# ---------------------------------------------------------------------------------------------
# Part 5: an approval timeout tells the truth
# ---------------------------------------------------------------------------------------------


async def test_approval_timeout_says_nobody_answered_with_panel_state_and_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch, approval_timeout_seconds=0.2)
    ext = attach_extension(state, {1: SITE}, active=1)
    state.sidepanel_open = False

    res = await state.invoke_browser_tool("browser_navigate", {"url": "https://www.example.org/a"}, source="mcp")
    assert res["ok"] is False
    err = res["error"]
    assert "Action denied by user" not in err and "denied" not in err.lower()
    assert "Nobody answered the approval prompt within 0.2 s" in err
    assert "browser_navigate did not run" in err and "approval_timeout" in err
    assert "No side panel was open when the Hub asked" in err
    assert "Ask first" in err and "terminal sessions follow the side-panel mode" in err
    assert res["approval_timeout"] is True and res["denied_by_user"] is True
    assert [m for m in ext.dispatched if m.get("type") == "tool_invoke"] == [], "nothing ran"
    entry = state._audit_ring[-1]
    assert entry["decision"] == "approval_timeout" and entry["detail"] == "No answer within 0.2 s"
    category, _, hint = classify_issue(tool="browser_navigate", error_text=err, decision="approval_timeout")
    assert category == "APPROVAL_TIMEOUT" and "denied" not in hint.lower()

    # A side panel was open; a separate terminal mode is named as such
    state.sidepanel_open = True
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended", terminal_mode="balanced"))
    res2 = await state.invoke_browser_tool("browser_close_tab", {"tab_id": 1}, source="mcp")
    assert "A side panel was open when the Hub asked" in res2["error"]
    assert "Balanced (the terminal sessions mode)" in res2["error"]

    # Unknown panel state (an older extension never reported it)
    state.sidepanel_open = None
    state.apply_policy_update(PolicyUpdateMsg(mode="strict", terminal_mode="inherit"))
    res3 = await state.invoke_browser_tool(
        "browser_navigate", {"url": "https://www.example.org/b"}, source="sidepanel",
        client_session=state.sidepanel_client_session,
    )
    assert "could not tell whether a side panel was open" in res3["error"]
    assert "Ask first (the side-panel mode)" in res3["error"]


async def test_a_real_deny_keeps_the_denied_wording(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = make_state(tmp_path, monkeypatch)
    attach_extension(state, {1: SITE}, active=1)
    state._request_user_approval = ApprovalRecorder(answer=(False, "denied_by_user"))  # type: ignore[method-assign]
    res = await state.invoke_browser_tool("browser_navigate", {"url": "https://www.example.org/a"}, source="mcp")
    assert res["error"] == "Action denied by user (denied_by_user): browser_navigate"
    assert res["denied_by_user"] is True and "approval_timeout" not in res
    assert state._audit_ring[-1]["detail"] == "User denied action"


async def test_dom_guard_and_local_network_timeouts_tell_the_truth_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hub.protocol import ToolInvokeResult

    state = make_state(tmp_path, monkeypatch, approval_timeout_seconds=0.15)
    state.apply_policy_update(PolicyUpdateMsg(mode="unattended", terminal_mode="autonomous"))
    ext = attach_extension(state, {1: SITE}, active=1)
    state.sidepanel_open = False
    orig_send = ext.send_json

    async def needs_approval(payload: dict[str, Any]) -> None:
        if payload["tool"] == "browser_click_ref" and not payload.get("approved_by_user"):
            ext.sent.append(payload)
            state.resolve_tool_result(ToolInvokeResult(
                request_id=payload["request_id"], ok=False, needs_approval=True,
                resolved_label="Delete everything", current_url=SITE,
            ))
            return
        await orig_send(payload)

    ext.send_json = needs_approval  # type: ignore[method-assign]
    res = await state.invoke_browser_tool("browser_click_ref", {"ref_id": "ref_9"}, source="mcp")
    assert res["ok"] is False and res.get("approval_timeout") is True
    assert "Nobody answered the approval prompt within 0.15 s" in res["error"]
    assert "Smart auto (the terminal sessions mode)" in res["error"]
    assert state._audit_ring[-1]["detail"].startswith("No answer within 0.15 s")

    async def local_stop(payload: dict[str, Any]) -> None:
        ext.sent.append(payload)
        state.resolve_tool_result(ToolInvokeResult(
            request_id=payload["request_id"], ok=False, error="stopped",
            local_network_block={"url": "http://192.168.7.7/", "host_port": "192.168.7.7:80", "ip": "192.168.7.7",
                                 "phase": "commit", "why": "redirect to a private address",
                                 "from_url": "https://www.example.org/r"},
        ))

    ext.send_json = local_stop  # type: ignore[method-assign]
    res2 = await state.invoke_browser_tool("browser_navigate", {"url": "https://www.example.org/r"}, source="mcp")
    assert res2["ok"] is False and res2.get("approval_timeout") is True and res2["local_network_blocked"] is True
    assert "Nobody answered the approval prompt within 0.15 s" in res2["error"]
    assert "Nothing from it was loaded" in res2["error"]
    assert state._audit_ring[-1]["detail"].startswith("No answer within 0.15 s")


async def test_sidepanel_presence_comes_only_from_the_key_verified_extension(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch)
    assert state.sidepanel_open is None

    class _Ws:
        async def send_json(self, payload: dict[str, Any]) -> None:
            pass

    ext_ws, other_ws = _Ws(), _Ws()
    state.extension_ws = ext_ws  # type: ignore[assignment]
    await _dispatch_ws_message(state, other_ws, "client", "sidepanel_presence", {"type": "sidepanel_presence", "open": True})  # type: ignore[arg-type]
    assert state.sidepanel_open is None
    await _dispatch_ws_message(state, ext_ws, "extension", "sidepanel_presence", {"type": "sidepanel_presence", "open": True})  # type: ignore[arg-type]
    assert state.sidepanel_open is True
    await _dispatch_ws_message(state, ext_ws, "extension", "sidepanel_presence", {"type": "sidepanel_presence", "open": False})  # type: ignore[arg-type]
    assert state.sidepanel_open is False


async def test_auto_downgrade_notice_names_the_slot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = make_state(tmp_path, monkeypatch)
    state.apply_policy_update(PolicyUpdateMsg(mode="autonomous", terminal_mode="autonomous"))
    attach_extension(state, {1: SITE}, active=1)
    seen: list[dict[str, Any]] = []

    async def spy(payload: dict[str, Any]) -> None:
        seen.append(payload)

    state.broadcast_to_ui = spy  # type: ignore[method-assign]
    for _ in range(3):
        res = await state.invoke_browser_tool("browser_navigate", {"url": "https://1password.com/"}, source="mcp")
        assert res["ok"] is False
    notice = next(p for p in seen if p.get("type") == "policy_state" and p.get("notice"))
    assert notice["auto_downgraded"] == "terminal_mode"
    assert "terminal sessions" in notice["notice"]
    assert notice["policy"]["terminal_mode"] == "strict" and notice["policy"]["mode"] == "autonomous"
    assert json.loads(state.config.hub_config_path.read_text())["policy"]["terminal_mode"] == "strict"
