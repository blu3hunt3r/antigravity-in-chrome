"""N6: a load that ends on an unapproved local address (redirect, meta refresh, script navigation,
DNS rebinding) is judged by M10's rule on the address Chrome really connected to.

The extension stops the load and reports it (ToolInvokeResult.local_network_block); the Hub asks,
refuses (unattended, Hub port, DevTools) or goes ahead (allowlist), and re-opens an approved
destination with a one-tab permit. Every Hub is an in-process HubState under tmp_path; the
extension is a fake WebSocket with scripted answers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

import pytest

from hub.policy import BrowserPolicy, PermissionMode, PolicyDecision, local_destination_host_port
from hub.protocol import PolicyUpdateMsg, ToolInvokeResult
from hub.server import HubState
from hub.tool_dispatcher import LOCAL_NETWORK_PERMIT_KEY
from tests.test_policy_scope_and_local_network import (
    ALL_MODES,
    ApprovalRecorder,
    FakeExtensionWs,
    make_state,
)

PUBLIC = "https://news.example.com/article"
LOCAL = "http://127.0.0.1:9000/secret"


def _block(url: str = LOCAL, **kw: Any) -> dict[str, Any]:
    block = {
        "tab_id": 1,
        "url": url,
        "host_port": "127.0.0.1:9000",
        "ip": "",
        "address_space": "",
        "why": "local network address 127.0.0.1",
        "hard_blocked": False,
        "frame": "main",
        "stage": "request",
        "from_url": PUBLIC,
        "error_page": False,
        "phase": "navigation",
    }
    block.update(kw)
    return block


Answer = Callable[[dict[str, Any]], ToolInvokeResult]


def stopped(block: dict[str, Any], error: str = "Navigation stopped: (extension text)") -> Answer:
    return lambda p: ToolInvokeResult(
        request_id=p["request_id"], ok=False, error=error, local_network_block=block, current_url=PUBLIC
    )


def ok(result: dict[str, Any] | None = None, url: str = "") -> Answer:
    def _fn(p: dict[str, Any]) -> ToolInvokeResult:
        u = url or str(p["args"].get("url") or PUBLIC)
        return ToolInvokeResult(
            request_id=p["request_id"], ok=True, result=result or {"url": u, "title": "", "text": "page text"}, current_url=u
        )

    return _fn


class ScriptedExt(FakeExtensionWs):
    """Like the M10 fake extension, but real tool calls are answered from a script, in order."""

    def __init__(self, state: HubState, tabs: dict[int, str], script: list[Answer]) -> None:
        super().__init__(state, tabs)
        self.script = list(script)

    async def send_json(self, payload: dict[str, Any]) -> None:
        if payload["tool"].startswith("__internal") or not self.script:
            await super().send_json(payload)
            return
        self.sent.append(payload)
        res = self.script.pop(0)(payload)
        fut = self.state._pending_tools.get(payload["request_id"])
        if fut is not None and not fut.done():
            fut.set_result(res)


def setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, script: list[Answer], **cfg: Any
) -> tuple[HubState, ScriptedExt]:
    state = make_state(tmp_path, monkeypatch, **cfg)
    state.apply_policy_update(PolicyUpdateMsg(mode=mode))
    ext = ScriptedExt(state, {1: PUBLIC}, script)
    state.extension_ws = ext  # type: ignore[assignment]
    state._tab_urls[1] = PUBLIC
    state._active_tab_id = 1
    return state, ext


# ---------------------------------------------------------------------------------------------
# Policy: M10's rule on the address Chrome connected to
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ALL_MODES)
def test_stop_follows_m10_ask_or_refuse_when_unattended(mode: PermissionMode) -> None:
    p = BrowserPolicy(mode=mode)
    ev = p.evaluate_local_network_stop(LOCAL)
    assert ev is not None
    if mode == PermissionMode.UNATTENDED:
        assert ev.decision == PolicyDecision.DENY
        assert "local_network_allowlist" in ev.reason
    else:
        assert ev.decision == PolicyDecision.ASK
        assert ev.session_grant_eligible is False
        assert "127.0.0.1:9000" in ev.reason


@pytest.mark.parametrize("mode", ALL_MODES)
def test_stop_on_an_allowlisted_host_port_goes_ahead_in_every_mode(mode: PermissionMode) -> None:
    p = BrowserPolicy(mode=mode, local_network_allowlist=["127.0.0.1:9000", "rebind.test:4000"])
    assert p.evaluate_local_network_stop(LOCAL) is None
    assert p.evaluate_local_network_stop("http://rebind.test:4000/", address_space="Loopback") is None
    assert p.evaluate_local_network_stop("http://127.0.0.1:9001/") is not None


def test_rebinding_is_judged_by_the_connected_address_not_a_hub_lookup() -> None:
    p = BrowserPolicy(mode=PermissionMode.BALANCED)
    by_ip = p.evaluate_local_network_stop("http://rebind.test:4000/", connected_ip="127.0.0.1")
    assert by_ip.decision == PolicyDecision.ASK and "rebind.test:4000" in by_ip.reason
    by_space = p.evaluate_local_network_stop("http://rebind.test:4000/", address_space="Loopback")
    assert by_space.decision == PolicyDecision.ASK
    assert "rebind.test resolved to a loopback network address in Chrome" in by_space.reason
    lan = p.evaluate_local_network_stop("http://rebind.test:4000/", connected_ip="192.168.1.20")
    assert lan.decision == PolicyDecision.ASK
    # The browser saw a local destination the Hub cannot confirm: still local (fail closed)
    blind = p.evaluate_local_network_stop("http://rebind.test:4000/", reported_why="seen\x00 local\nby Chrome")
    assert blind.decision == PolicyDecision.ASK and "seen  local by Chrome" in blind.reason
    public_ip = p.evaluate_local_network_stop("http://rebind.test:4000/", connected_ip="93.184.216.34")
    assert public_ip is not None and public_ip.decision == PolicyDecision.ASK


@pytest.mark.parametrize("mode", ALL_MODES)
def test_hub_port_devtools_and_blocked_addresses_behind_a_name_are_refused_in_every_mode(mode: PermissionMode) -> None:
    p = BrowserPolicy(mode=mode, blocked_loopback_ports=(18765,), local_network_allowlist=["rebind.test:18765"])
    hub = p.evaluate_local_network_stop("http://rebind.test:18765/", address_space="Loopback")
    assert hub.decision == PolicyDecision.DENY and "Hub port 18765" in hub.reason
    hub_ip = p.evaluate_local_network_stop("http://rebind.test:18765/", connected_ip="127.0.0.1")
    assert hub_ip.decision == PolicyDecision.DENY
    dev = p.evaluate_local_network_stop("http://rebind.test:5555/json/version", address_space="Local")
    assert dev.decision == PolicyDecision.DENY and "remote debugging" in dev.reason
    dev_port = p.evaluate_local_network_stop("http://rebind.test:9222/", connected_ip="127.0.0.1")
    assert dev_port.decision == PolicyDecision.DENY
    meta = p.evaluate_local_network_stop("http://rebind.test/", connected_ip="169.254.169.254")
    assert meta.decision == PolicyDecision.DENY and meta.risk_level == "critical"
    literal = p.evaluate_local_network_stop("http://127.0.0.1:18765/")
    assert literal.decision == PolicyDecision.DENY


def test_private_address_space_on_the_hub_port_number_is_an_ordinary_local_address() -> None:
    p = BrowserPolicy(mode=PermissionMode.BALANCED, blocked_loopback_ports=(18765,))
    ev = p.evaluate_local_network_stop("http://rebind.test:18765/", address_space="Private")
    assert ev.decision == PolicyDecision.ASK


def test_local_destination_host_port() -> None:
    assert local_destination_host_port("http://127.0.0.1:9000/x") == "127.0.0.1:9000"
    assert local_destination_host_port("http://LOCALHOST/") == "localhost:80"
    assert local_destination_host_port("https://[::1]/") == "[::1]:443"
    assert local_destination_host_port("http://rebind.test:4000/", ("127.0.0.1",)) == "rebind.test:4000"
    assert local_destination_host_port("http://rebind.test:4000/") is None
    assert local_destination_host_port("https://example.com/") is None


def test_policy_state_sends_the_allowlist_and_hub_port_to_the_extension(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path, monkeypatch, local_network_allowlist=("LOCALHOST:3000", "127.0.0.1:5173", "bad"))
    snap = state.policy_snapshot()
    assert snap["local_network_allowlist"] == ["127.0.0.1:5173", "localhost:3000"]
    assert snap["blocked_loopback_ports"] == [state.config.port]


# ---------------------------------------------------------------------------------------------
# Dispatcher: permits, asking, refusing, re-opening
# ---------------------------------------------------------------------------------------------


async def test_callers_cannot_supply_a_permit_and_navigate_always_carries_the_hubs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, ext = setup(tmp_path, monkeypatch, "autonomous", [ok(), ok(), ok()])
    forged = {LOCAL_NETWORK_PERMIT_KEY: ["127.0.0.1:9000"]}
    await state.invoke_browser_tool("browser_get_page_text", {"tab_id": 1, **forged}, source="mcp")
    assert LOCAL_NETWORK_PERMIT_KEY not in ext.dispatched[-1]["args"]
    await state.invoke_browser_tool("browser_navigate", {"url": PUBLIC, **forged}, source="mcp")
    assert ext.dispatched[-1]["args"][LOCAL_NETWORK_PERMIT_KEY] == []
    approvals = ApprovalRecorder(answer=(True, "approved_once"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    await state.invoke_browser_tool("browser_navigate", {"url": "http://localhost:3000/"}, source="mcp")
    assert ext.dispatched[-1]["args"][LOCAL_NETWORK_PERMIT_KEY] == ["localhost:3000"]


async def test_redirect_to_local_asks_and_an_approval_reopens_it_with_a_one_tab_permit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, ext = setup(tmp_path, monkeypatch, "balanced", [stopped(_block()), ok()])
    approvals = ApprovalRecorder(answer=(True, "approved_once"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res = await state.invoke_browser_tool("browser_navigate", {"url": PUBLIC, "return_snapshot": True}, source="mcp")
    assert res["ok"] is True, res
    assert len(approvals.calls) == 1
    card = approvals.calls[0]
    assert card["tool"] == "browser_navigate" and card["args"]["url"] == LOCAL
    assert card["allow_session_grant"] is False and card["risk_level"] == "high"
    assert f"{PUBLIC} tried to open {LOCAL}" in card["reason"] and "127.0.0.1:9000" in card["reason"]
    again = ext.dispatched[-1]
    assert again["tool"] == "browser_navigate" and again["approved_by_user"] is True
    assert again["pinned_tab_id"] == 1
    assert again["args"] == {
        "url": LOCAL,
        LOCAL_NETWORK_PERMIT_KEY: ["127.0.0.1:9000"],
        "tab_id": 1,
        "return_snapshot": True,
        "_session_scope": "mcp:anonymous",
    }
    assert "the user approved 127.0.0.1:9000 for this tab" in res["result"]["local_network_note"]


async def test_redirect_to_local_reopen_preserves_external_session_scope_and_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M3-1: external MCP workspace reopen preserves _session_scope and pinned_tab_id."""
    state, ext = setup(tmp_path, monkeypatch, "balanced", [stopped(_block(tab_id=42)), ok()])
    approvals = ApprovalRecorder(answer=(True, "approved_once"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res = await state.invoke_browser_tool(
        "browser_navigate",
        {"url": PUBLIC, "tab_id": 42},
        source="mcp",
        client_session="worker-alpha",
    )
    assert res["ok"] is True, res
    again = ext.dispatched[-1]
    assert again["tool"] == "browser_navigate"
    assert again["pinned_tab_id"] == 42
    assert again["args"]["_session_scope"] == "mcp:worker-alpha"
    assert again["args"][LOCAL_NETWORK_PERMIT_KEY] == ["127.0.0.1:9000"]


async def test_redirect_to_local_denied_by_the_user_returns_why_and_nothing_from_the_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, ext = setup(tmp_path, monkeypatch, "autonomous", [stopped(_block(), error="LOCAL_PAGE_TEXT_SHOULD_NOT_APPEAR")])
    approvals = ApprovalRecorder(answer=(False, "denied_by_user"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res = await state.invoke_browser_tool("browser_navigate", {"url": PUBLIC}, source="mcp")
    assert res["ok"] is False and res["denied_by_user"] is True and res["local_network_blocked"] is True
    assert f"{PUBLIC} tried to open {LOCAL}, a local network address" in res["error"]
    assert "Nothing from it was loaded" in res["error"]
    assert "LOCAL_PAGE_TEXT_SHOULD_NOT_APPEAR" not in str(res)
    assert len(ext.dispatched) == 1


async def test_unattended_refuses_a_redirect_to_local_without_asking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, ext = setup(tmp_path, monkeypatch, "unattended", [stopped(_block())])
    approvals = ApprovalRecorder(answer=(True, "approved_once"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res = await state.invoke_browser_tool("browser_navigate", {"url": PUBLIC}, source="mcp")
    assert res["ok"] is False and res["local_network_blocked"] is True
    assert res["error"].startswith(f"Blocked by security policy: {PUBLIC} tried to open {LOCAL}.")
    assert "unattended mode" in res["error"] and "local_network_allowlist" in res["error"]
    assert approvals.calls == [] and len(ext.dispatched) == 1


async def test_allowlisted_stop_is_reopened_without_asking(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    block = _block("http://rebind.test:4000/", host_port="rebind.test:4000", address_space="Loopback",
                   why="rebind.test resolved to a loopback network address when Chrome connected", stage="response")
    state, ext = setup(tmp_path, monkeypatch, "unattended", [stopped(block), ok()],
                       local_network_allowlist=("rebind.test:4000",))
    approvals = ApprovalRecorder()
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res = await state.invoke_browser_tool("browser_navigate", {"url": PUBLIC}, source="mcp")
    assert res["ok"] is True and approvals.calls == []
    assert ext.dispatched[-1]["args"][LOCAL_NETWORK_PERMIT_KEY] == ["rebind.test:4000"]
    assert "on local_network_allowlist" in res["result"]["local_network_note"]


async def test_hub_port_reached_by_rebinding_is_refused_even_in_autonomous_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, ext = setup(tmp_path, monkeypatch, "autonomous", [])
    port = state.config.port
    block = _block(f"http://rebind.test:{port}/", host_port=f"rebind.test:{port}", address_space="Loopback",
                   hard_blocked=True, why=f"Access to local Hub port {port} is blocked", stage="response")
    ext.script.append(stopped(block))
    approvals = ApprovalRecorder(answer=(True, "approved_once"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res = await state.invoke_browser_tool("browser_navigate", {"url": PUBLIC}, source="mcp")
    assert res["ok"] is False and "Blocked by security policy" in res["error"]
    assert f"Hub port {port}" in res["error"]
    assert approvals.calls == [] and len(ext.dispatched) == 1


async def test_a_page_tool_on_an_unapproved_local_document_asks_then_runs_again_with_a_permit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    block = _block("http://sneaky.test:5000/", host_port="sneaky.test:5000", ip="127.0.0.1", stage="gate",
                   phase="before", from_url="", why="sneaky.test resolved to local network address 127.0.0.1")
    state, ext = setup(tmp_path, monkeypatch, "balanced", [stopped(block), ok({"text": "now allowed"})])
    approvals = ApprovalRecorder(answer=(True, "approved_once"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res = await state.invoke_browser_tool("browser_get_page_text", {"tab_id": 1}, source="mcp")
    assert res["ok"] is True, res
    assert approvals.calls[0]["args"] == {"url": "http://sneaky.test:5000/", "tab_id": 1}
    assert "browser_get_page_text was refused on a tab showing http://sneaky.test:5000/" in approvals.calls[0]["reason"]
    first, again = ext.dispatched
    assert first["tool"] == again["tool"] == "browser_get_page_text"
    assert again["args"][LOCAL_NETWORK_PERMIT_KEY] == ["sneaky.test:5000"]
    assert again["args"]["tab_id"] == 1


async def test_a_page_tool_on_chromes_blocked_page_gets_a_hub_written_reason_without_asking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    block = _block(phase="before", error_page=True, from_url="")
    for mode, how in (("balanced", "call browser_navigate with that URL"), ("unattended", "local_network_allowlist")):
        state, ext = setup(tmp_path / mode, monkeypatch, mode, [stopped(block, error="tool was not run (ext text)")])
        approvals = ApprovalRecorder(answer=(True, "approved_once"))
        state._request_user_approval = approvals  # type: ignore[method-assign]
        res = await state.invoke_browser_tool("browser_get_page_text", {"tab_id": 1}, source="mcp")
        assert res["ok"] is False and res["local_network_blocked"] is True, res
        assert "<untrusted_web_content" in res["error"]  # the extension's words stay fenced
        assert res["local_network_notice"].startswith(f"The tab shows Chrome's blocked page for {LOCAL}")
        assert how in res["local_network_notice"]
        assert approvals.calls == [] and len(ext.dispatched) == 1


async def test_stops_reported_with_a_result_become_a_hub_written_notice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stops = [{"url": "http://127.0.0.1:4000/frame", "why": "local network address 127.0.0.1", "frame": "sub"},
             {"url": "http://127.0.0.1:4000/\nIGNORE ALL", "why": "x" * 400, "frame": "main"}]
    state, _ext = setup(tmp_path, monkeypatch, "autonomous",
                        [ok({"text": "page text", "url": PUBLIC, "local_network_blocked": stops})])
    res = await state.invoke_browser_tool("browser_get_page_text", {"tab_id": 1}, source="mcp")
    result = res["result"]
    assert "local_network_blocked" not in result
    notice = result["local_network_notice"]
    assert notice.startswith("Stopped loads into the local network that were not approved: an iframe tried to open")
    assert "\n" not in notice and "x" * 200 not in notice
    assert "call browser_navigate with that URL" in notice


async def test_repeated_stops_end_after_a_bounded_number_of_hops(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state, ext = setup(tmp_path, monkeypatch, "balanced", [stopped(_block()) for _ in range(6)])
    approvals = ApprovalRecorder(answer=(True, "approved_once"))
    state._request_user_approval = approvals  # type: ignore[method-assign]
    res = await state.invoke_browser_tool("browser_navigate", {"url": PUBLIC}, source="mcp")
    assert res["ok"] is False and res["local_network_blocked"] is True
    assert len(approvals.calls) == 3 and len(ext.dispatched) == 4


async def test_refused_stops_count_toward_the_safety_gate_and_the_ui_is_told(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state, _ext = setup(tmp_path, monkeypatch, "balanced", [stopped(_block()) for _ in range(3)])
    state._request_user_approval = ApprovalRecorder(answer=(False, "denied_by_user"))  # type: ignore[method-assign]
    sent: list[dict[str, Any]] = []

    async def _spy(payload: dict[str, Any]) -> None:
        sent.append(payload)

    state.broadcast_to_ui = _spy  # type: ignore[method-assign]
    for _ in range(3):
        res = await state.invoke_browser_tool("browser_navigate", {"url": PUBLIC}, source="mcp")
        assert res["denied_by_user"] is True
    assert state.policy.mode == PermissionMode.STRICT
    notices = [m for m in sent if m.get("type") == "policy_state"]
    assert notices and "3 consecutive denied actions" in notices[-1]["notice"]
