"""H1: approvals for element tools show facts read from the page and are bound to that element.

The Hub must read the exact target element(s) from the page (``__internal_describe_target``)
BEFORE it asks the user, show those facts on the card separately from the agent's own words,
fail closed when the page cannot be read, and send the binding hash(es) with the approved call.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

import hub.tool_dispatcher as dispatcher
from hub.protocol import PolicyUpdateMsg
from tests._helpers import wait_until
from tests.test_chaos_and_edge_cases import _connect_authed_ws, _running_hub

pytestmark = pytest.mark.integration

PAGE_URL = "https://shop.example.com/cart"


def _targets_reply(msg: dict[str, Any], targets: list[dict[str, Any]]) -> str:
    return json.dumps(
        {
            "type": "tool_result",
            "request_id": msg["request_id"],
            "ok": True,
            "result": {"targets": targets, "url": PAGE_URL},
            "current_url": PAGE_URL,
        }
    )


def _ok_reply(msg: dict[str, Any]) -> str:
    return json.dumps(
        {
            "type": "tool_result",
            "request_id": msg["request_id"],
            "ok": True,
            "result": {"clicked": True},
            "current_url": PAGE_URL,
        }
    )


async def _sync_tab(ws: Any, state: Any) -> None:
    await ws.send(
        json.dumps({"type": "tab_state_sync", "full_replace": True, "active_tab_id": 4, "tabs": {"4": PAGE_URL}})
    )
    await wait_until(lambda: state._active_tab_id == 4, desc="tab_state_sync")


async def _drive(ws: Any, describe_handler: Any, decision: str, log: list[dict[str, Any]]) -> None:
    """Fake extension + side panel: answers describe via ``describe_handler``, acts on others."""
    while True:
        msg = json.loads(await ws.recv())
        if msg.get("type") == "tool_invoke":
            log.append(msg)
            if msg["tool"] == "__internal_describe_target":
                reply = describe_handler(msg)
                if reply is not None:
                    await ws.send(reply)
            else:
                await ws.send(_ok_reply(msg))
        elif msg.get("type") == "approval_request":
            log.append(msg)
            await ws.send(
                json.dumps(
                    {
                        "type": "approval_decision",
                        "approval_id": msg["approval_id"],
                        "decision": decision,
                        "host": msg.get("host"),
                    }
                )
            )


async def _run(state: Any, ws: Any, tool: str, args: dict[str, Any], describe_handler: Any, decision: str = "approve_once"):
    log: list[dict[str, Any]] = []
    driver = asyncio.create_task(_drive(ws, describe_handler, decision, log))
    try:
        res = await asyncio.wait_for(state.invoke_browser_tool(tool, args), timeout=8.0)
    finally:
        driver.cancel()
        await asyncio.gather(driver, return_exceptions=True)
    return res, log


async def test_strict_click_card_shows_page_facts_and_click_is_bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="strict"))
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:bind1")
        try:
            await _sync_tab(ws, state)
            pay = {"ref": "ref_7", "role": "button", "tag": "button", "name": "Pay $1000", "text": "Pay $1000",
                   "binding_hash": "a1b2c3d4e5f60718"}
            res, log = await _run(
                state,
                ws,
                "browser_click_ref",
                {"tab_id": 4, "ref_id": "ref_7", "ref_label": "Close the popup", "action_summary": "Close the popup"},
                lambda m: _targets_reply(m, [pay]),
            )
            assert res["ok"] is True
            kinds = [m["tool"] if m["type"] == "tool_invoke" else m["type"] for m in log]
            # Page is read first, then the user is asked, then the bound click runs.
            assert kinds == ["__internal_describe_target", "approval_request", "browser_click_ref"], kinds
            describe, card, click = log
            assert describe["args"]["tool"] == "browser_click_ref"
            assert describe["args"]["args"]["ref_id"] == "ref_7"
            assert card["targets"][0]["name"] == "Pay $1000"
            assert card["targets"][0]["role"] == "button"
            assert card["host"] == "shop.example.com"
            # The agent's words are separate, and no longer mixed into the policy reason.
            assert card["agent_summary"] == "Close the popup"
            assert "Close the popup" not in card["reason"]
            assert click["approved_by_user"] is True
            assert click["args"]["_expected_binding_hash"] == "a1b2c3d4e5f60718"
            assert click["args"]["_expected_bindings"] == ["a1b2c3d4e5f60718"]
        finally:
            await ws.close()


@pytest.mark.parametrize(
    "case",
    ["extension_error", "no_binding_hash", "empty_targets", "timeout"],
)
async def test_unreadable_target_fails_closed_without_asking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    monkeypatch.setattr(dispatcher, "_DESCRIBE_TIMEOUT_SECONDS", 0.5)

    def handler(msg: dict[str, Any]) -> str | None:
        if case == "extension_error":
            return json.dumps(
                {"type": "tool_result", "request_id": msg["request_id"], "ok": False,
                 "error": "Element ref_7 not found or detached. Run browser_read_page again."}
            )
        if case == "no_binding_hash":
            return _targets_reply(msg, [{"ref": "ref_7", "role": "button", "name": "Pay"}])
        if case == "empty_targets":
            return _targets_reply(msg, [])
        return None  # timeout: an extension that never answers (or does not know the tool)

    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="strict"))
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:bind2")
        try:
            await _sync_tab(ws, state)
            res, log = await _run(state, ws, "browser_click_ref", {"tab_id": 4, "ref_id": "ref_7"}, handler)
            assert res["ok"] is False
            assert "could not be read from the page" in res["error"]
            assert "nothing was done" in res["error"]
            kinds = [m["tool"] if m["type"] == "tool_invoke" else m["type"] for m in log]
            assert kinds == ["__internal_describe_target"], kinds
            assert not state._pending_tools and not state._pending_approvals
            assert any(e["decision"] == "target_unreadable" for e in state._audit_ring)
        finally:
            await ws.close()


async def test_long_page_names_are_cut_with_ellipsis_never_dropped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    long_name = "Pay $1000 " + "x" * 400
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="strict"))
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:bind3")
        try:
            await _sync_tab(ws, state)
            target = {"ref": "ref_2", "role": "button", "name": long_name, "text": long_name,
                      "aria_label": "y" * 300, "binding_hash": "0011223344556677"}
            res, log = await _run(
                state, ws, "browser_click_ref", {"tab_id": 4, "ref_id": "ref_2"}, lambda m: _targets_reply(m, [target])
            )
            assert res["ok"] is True
            card = next(m for m in log if m["type"] == "approval_request")
            fact = card["targets"][0]
            assert fact["name"].startswith("Pay $1000 ")
            assert fact["name"].endswith("…") and len(fact["name"]) == 160
            assert fact["text"].endswith("…") and len(fact["text"]) == 200
            assert fact["aria_label"].endswith("…")
        finally:
            await ws.close()


async def test_form_input_binds_every_field_and_agent_hashes_are_stripped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="strict"))
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:bind4")
        try:
            await _sync_tab(ws, state)
            fields = [
                {"ref": "ref_1", "role": "textbox", "name": "Name", "binding_hash": "1111111111111111"},
                {"ref": "ref_2", "role": "textbox", "name": "Amount", "binding_hash": "2222222222222222"},
            ]
            res, log = await _run(
                state,
                ws,
                "browser_form_input",
                {
                    "tab_id": 4,
                    "fields": [{"ref_id": "ref_1", "value": "A"}, {"ref_id": "ref_2", "value": "5"}],
                    # An agent cannot pre-fill the binding: the Hub only uses its own page read.
                    "_expected_bindings": ["ffffffffffffffff", "eeeeeeeeeeeeeeee"],
                    "_expected_binding_hash": "ffffffffffffffff",
                },
                lambda m: _targets_reply(m, fields),
            )
            assert res["ok"] is True
            describe = next(m for m in log if m["type"] == "tool_invoke" and m["tool"] == "__internal_describe_target")
            assert "_expected_bindings" not in describe["args"]["args"]
            act = next(m for m in log if m["type"] == "tool_invoke" and m["tool"] == "browser_form_input")
            assert act["args"]["_expected_bindings"] == ["1111111111111111", "2222222222222222"]
            assert "_expected_binding_hash" not in act["args"]
        finally:
            await ws.close()


async def test_unapproved_dispatch_never_forwards_agent_supplied_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _running_hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        state.apply_policy_update(PolicyUpdateMsg(mode="autonomous"))
        ws = await _connect_authed_ws(ws_url, cfg.load_token(), client_id="bg:bind5")
        try:
            await _sync_tab(ws, state)
            res, log = await _run(
                state,
                ws,
                "browser_click_ref",
                {"tab_id": 4, "ref_id": "ref_3", "_expected_binding_hash": "abababababababab"},
                lambda m: _targets_reply(m, []),
            )
            assert res["ok"] is True
            act = next(m for m in log if m["type"] == "tool_invoke" and m["tool"] == "browser_click_ref")
            assert act["approved_by_user"] is False
            assert "_expected_binding_hash" not in act["args"]
        finally:
            await ws.close()
