"""Unit tests for Phase 2: SessionTabRouter, epoch/seq tab_state_sync, structured error_code,
and per-scope terminal_consecutive_blocks isolation.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from hub.config import HubConfig
from hub.pipeline.session_tabs import SessionTabRouter, apply_tab_state_sync, reset_tab_state
from hub.pipeline.target_stage import describe_action_targets, resolve_target_tab, sync_tab_url_cache
from hub.policy import BrowserPolicy, PermissionMode
from hub.protocol import ToolInvokeResult
from hub.server import HubState
from hub.tool_dispatcher import invoke_browser_tool


def _make_state(tmp_path: Path) -> HubState:
    cfg = HubConfig(
        config_dir=tmp_path / "cfg",
        runtime_dir=tmp_path / "rt",
    )
    return HubState(cfg)


def test_epoch_reset_and_monotonic_seq_drop():
    router = SessionTabRouter()
    assert router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 5,
            "full_replace": True,
            "active_tab_id": 10,
            "active_by_window": {"1": 10},
            "tabs": {"10": "https://user.example/", "20": "https://a.example/"},
            "tab_owners": {"20": "mcp:sessA"},
        }
    )
    router.chat_tab_ids["chat_1"] = 10
    router.session_active_tab_ids["mcp:sessA"] = 20
    router.tab_viewport_state[20] = {"cssW": 1280, "cssH": 800}
    router.tab_layout_dirty_ts[20] = 123.4

    # Out-of-order / stale seq inside same epoch MUST be dropped
    assert (
        router.apply_sync(
            {
                "epoch": "ep-1",
                "seq": 4,
                "tabs": {"10": "https://stale.example/"},
                "active_tab_id": 99,
            }
        )
        is False
    )
    assert router.tab_urls[10] == "https://user.example/"
    assert router.active_tab_id == 10

    # Duplicate seq also dropped
    assert router.apply_sync({"epoch": "ep-1", "seq": 5, "tabs": {"10": "https://dup.example/"}}) is False
    assert router.tab_urls[10] == "https://user.example/"

    # New epoch (SW restart) resets ALL 7 caches in place and accepts seq=1
    tab_urls_ref = router.tab_urls
    chat_tabs_ref = router.chat_tab_ids
    session_tabs_ref = router.session_active_tab_ids
    assert (
        router.apply_sync(
            {
                "epoch": "ep-2",
                "seq": 1,
                "full_replace": True,
                "active_tab_id": 30,
                "tabs": {"30": "https://fresh.example/"},
                "tab_owners": {},
            }
        )
        is True
    )
    assert router.tab_urls is tab_urls_ref
    assert router.chat_tab_ids is chat_tabs_ref
    assert router.session_active_tab_ids is session_tabs_ref
    assert router.tab_urls == {30: "https://fresh.example/"}
    assert router.tab_owners == {}
    assert router.chat_tab_ids == {}
    assert router.session_active_tab_ids == {}
    assert router.tab_viewport_state == {}
    assert router.tab_layout_dirty_ts == {}
    assert router.active_tab_id == 30


def test_inflight_tool_result_cannot_resurrect_closed_tab():
    router = SessionTabRouter()
    router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "active_tab_id": 10,
            "tabs": {"10": "https://user.example/", "42": "https://work.example/"},
            "tab_owners": {"42": "mcp:sessA"},
        }
    )
    baseline_seq = router.last_seq  # 1

    # While tool call on tab 42 was in flight, tab 42 was closed (seq=2)
    router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 2,
            "tabs": {"42": None},
            "tab_owners": {"42": None},
        }
    )
    assert 42 not in router.tab_urls
    assert 42 not in router.tab_owners

    # Now the stale in-flight tool_result returns for tab 42
    res = ToolInvokeResult(
        request_id="req-1",
        ok=True,
        result={"tab_id": 42, "viewport": {"width": 1200, "height": 800}},
        current_url="https://work.example/after",
    )
    router.sync_tool_result(
        "browser_navigate",
        {"url": "https://work.example/after", "new_tab": True},
        res,
        source_key="mcp:sessA",
        baseline_seq=baseline_seq,
    )
    assert 42 not in router.tab_urls
    assert 42 not in router.tab_viewport_state
    assert router.session_active_tab_ids.get("mcp:sessA") != 42


def test_reconnect_clears_all_session_and_chat_caches(tmp_path: Path):
    state = _make_state(tmp_path)
    apply_tab_state_sync(
        state,
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "active_tab_id": 5,
            "tabs": {"5": "https://a.example/", "6": "https://b.example/"},
            "tab_owners": {"6": "mcp:sessA"},
        },
    )
    state._chat_tab_ids["chat_1"] = 5
    state._session_active_tab_ids["mcp:sessA"] = 6
    state._tab_viewport_state[6] = {"cssW": 800}
    state._tab_layout_dirty_ts[6] = 10.0

    reset_tab_state(state)
    assert state._tab_urls == {}
    assert state._tab_owners == {}
    assert state._active_tab_id is None
    assert state._chat_tab_ids == {}
    assert state._session_active_tab_ids == {}
    assert state._tab_viewport_state == {}
    assert state._tab_layout_dirty_ts == {}


@pytest.mark.asyncio
async def test_mcp_probe_does_not_poison_global_active_tab_id(tmp_path: Path):
    state = _make_state(tmp_path)
    apply_tab_state_sync(
        state,
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "active_tab_id": 10,
            "tabs": {"10": "https://user.example/", "55": "https://mcp-a.example/"},
            "tab_owners": {"55": "mcp:sessA"},
        },
    )
    # Mark tab 10 owned by sidepanel:chat1 so sessA must live-probe instead of reusing tab 10
    apply_tab_state_sync(
        state,
        {
            "epoch": "ep-1",
            "seq": 2,
            "tab_owners": {"10": "sidepanel:chat1"},
        },
    )

    async def fake_fetch_live_tab(tab_id, *, source_key=None, source=None):
        assert source_key == "mcp:sessA"
        return 55, "https://mcp-a.example/"

    state._fetch_live_tab = fake_fetch_live_tab  # type: ignore[method-assign]
    tid, url, cache_hit = await resolve_target_tab(
        state, None, source_key="mcp:sessA", source="mcp"
    )
    assert tid == 55
    assert url == "https://mcp-a.example/"
    assert cache_hit is False
    # Global _active_tab_id MUST remain the user's tab (10), NOT sessA's isolated tab (55)!
    assert state._active_tab_id == 10
    assert state._session_active_tab_ids.get("mcp:sessA") == 55


def test_per_scope_terminal_consecutive_blocks_isolated():
    pol = BrowserPolicy(
        mode=PermissionMode.AUTONOMOUS,
        terminal_mode=PermissionMode.AUTONOMOUS,
        auto_downgrade_threshold=3,
    )
    # Two blocks on sessA and two blocks on sessB must NOT combine to downgrade terminal_mode
    assert pol.record_block("mcp:sessA") is False
    assert pol.record_block("mcp:sessA") is False
    assert pol.record_block("mcp:sessB") is False
    assert pol.record_block("mcp:sessB") is False
    assert pol.terminal_mode == PermissionMode.AUTONOMOUS
    assert pol.terminal_consecutive_blocks == 2

    # Allow on sessA resets sessA only; sessB still at 2
    pol.record_allow("mcp:sessA")
    assert pol.terminal_consecutive_blocks_by_scope.get("mcp:sessA", 0) == 0
    assert pol.terminal_consecutive_blocks_by_scope.get("mcp:sessB") == 2

    # Third consecutive block on sessB downgrades terminal_mode and clears all scopes
    assert pol.record_block("mcp:sessB") is True
    assert pol.terminal_mode == PermissionMode.STRICT
    assert pol.terminal_consecutive_blocks == 0
    assert pol.terminal_consecutive_blocks_by_scope == {}


@pytest.mark.asyncio
async def test_session_isolation_denied_error_code_does_not_count_as_policy_block(tmp_path: Path):
    state = _make_state(tmp_path)
    state.policy.mode = PermissionMode.AUTONOMOUS
    state.policy.terminal_mode = PermissionMode.AUTONOMOUS
    apply_tab_state_sync(
        state,
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "active_tab_id": 10,
            "tabs": {"10": "https://other.example/"},
        },
    )

    class _FakeWs:
        async def send_json(self, payload: dict):
            req_id = payload["request_id"]
            fut = state._pending_tools[req_id]
            fut.set_result(
                ToolInvokeResult(
                    request_id=req_id,
                    ok=False,
                    error="Extension security policy: tab 10 belongs to another session",
                    error_code="session_isolation_denied",
                    denied_by_user=False,
                    current_url="https://other.example/",
                )
            )

    state.extension_ws = _FakeWs()  # type: ignore[assignment]

    for _ in range(5):
        out = await invoke_browser_tool(
            state,
            "browser_read_page",
            {"tab_id": 10},
            source="mcp",
            client_session="sessB",
        )
        assert out["ok"] is False
        assert out.get("error_code") == "session_isolation_denied"

    # Even after 5 isolation denials in AUTONOMOUS mode, terminal_mode MUST NOT downgrade!
    assert state.policy.terminal_mode == PermissionMode.AUTONOMOUS
    assert state.policy.terminal_consecutive_blocks == 0


def test_simplenamespace_stub_compatibility():
    stub = SimpleNamespace(
        _tab_urls={1: "https://a.example/"},
        _active_tab_id=1,
        _chat_tab_ids={"c1": 1},
        _session_active_tab_ids={"mcp:s1": 1},
    )
    assert apply_tab_state_sync(stub, {"tabs": {"1": None}}) is True
    assert stub._tab_urls == {}
    assert stub._chat_tab_ids == {}
    assert stub._session_active_tab_ids == {}

    res = ToolInvokeResult(
        request_id="r1",
        ok=True,
        result={"tab_id": 2},
        current_url="https://b.example/",
    )
    tid = sync_tab_url_cache(stub, "browser_navigate", {"url": "https://b.example/", "new_tab": True}, res, source_key="mcp:s1")
    assert tid == 2
    assert stub._tab_urls[2] == "https://b.example/"
    assert stub._session_active_tab_ids["mcp:s1"] == 2
    reset_tab_state(stub)
    assert stub._tab_urls == {}
    assert stub._active_tab_id is None


@pytest.mark.asyncio
async def test_describe_action_targets_forwards_session_scope_and_pinned_tab_id(tmp_path: Path):
    """P1-1: __internal_describe_target must carry _session_scope and pinned_tab_id so isolation applies."""
    state = _make_state(tmp_path)
    captured: list[dict] = []

    class _CaptureWs:
        async def send_json(self, payload: dict):
            captured.append(payload)
            req_id = payload["request_id"]
            fut = state._pending_tools[req_id]
            fut.set_result(
                ToolInvokeResult(
                    request_id=req_id,
                    ok=True,
                    result={
                        "targets": [
                            {
                                "tag": "BUTTON",
                                "role": "button",
                                "name": "Submit",
                                "binding_hash": "a" * 32,
                            }
                        ]
                    },
                    current_url="https://work.example/",
                )
            )

    state.extension_ws = _CaptureWs()  # type: ignore[assignment]
    targets, page_url, err = await describe_action_targets(
        state,
        "browser_click_ref",
        {"tab_id": 77, "ref_id": "ref_f0_1"},
        source_key="mcp:sess-alpha",
        source="mcp",
    )
    assert err == ""
    assert targets and len(targets) == 1
    assert page_url == "https://work.example/"
    assert len(captured) == 1
    wire = captured[0]
    assert wire["tool"] == "__internal_describe_target"
    assert wire["source"] == "mcp"
    assert wire["pinned_tab_id"] == 77
    assert wire["args"]["_session_scope"] == "mcp:sess-alpha"


@pytest.mark.asyncio
async def test_unverified_sidepanel_source_downgraded_to_mcp_on_wire(tmp_path: Path):
    """P1-5: Calling invoke_browser_tool with source='sidepanel' and non-sidepanel client_session must NOT get sidepanel privilege."""
    state = _make_state(tmp_path)
    state.policy.mode = PermissionMode.UNATTENDED
    state.policy.terminal_mode = PermissionMode.UNATTENDED
    apply_tab_state_sync(
        state,
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "active_tab_id": 12,
            "tabs": {"12": "https://example.com/"},
        },
    )
    captured: list[dict] = []

    class _CaptureWs:
        async def send_json(self, payload: dict):
            captured.append(payload)
            req_id = payload["request_id"]
            fut = state._pending_tools[req_id]
            fut.set_result(
                ToolInvokeResult(
                    request_id=req_id,
                    ok=True,
                    result={"snapshot": "[ref_f0_1] heading \"Example\""},
                    current_url="https://example.com/",
                )
            )

    state.extension_ws = _CaptureWs()  # type: ignore[assignment]
    out = await invoke_browser_tool(
        state,
        "browser_read_page",
        {"tab_id": 12},
        source="sidepanel",
        client_session="spoofed-mcp-client",
    )
    assert out["ok"] is True
    assert len(captured) >= 1
    read_wire = next(c for c in captured if c["tool"] == "browser_read_page")
    assert read_wire["source"] == "mcp"
    assert read_wire.get("chat_id") is None


def test_empty_url_in_tab_state_sync_does_not_tombstone_or_drop_pins():
    """P2-3: Newly opened tabs with empty url '' must NOT be treated as closed tombstones; only None closes."""
    router = SessionTabRouter()
    router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "active_tab_id": 50,
            "tabs": {"50": "https://start.example/"},
            "tab_owners": {"50": "mcp:sessA"},
        }
    )
    router.chat_tab_ids["chat_1"] = 50
    router.session_active_tab_ids["mcp:sessA"] = 50

    # Empty string URL during navigation/load must preserve pins & not tombstone tab 50
    router.apply_sync({"epoch": "ep-1", "seq": 2, "tabs": {"50": ""}})
    assert router.chat_tab_ids.get("chat_1") == 50
    assert router.session_active_tab_ids.get("mcp:sessA") == 50
    assert 50 not in router._closed_tab_seqs

    # Explicit None DOES prune and tombstone tab 50
    router.apply_sync({"epoch": "ep-1", "seq": 3, "tabs": {"50": None}})
    assert 50 not in router.chat_tab_ids.values()
    assert 50 not in router.session_active_tab_ids.values()
    assert router._closed_tab_seqs.get(50) == 3


def test_tab_owners_full_replace_clears_stale_owners_and_scope_contract_agrees():
    """P2-2 & §1.3: tab_owners_full_replace clears stale owners; ipc:/cli:/sidepanel:anonymous are external."""
    from hub.policy import is_external_source_key, is_sidepanel_source, sidepanel_chat_id

    router = SessionTabRouter()
    router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 1,
            "full_replace": True,
            "tabs": {"10": "https://a.example/", "20": "https://b.example/"},
            "tab_owners": {"10": "mcp:sessA", "20": "ipc:client-1"},
        }
    )
    # ipc: owner must isolate from mcp: caller
    assert router.is_tab_owned_by_other(20, "mcp:sessA") is True
    assert router.is_tab_owned_by_other(20, "ipc:client-1") is False

    # Full owner replace with only tab 10 clears stale owner on tab 20
    router.apply_sync(
        {
            "epoch": "ep-1",
            "seq": 2,
            "tab_owners_full_replace": True,
            "tab_owners": {"10": "mcp:sessA"},
        }
    )
    assert router.tab_owners == {10: "mcp:sessA"}
    assert router.is_tab_owned_by_other(20, "mcp:sessA") is False

    # Scope contract edge cases: whitespace trimming + spoofed sidepanel rejected
    assert is_sidepanel_source(" sidepanel") is True
    assert is_sidepanel_source("sidepanel:anonymous") is False
    assert is_external_source_key("ipc:client-1") is True
    assert sidepanel_chat_id("sidepanel:chat_42") == "chat_42"
    assert sidepanel_chat_id("sidepanel:chat:abc") == "abc"
    assert sidepanel_chat_id("sidepanel:anonymous") is None
    assert sidepanel_chat_id("sidepanel") is None
