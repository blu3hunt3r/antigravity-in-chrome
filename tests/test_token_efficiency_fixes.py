"""Unit tests for token-efficiency upgrades in browser_list_tabs and MCP guidance."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from hub.config import HubConfig
from hub.policy import BrowserPolicy
from hub.server import HubState
from hub.tool_sanitizer import sanitize_tool_output


def _closing_tags(block: str) -> int:
    return len(re.findall(r"</untrusted_web_content\b", block))


def _make_50_tabs_payload() -> dict[str, Any]:
    tabs: list[dict[str, Any]] = []
    for i in range(1, 51):
        long_path = "/".join([f"segment-{i}-{j}" for j in range(25)])
        long_title = f"Workspace Document #{i} — " + ("Detailed Telemetry Report Overview " * 5)
        window_id = 1 if i % 2 == 1 else 2
        group_id = 100 if i in (1, 35, 42) else (200 if i == 2 else -1)
        tabs.append(
            {
                "id": i,
                "url": f"https://docs.example.com/{long_path}?view=full&tab={i}",
                "title": long_title,
                "active": i == 42,  # Window 2 is the active window
                "windowId": window_id,
                "groupId": group_id,
                "agent_created": i in (35, 47),
            }
        )
    # Inject a denied domain tab (must be redacted and non-searchable via query)
    tabs[10] = {
        "id": 11,
        "url": "https://my.1password.com/vaults/all?item=master",
        "title": "1Password Family Vault",
        "active": False,
        "windowId": 2,
        "groupId": -1,
        "agent_created": False,
    }
    # Inject a tab with an OAuth secret in query params (secret must be redacted and non-searchable)
    tabs[14] = {
        "id": 15,
        "url": "https://github.com/org/repo/pull/99?access_token=SUPER_SECRET_OAUTH_TOK_999&tab=files",
        "title": "GitHub PR #99 — Optimize MCP token footprint",
        "active": False,
        "windowId": 2,
        "groupId": -1,
        "agent_created": False,
    }
    return {
        "tabs": tabs,
        "groups": [
            {"id": 100, "title": "Antigravity", "color": "blue", "collapsed": False},
            {"id": 200, "title": "Archive Group", "color": "grey", "collapsed": True},
        ],
    }


@pytest.mark.unit
def test_list_tabs_default_limit_prioritization_clipping_and_token_savings() -> None:
    policy = BrowserPolicy()
    raw = _make_50_tabs_payload()

    # Baseline naive unbounded serialization (mirrors legacy 500-char URL / 200-char title dump)
    legacy_size = len(
        json.dumps(
            {
                "tabs": [
                    {
                        "id": t["id"],
                        "url": t["url"][:500],
                        "active": t["active"],
                        "windowId": t["windowId"],
                        "groupId": t["groupId"],
                        "agent_created": t["agent_created"],
                    }
                    for t in raw["tabs"]
                ],
                "tab_titles": "\n".join(f"tab {t['id']}: {t['title'][:200]}" for t in raw["tabs"]),
                "groups": raw["groups"],
            },
            separators=(",", ":"),
        )
    )

    out = sanitize_tool_output(policy, "browser_list_tabs", raw, current_url=None)
    assert len(out["tabs"]) == 25
    assert out["total_tabs"] == 50
    assert out["omitted_tabs"] == 25

    # Active tab (42) MUST be first, followed by agent-created tabs (35, 47), then active window (windowId=2)
    ids = [t["id"] for t in out["tabs"]]
    assert ids[0] == 42
    assert ids[1:3] == [35, 47]
    # All remaining 22 kept tabs should come from active window 2 (there are 24 other window-2 tabs)
    assert all(t["windowId"] == 2 for t in out["tabs"][3:])

    # M15 invariant: titles only in ONE fenced block, never inside tab dicts
    assert all("title" not in t for t in out["tabs"])
    block = out["tab_titles"]
    assert block.startswith("<untrusted_web_content ") and _closing_tags(block) == 1

    # Trusted tab `url` is strict origin-only (<=160 chars, no untrusted path/query outside fence);
    # fenced `tab_titles` lines stay tightly clipped (<=100-char title + <=80-char path suffix).
    for t in out["tabs"]:
        if t["url"] != "[REDACTED_DENIED_DOMAIN]":
            assert len(t["url"]) <= 160
            assert "/" not in t["url"].split("://", 1)[-1]
    for line in block.splitlines():
        if line.startswith("tab "):
            _, _, title_part = line.partition(": ")
            if title_part != "[REDACTED_DENIED_DOMAIN]":
                assert len(title_part) <= 185

    # Denied tab 11 stays redacted and never leaks title/URL
    tab11 = next(t for t in out["tabs"] if t["id"] == 11)
    assert tab11["url"] == "[REDACTED_DENIED_DOMAIN]"
    assert "tab 11: [REDACTED_DENIED_DOMAIN]" in block
    assert "1Password" not in block

    # Unreferenced group 200 (tab 2 was kept? Check!)
    kept_group_ids = {t["groupId"] for t in out["tabs"] if t["groupId"] not in (None, -1)}
    assert {g["id"] for g in out["groups"]} == kept_group_ids

    new_size = len(json.dumps(out, separators=(",", ":")))
    savings_pct = (1.0 - new_size / legacy_size) * 100.0
    assert savings_pct >= 55.0, f"Expected >=55% byte reduction, got {savings_pct:.1f}% ({legacy_size} -> {new_size})"


@pytest.mark.unit
def test_list_tabs_filters_and_zero_oracle_on_denied_or_secret_data() -> None:
    policy = BrowserPolicy()
    raw = _make_50_tabs_payload()

    # 1. current_window_only filters to active window (windowId=2 -> 25 even + tabs 11 & 15 = 27 tabs)
    out_win = sanitize_tool_output(
        policy, "browser_list_tabs", raw, current_url=None, tool_args={"current_window_only": True, "limit": 50}
    )
    assert len(out_win["tabs"]) == 27
    assert all(t["windowId"] == 2 for t in out_win["tabs"])
    assert out_win["total_tabs"] == 50
    assert "omitted_tabs" not in out_win

    # 2. agent_only returns only agent-created tabs and only referenced group 100
    out_agent = sanitize_tool_output(
        policy, "browser_list_tabs", raw, current_url=None, tool_args={"agent_only": True}
    )
    assert [t["id"] for t in out_agent["tabs"]] == [35, 47]
    assert [g["id"] for g in out_agent["groups"]] == [100]
    assert out_agent["total_tabs"] == 50

    # 3. query matches allowed tab URL/title case-insensitively
    out_gh = sanitize_tool_output(
        policy, "browser_list_tabs", raw, current_url=None, tool_args={"query": "GITHUB"}
    )
    assert [t["id"] for t in out_gh["tabs"]] == [15]
    assert "SUPER_SECRET_OAUTH_TOK_999" not in out_gh["tabs"][0]["url"]

    # 4. Security non-oracle: query MUST NOT match denied domain, denied title, or redacted OAuth secret
    for secret_probe in ("1password", "family vault", "SUPER_SECRET_OAUTH_TOK_999"):
        res = sanitize_tool_output(
            policy, "browser_list_tabs", raw, current_url=None, tool_args={"query": secret_probe}
        )
        assert res["tabs"] == [], f"query={secret_probe!r} leaked a match!"

    # 5. Extension-side restricted placeholder tabs are also non-searchable
    ext_restricted = {
        "tabs": [
            {"id": 1, "url": "[restricted_url]", "title": "[restricted]", "active": True, "windowId": 1, "groupId": -1},
            {"id": 2, "url": "https://docs.python.org/3/", "title": "Python Docs", "active": False, "windowId": 1, "groupId": -1},
        ]
    }
    res_r = sanitize_tool_output(
        policy, "browser_list_tabs", ext_restricted, current_url=None, tool_args={"query": "restricted"}
    )
    assert res_r["tabs"] == []

    # 6. Idempotent metadata merge when extension already trimmed 60 tabs down to 25
    already_trimmed = {
        "tabs": raw["tabs"][:25],
        "groups": raw["groups"],
        "total_tabs": 60,
        "omitted_tabs": 35,
    }
    merged = sanitize_tool_output(policy, "browser_list_tabs", already_trimmed, current_url=None, tool_args={"limit": 25})
    assert len(merged["tabs"]) == 25
    assert merged["total_tabs"] == 60
    assert merged["omitted_tabs"] == 35


@pytest.mark.unit
async def test_mcp_full_and_compact_schemas_and_efficiency_instructions(tmp_path: Path) -> None:
    import hub.mcp_server as mcp_server_mod
    from hub.mcp_compact import COMPACT_INSTRUCTIONS, _translate_compact_batch_action, build_compact_mcp_server
    from hub.mcp_http import build_inprocess_mcp_server

    # Full MCP instructions & cloned HTTP MCP instructions nudge batch, return_snapshot, and diff
    state = HubState(HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run"))
    http_mcp = build_inprocess_mcp_server(state)
    for instr in (mcp_server_mod.mcp.instructions, http_mcp.instructions, COMPACT_INSTRUCTIONS):
        assert instr is not None
        assert "browser_batch" in instr
        assert "return_snapshot=True" in instr
        assert "snapshot_mode='diff'" in instr

    # Verify full MCP browser_list_tabs clamps limit and forwards filters
    recorded: list[tuple[str, dict[str, Any]]] = []

    class _StubDispatcher:
        async def call_tool(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
            recorded.append((tool, dict(args)))
            return {"ok": True, "result": {"tabs": [], "groups": []}}

    orig_ipc = mcp_server_mod._ipc
    try:
        mcp_server_mod._ipc = _StubDispatcher()  # type: ignore[assignment]
        await mcp_server_mod.browser_list_tabs(current_window_only=True, agent_only=True, query="docs", limit=999)
        assert recorded[-1] == (
            "browser_list_tabs",
            {"current_window_only": True, "agent_only": True, "query": "docs", "limit": 200},
        )
        await mcp_server_mod.browser_list_tabs(limit=0)
        assert recorded[-1] == (
            "browser_list_tabs",
            {"current_window_only": False, "agent_only": False, "limit": 1},
        )
    finally:
        mcp_server_mod._ipc = orig_ipc

    # Verify compact MCP browser_tabs, browser_navigate, browser_read_page & batch translation
    compact_recorded: list[tuple[str, dict[str, Any]]] = []

    class _CompactStub:
        async def call_tool(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
            compact_recorded.append((tool, dict(args)))
            return {"ok": True, "result": {"tabs": [], "groups": []}}

    compact_server = build_compact_mcp_server(dispatcher=_CompactStub())  # type: ignore[arg-type]
    tools = {t.name: t for t in compact_server._tool_manager.list_tools()}

    await tools["browser_tabs"].fn(action="list", current_window_only=True, query="github", limit=10)
    assert compact_recorded[-1] == (
        "browser_list_tabs",
        {"current_window_only": True, "agent_only": False, "query": "github", "limit": 10},
    )

    await tools["browser_navigate"].fn(url="https://example.com", return_snapshot=True)
    assert compact_recorded[-1][0] == "browser_navigate"
    assert compact_recorded[-1][1]["return_snapshot"] is True

    await tools["browser_read_page"].fn(mode="tree", snapshot_mode="diff")
    assert compact_recorded[-1][0] == "browser_read_page"
    assert compact_recorded[-1][1]["snapshot_mode"] == "diff"

    assert _translate_compact_batch_action(
        {"tool": "browser_tabs", "args": {"action": "list", "query": "docs", "limit": 10}}
    ) == {"tool": "browser_list_tabs", "args": {"query": "docs", "limit": 10}}
