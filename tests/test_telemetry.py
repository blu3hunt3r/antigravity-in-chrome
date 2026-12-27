"""Tests for structured zero-leak session telemetry, error classification, and anomaly detection."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from hub.telemetry import SessionTelemetryLogger, classify_issue, sanitize_telemetry_value

pytestmark = pytest.mark.unit


def test_sanitize_telemetry_redacts_secrets_and_drops_blobs() -> None:
    dirty = {
        "password": "MySecretPassword123!",
        "hub_token": "tok_abcdef1234567890",
        "image_base64": "A" * 50000,
        "message": "Authorization: Bearer superSecretToken9999999999 and sk-livekey12345678901234567890",
        "nested": {"cookie": "sid=xyz", "safe": "ok"},
    }
    clean = sanitize_telemetry_value(dirty)
    assert clean["password"] == "[REDACTED]"
    assert clean["hub_token"] == "[REDACTED]"
    assert clean["image_base64"].startswith("[OMITTED_BLOB:")
    assert "superSecretToken" not in clean["message"]
    assert "sk-livekey" not in clean["message"]
    assert clean["nested"]["cookie"] == "[REDACTED]"
    assert clean["nested"]["safe"] == "ok"


def test_classify_issue_buckets_real_failure_modes() -> None:
    cat, sev, _ = classify_issue(
        tool="read_file",
        error_text='permission check failed for read_file "/home/u/.gemini/antigravity-cli/brain/x/.system_generated/steps/17/output.txt": Matches user-configured deny rule.',
    )
    assert cat == "TOOL_OUTPUT_SPOOLED_BLOCKED"
    assert sev == "error"

    cat2, _, _ = classify_issue(
        tool="read_file",
        error_text='Permission denied for read_file(/home/u/.gemini/antigravity-cli/mcp/antigravity-chrome/browser_scroll.json)',
    )
    assert cat2 == "PERMISSION_DENIED_METADATA"

    cat3, _, _ = classify_issue(
        tool="browser_evaluate_js",
        error_text="1 validation error for browser_evaluate_jsArguments\nexpression\n  Field required",
    )
    assert cat3 == "SCHEMA_VALIDATION_ERROR"

    cat4, _, hint4 = classify_issue(
        tool="browser_evaluate_js",
        error_text="Blocked by security policy: browser_evaluate_js is disabled",
        decision="denied_policy",
    )
    assert cat4 == "POLICY_BLOCKED"
    assert "browser_evaluate_js" in hint4

    cat5, _, _ = classify_issue(
        tool="browser_click_ref",
        error_text="Rate limit exceeded (60 actions/min)",
        decision="rate_limited",
    )
    assert cat5 == "RATE_LIMITED"


def test_telemetry_lifecycle_anomalies_permissions_and_disk_hydration(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    tel = SessionTelemetryLogger(logs_dir=logs_dir)

    tid = tel.start_turn(
        prompt="Inspect x.com with Bearer secretTokenValue9999999",
        model="gemini-3.8-flash-low",
        policy_mode="unattended",
        active_tab_host="x.com",
    )
    assert tid.startswith("t_")

    tel.record_agent_event({"type": "chat_init", "conversation_id": "conv-1", "model": "gemini-3.8-flash-low", "tools_count": 60})
    # Simulate 6 search_web calls + 2 repeated read_file permission blocks
    for idx in range(6):
        tel.record_agent_event(
            {
                "type": "chat_tool",
                "tool_name": "search_web",
                "state": "DONE",
                "step_index": idx + 1,
                "duration_seconds": 1.2,
                "parameters": {"query": f"q{idx}"},
                "error": None,
            }
        )
    for idx in (10, 11):
        tel.record_agent_event(
            {
                "type": "chat_tool",
                "tool_name": "read_file",
                "state": "DONE",
                "step_index": idx,
                "duration_seconds": 0.02,
                "parameters": {"Path": "/home/u/.gemini/antigravity-cli/brain/x/.system_generated/steps/17/output.txt"},
                "error": "Permission denied for read_file(...output.txt). Matches user-configured deny rule.",
            }
        )
    tel.record_hub_tool(
        source="mcp",
        tool="browser_read_page",
        origin="x.com",
        decision="allowed",
        ok=True,
        duration_ms=42,
        url_cache_hit=True,
    )
    tel.record_agent_event(
        {
            "type": "chat_result",
            "conversation_id": "conv-1",
            "status": "SUCCESS",
            "duration_seconds": 5.5,
            "usage": {"input_tokens": 12000, "output_tokens": 150, "thinking_tokens": 1500, "cache_read_tokens": 8000},
        }
    )

    # Verify strict 0700 dir + 0600 file perms & zero raw secret on disk
    assert stat.S_IMODE(os.stat(logs_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(tel.sessions_index_path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(tel.current_events_path()).st_mode) == 0o600
    raw_disk = tel.current_events_path().read_text(encoding="utf-8")
    assert "secretTokenValue9999999" not in raw_disk
    assert "[REDACTED_TOKEN]" in raw_disk

    # Verify snapshot anomalies & issue counts
    snap = tel.get_diagnostics_snapshot()
    assert snap["summary"]["total_turns"] == 1
    assert snap["summary"]["total_issues"] == 2
    assert snap["summary"]["by_category"]["TOOL_OUTPUT_SPOOLED_BLOCKED"] == 2
    anomalies = snap["recent_turns"][0]["anomalies"]
    assert any(a.startswith("EXCESSIVE_SEARCH_WEB") for a in anomalies)
    assert any(a.startswith("HIGH_THINKING") for a in anomalies)
    assert any(a.startswith("REPEATED_TOOL_ERROR(read_file") for a in anomalies)
    assert "SPOOLED_OUTPUT_BLOCKED" in anomalies

    # Re-instantiate from disk (simulating Hub restart) -> history survives!
    tel2 = SessionTelemetryLogger(logs_dir=logs_dir)
    snap2 = tel2.get_diagnostics_snapshot()
    assert snap2["summary"]["total_turns"] == 1
    assert snap2["summary"]["total_issues"] == 2

    # Verify CLI inspector runs cleanly against this runtime dir
    env = os.environ.copy()
    env["AGY_CHROME_RUNTIME_DIR"] = str(tmp_path)
    proc = subprocess.run(
        [sys.executable, "scripts/inspect_logs.py", "--json"],
        cwd=str(Path(__file__).resolve().parent.parent),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    cli_data = json.loads(proc.stdout)
    assert cli_data["summary"]["total_turns"] == 1
    assert cli_data["summary"]["total_issues"] == 2


def test_n2_only_an_agy_start_inside_the_turn_gives_it_an_init_time(tmp_path: Path) -> None:
    """N2: prewarm inits, the re-announced init of a reused prewarm, and a second init in one turn
    never give a turn an init time; the summary copy names the agy_init event it copies."""
    tel = SessionTelemetryLogger(logs_dir=tmp_path / "logs")

    def events() -> list[dict]:
        return [json.loads(x) for x in tel.current_events_path().read_text(encoding="utf-8").splitlines()]

    # A prewarm init outside any turn: no turn, no init time
    tel.record_agent_event({"type": "chat_init", "conversation_id": "c0", "prewarm": True})
    # A turn that reuses the prewarmed agy: its re-announced init is not an agy start
    tid_reused = tel.start_turn(prompt="p1", model="m", policy_mode="strict")
    tel.record_agent_event({"type": "chat_init", "conversation_id": "c0", "reused_prewarm": True})
    tel.record_agent_event({"type": "chat_result", "conversation_id": "c0", "status": "SUCCESS"})
    # A turn whose agy starts in the turn: first init counts, a second one does not
    tid_started = tel.start_turn(prompt="p2", model="m", policy_mode="strict")
    tel.record_agent_event({"type": "chat_init", "conversation_id": "c1"})
    tel.record_agent_event({"type": "chat_init", "conversation_id": "c1"})
    tel.record_agent_event({"type": "chat_result", "conversation_id": "c1", "status": "SUCCESS"})

    inits = [e for e in events() if e["event"] == "agy_init"]
    assert [(e["turn_id"], e["init_ms"] is None) for e in inits] == [
        (None, True),
        (tid_reused, True),
        (tid_started, False),
        (tid_started, True),
    ]
    assert inits[0]["prewarm"] is True and inits[1]["reused_prewarm"] is True
    source = inits[2]

    turn_ends = {e["turn_id"]: e for e in events() if e["event"] == "turn_end"}
    rows = {r["turn_id"]: r for r in (json.loads(x) for x in tel.sessions_index_path.read_text().splitlines())}
    for summary in (turn_ends[tid_reused], rows[tid_reused]):
        assert summary["init_ms"] is None and summary["init_ms_source"] is None and summary["init_event_ts"] is None
    for summary in (turn_ends[tid_started], rows[tid_started]):
        assert summary["init_ms"] == source["init_ms"]
        assert summary["init_ms_source"] == "agy_init"
        assert summary["init_event_ts"] == source["ts"]
    assert tel.get_diagnostics_snapshot()["summary"]["total_turns"] == 2
