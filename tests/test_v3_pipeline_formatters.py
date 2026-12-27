"""Tests for V3 Pipeline Decomposition (`hub/pipeline/*` + `hub/tool_dispatcher.py`)
and Compact 23-Tool + Full 40-Tool Formatter Parity (`extension/lib/formatters.js`).
"""

from __future__ import annotations

import base64
import io
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from PIL import Image

import hub.pipeline as pipeline_pkg
import hub.pipeline.batch_stage as batch_stage
import hub.pipeline.recording_stage as recording_stage
import hub.pipeline.stages as stages_mod
import hub.pipeline.target_stage as target_stage
import hub.tool_dispatcher as dispatcher
from hub.mcp_compact import COMPACT_BROWSER_TOOLS
from hub.tool_registry import ALL_BROWSER_TOOLS

ROOT = Path(__file__).resolve().parent.parent

pytestmark = pytest.mark.unit


def _make_png_b64(color: tuple[int, int, int], size: tuple[int, int] = (24, 24), dot: tuple[int, int, int] | None = None) -> str:
    img = Image.new("RGB", size, color=color)
    if dot is not None:
        img.putpixel((size[0] // 2, size[1] // 2), dot)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


@pytest.mark.parametrize(
    "module_name",
    [
        "hub.pipeline.stages",
        "hub.pipeline.target_stage",
        "hub.pipeline.recording_stage",
        "hub.pipeline.batch_stage",
        "hub.pipeline",
    ],
)
def test_pipeline_submodules_import_cleanly_with_zero_circular_imports(module_name: str) -> None:
    """Each pipeline module imports cleanly in a fresh interpreter without pulling in tool_dispatcher or server."""
    code = (
        f"import sys, {module_name}; "
        "assert 'hub.tool_dispatcher' not in sys.modules, 'circular import of hub.tool_dispatcher'; "
        "assert 'hub.server' not in sys.modules, 'circular import of hub.server'; "
        "print('OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, f"Import failed for {module_name}: {proc.stderr or proc.stdout}"
    assert proc.stdout.strip() == "OK"


def test_tool_dispatcher_loc_reduced_and_pipeline_modules_present() -> None:
    """`hub/tool_dispatcher.py` must be decomposed below 1,500 LOC into cohesive `hub/pipeline/` modules."""
    dispatcher_lines = (ROOT / "hub/tool_dispatcher.py").read_text(encoding="utf-8").splitlines()
    assert len(dispatcher_lines) < 1500, (
        f"Expected hub/tool_dispatcher.py < 1500 LOC after decomposition, got {len(dispatcher_lines)}"
    )
    assert len(dispatcher_lines) > 400, "hub/tool_dispatcher.py unexpectedly tiny"

    for rel in (
        "hub/pipeline/__init__.py",
        "hub/pipeline/stages.py",
        "hub/pipeline/target_stage.py",
        "hub/pipeline/recording_stage.py",
        "hub/pipeline/batch_stage.py",
    ):
        path = ROOT / rel
        assert path.is_file(), f"Missing pipeline module {rel}"
        assert len(path.read_text(encoding="utf-8").splitlines()) > 50


def test_tool_dispatcher_preserves_100_percent_reexport_compatibility() -> None:
    """All public and test-imported symbols stay exported from `hub/tool_dispatcher.py` and `hub/pipeline`."""
    target_exports = (
        "fetch_live_tab",
        "fetch_live_tab_url",
        "resolve_target_tab",
        "resolve_tab_url",
        "describe_action_targets",
        "resolve_host_addresses",
        "_is_sidepanel_scope",
        "_resolve_source_key",
        "ELEMENT_BOUND_TOOLS",
        "_DESCRIBE_TIMEOUT_SECONDS",
        "_TARGET_FACT_LIMITS",
        "_BINDING_ARG_KEYS",
        "_clip_fact",
        "_is_binding_hash",
        "_bind_dispatch_to_targets",
        "_origin_from_url",
        "register_zoom_crop",
        "remap_crop_coordinates",
    )
    for name in target_exports:
        assert hasattr(target_stage, name), f"target_stage missing {name}"
        assert hasattr(pipeline_pkg, name), f"hub.pipeline missing {name}"
        assert hasattr(dispatcher, name), f"hub.tool_dispatcher missing {name}"
        assert getattr(dispatcher, name) is getattr(target_stage, name)

    recording_exports = (
        "_handle_recording",
        "capture_annotated_action_frame",
        "screenshots_match",
        "compute_image_dhash",
        "_save_screenshot_to_disk",
        "_AUTO_RECORD_ACTION_TOOLS",
        "broadcast_recording_state",
        "_notify_recording_state",
        "_is_sensitive_recording_url",
        "_sensitive_capture_skipped",
        "_capture_recording_screenshot",
        "_extract_click_point",
    )
    for name in recording_exports:
        assert hasattr(recording_stage, name), f"recording_stage missing {name}"
        assert hasattr(pipeline_pkg, name), f"hub.pipeline missing {name}"
        assert hasattr(dispatcher, name), f"hub.tool_dispatcher missing {name}"
        assert getattr(dispatcher, name) is getattr(recording_stage, name)

    batch_exports = ("_handle_batch", "_handle_update_plan")
    for name in batch_exports:
        assert hasattr(batch_stage, name), f"batch_stage missing {name}"
        assert hasattr(pipeline_pkg, name), f"hub.pipeline missing {name}"
        assert hasattr(dispatcher, name), f"hub.tool_dispatcher missing {name}"
        assert getattr(dispatcher, name) is getattr(batch_stage, name)

    stages_exports = (
        "_check_action_loop",
        "_LOOP_TRACKED_TOOLS",
        "_LOOP_REPEAT_NO_PROGRESS",
        "_LOOP_REPEAT_UNKNOWN_STATE",
        "_LOOP_REPEAT_FAILED",
        "describe_call_mode",
        "_count_block",
        "_approval_timeout_error",
        "_approval_timeout_detail",
        "_side_panel_presence",
        "_format_seconds",
    )
    for name in stages_exports:
        assert hasattr(stages_mod, name), f"stages missing {name}"
        assert hasattr(pipeline_pkg, name), f"hub.pipeline missing {name}"
        assert hasattr(dispatcher, name), f"hub.tool_dispatcher missing {name}"
        assert getattr(dispatcher, name) is getattr(stages_mod, name)

    orchestrator_exports = (
        "PendingApproval",
        "request_user_approval",
        "invoke_browser_tool",
        "_invoke_browser_tool_core",
        "LOCAL_NETWORK_PERMIT_KEY",
        "CALL_MODE_KEY",
        "_DISPATCH_PIPELINE",
        "_resolve_local_network_stop",
        "extract_host",
    )
    for name in orchestrator_exports:
        assert hasattr(dispatcher, name), f"hub.tool_dispatcher missing {name}"


async def test_pipeline_stage_units_work_independently() -> None:
    """Exercise target_stage, recording_stage, and batch_stage directly without full HubState."""
    # target_stage helpers
    assert target_stage._is_sidepanel_scope("sidepanel") is True
    assert target_stage._is_sidepanel_scope("sidepanel:chat_42") is True
    assert target_stage._is_sidepanel_scope("sidepanel:chat:chat-42") is True
    assert target_stage._is_sidepanel_scope("sidepanel:anonymous") is False
    assert target_stage._is_sidepanel_scope("sidepanel:spoofed") is False
    assert target_stage._is_sidepanel_scope("mcp:cli-1") is False
    assert target_stage._origin_from_url("https://Example.COM:443/a/b") == "https://example.com"
    assert target_stage._origin_from_url("http://127.0.0.1:8080/x") == "http://127.0.0.1:8080"

    # recording_stage diffing & state broadcast
    img_a = _make_png_b64((20, 40, 60))
    img_b = _make_png_b64((20, 40, 60), dot=(250, 250, 250))
    assert recording_stage.compute_image_dhash(img_a) is not None
    assert recording_stage.screenshots_match(img_a, img_a) is True
    assert recording_stage.screenshots_match(img_a, img_b) is False

    broadcasts: list[dict[str, Any]] = []

    class _FakeRecorder:
        active = False
        frames: list[Any] = []

        def status(self) -> dict[str, Any]:
            return {
                "recording": False,
                "active": False,
                "frames": 0,
                "ffmpeg_available": False,
                "last_export": None,
            }

        def list_recordings(self) -> list[dict[str, Any]]:
            return []

    async def _broadcast(msg: dict[str, Any]) -> None:
        broadcasts.append(msg)

    fake_state = SimpleNamespace(
        recorder=_FakeRecorder(),
        broadcast_to_ui=_broadcast,
        current_plan=[],
        plans_by_chat={},
        record_audit=lambda **_kw: None,
        telemetry=SimpleNamespace(record_hub_tool=lambda **_kw: None),
    )
    payload = await recording_stage.broadcast_recording_state(fake_state)  # type: ignore[arg-type]
    assert payload is not None and payload["type"] == "recording_state"
    assert len(broadcasts) == 1

    # batch_stage plan update + custom invoke_fn
    plan_res = await batch_stage._handle_update_plan(
        fake_state,  # type: ignore[arg-type]
        {"steps": [{"step": "Check page", "status": "in_progress"}]},
        "sidepanel",
        source_key="sidepanel:chat:chat-9",
    )
    assert plan_res["ok"] is True
    assert plan_res["result"]["chat_id"] == "chat-9"
    assert fake_state.plans_by_chat["chat-9"][0]["step"] == "Check page"

    called: list[tuple[str, dict[str, Any]]] = []

    async def _fake_invoke(tool: str, args: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        called.append((tool, dict(args)))
        return {"ok": True, "result": {"done": True}, "current_url": "https://example.com/"}

    batch_res = await batch_stage._handle_batch(
        fake_state,  # type: ignore[arg-type]
        {"actions": [{"tool": "browser_wait", "args": {"ms": 100}}], "return_snapshot": False},
        "mcp",
        0.0,
        invoke_fn=_fake_invoke,
    )
    assert batch_res["ok"] is True
    assert called == [("browser_wait", {"ms": 100})]


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_compact_24_and_full_40_tools_have_custom_labels_in_formatters_js() -> None:
    """Every compact (27) and full (44) browser tool must have a custom label in `extension/lib/formatters.js`."""
    all_tools = sorted(COMPACT_BROWSER_TOOLS | ALL_BROWSER_TOOLS)
    script = f"""
    import {{ formatStepLabel }} from "./extension/lib/formatters.js";
    const tools = {json.dumps(all_tools)};
    const out = {{}};
    for (const t of tools) {{
      out[t] = formatStepLabel(t, {{}});
    }}
    console.log(JSON.stringify(out));
    """
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    labels: dict[str, str] = json.loads(proc.stdout)
    assert len(COMPACT_BROWSER_TOOLS) == 27
    assert len(ALL_BROWSER_TOOLS) == 44
    for tool_name in all_tools:
        label = labels[tool_name]
        raw_fallback = tool_name.replace("_", " ")
        assert label and label != raw_fallback, (
            f"Tool {tool_name} fell through to raw fallback label {label!r} in extension/lib/formatters.js"
        )
