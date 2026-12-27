"""Cross-layer contract parity tests across Python Hub, Extension JS, SKILL.md, and manifest.json."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from hub.mcp_server import mcp
from hub.policy import (
    ALL_BROWSER_TOOLS,
    BLOCKED_SCHEMES,
    DEFAULT_DENIED_DOMAINS,
    DEFAULT_SENSITIVE_DOMAINS,
    MUTATING_TOOLS,
    READ_ONLY_TOOLS,
)
from hub.tool_registry import (
    BATCH_ALLOWED_TOOLS,
    HUB_LOCAL_TOOLS,
    TOOL_REGISTRY,
    URL_EXEMPT_TOOLS,
)

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.contract


def test_tool_registry_matches_mcp_server_and_policy_sets() -> None:
    """Single Source of Truth in hub/tool_registry.py matches MCP tools and policy sets 100%."""
    mcp_tools = set(mcp._tool_manager._tools.keys())
    registry_tools = set(TOOL_REGISTRY.keys())

    assert len(mcp_tools) == 44
    assert len(READ_ONLY_TOOLS) == 17
    assert len(MUTATING_TOOLS) == 27
    assert registry_tools == mcp_tools
    assert READ_ONLY_TOOLS | MUTATING_TOOLS == registry_tools
    assert READ_ONLY_TOOLS & MUTATING_TOOLS == set()
    assert ALL_BROWSER_TOOLS == registry_tools
    assert HUB_LOCAL_TOOLS == {"browser_batch", "browser_recording", "browser_update_plan"}
    assert URL_EXEMPT_TOOLS <= registry_tools
    assert BATCH_ALLOWED_TOOLS <= registry_tools
    # Mutating/dangerous tools must never be allowed inside browser_batch
    assert "browser_evaluate_js" not in BATCH_ALLOWED_TOOLS
    assert "browser_upload_file" not in BATCH_ALLOWED_TOOLS
    assert "browser_upload_image" not in BATCH_ALLOWED_TOOLS
    assert "browser_batch" not in BATCH_ALLOWED_TOOLS
    assert "browser_emulate" not in BATCH_ALLOWED_TOOLS
    assert "browser_downloads" not in BATCH_ALLOWED_TOOLS
    assert "browser_session_tabs" not in BATCH_ALLOWED_TOOLS
    assert "browser_page_tools" not in BATCH_ALLOWED_TOOLS
    assert "browser_run_script" not in BATCH_ALLOWED_TOOLS
    assert "browser_user_context" not in BATCH_ALLOWED_TOOLS
    # Wave 3 & Wave 2B batch expansions
    assert "browser_take_screenshot" in BATCH_ALLOWED_TOOLS
    assert "browser_switch_tab" in BATCH_ALLOWED_TOOLS
    assert "browser_press_and_hold" in BATCH_ALLOWED_TOOLS


def test_tool_executor_handles_every_extension_bound_tool() -> None:
    """Every non-hub-local tool in TOOL_REGISTRY must be implemented in extension/lib/tool_executor.js or extension/lib/tools/*.js."""
    exec_files = [ROOT / "extension/lib/tool_executor.js", *sorted((ROOT / "extension/lib/tools").glob("*.js"))]
    exec_text = "\n".join(p.read_text(encoding="utf-8") for p in exec_files)
    expected = sorted(set(TOOL_REGISTRY.keys()) - HUB_LOCAL_TOOLS)
    assert len(expected) == 41
    missing = [t for t in expected if f'"{t}"' not in exec_text]
    assert missing == [], f"Missing tools in extension/lib/tool_executor.js / tools/*.js: {missing}"


def test_skill_md_documents_all_40_tools_without_invalid_params() -> None:
    """SKILL.md must list all 40 tools and never instruct invalid top-level params."""
    skill_text = (
        ROOT / ".agents/plugins/antigravity-chrome/skills/antigravity-chrome/SKILL.md"
    ).read_text(encoding="utf-8")
    missing = [t for t in sorted(TOOL_REGISTRY.keys()) if t not in skill_text]
    assert missing == [], f"Tools missing from SKILL.md: {missing}"

    # Verify MCP schemas for browser_drag & browser_form_input match our contract (no top-level ref_label)
    drag_props = set(mcp._tool_manager._tools["browser_drag"].parameters.get("properties", {}).keys())
    form_props = set(mcp._tool_manager._tools["browser_form_input"].parameters.get("properties", {}).keys())
    assert "ref_label" not in drag_props and {"start_label", "end_label"} <= drag_props
    assert "ref_label" not in form_props and "fields" in form_props


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_extension_policy_js_and_formatters_js_parity_with_python() -> None:
    """Verify JS READ_ONLY_TOOLS, BLOCKED_SCHEMES, DEFAULT_*_DOMAINS, and formatStepLabel match Python."""
    tools_json = json.dumps(sorted(TOOL_REGISTRY.keys()))
    script = f"""
    import {{
      BLOCKED_SCHEMES,
      DEFAULT_DENIED_DOMAINS,
      DEFAULT_SENSITIVE_DOMAINS,
      READ_ONLY_TOOLS,
    }} from "./extension/lib/policy.js";
    import {{ formatStepLabel }} from "./extension/lib/formatters.js";

    const tools = {tools_json};
    const labels = {{}};
    for (const t of tools) {{
      labels[t] = formatStepLabel(t, {{}});
    }}
    console.log(JSON.stringify({{
      readOnly: [...READ_ONLY_TOOLS].sort(),
      blockedSchemes: [...BLOCKED_SCHEMES].sort(),
      deniedDomains: DEFAULT_DENIED_DOMAINS,
      sensitiveDomains: DEFAULT_SENSITIVE_DOMAINS,
      labels,
    }}));
    """
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    data = json.loads(proc.stdout)

    assert set(data["readOnly"]) == set(READ_ONLY_TOOLS)
    # Python stores schemes without trailing ':', JS stores with trailing ':'
    js_schemes = {s.rstrip(":") for s in data["blockedSchemes"]}
    assert js_schemes == set(BLOCKED_SCHEMES)
    assert set(data["deniedDomains"]) == set(DEFAULT_DENIED_DOMAINS)
    assert set(data["sensitiveDomains"]) == set(DEFAULT_SENSITIVE_DOMAINS)

    # Every single one of the 40 tools must have a custom human-readable step label (never raw fallback!)
    for tool_name, label in data["labels"].items():
        raw_fallback = tool_name.replace("_", " ")
        assert label and label != raw_fallback, (
            f"Tool {tool_name} fell through to raw label {label!r} in extension/lib/formatters.js"
        )


def test_manifest_json_security_and_mv3_contracts() -> None:
    """Verify manifest.json pins strict CSP, MV3 module worker, and minimum Chrome version."""
    manifest = json.loads((ROOT / "extension/manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["background"]["service_worker"] == "background.js"
    assert manifest["background"]["type"] == "module"
    assert int(str(manifest.get("minimum_chrome_version", "0")).split(".")[0]) >= 116

    csp = manifest["content_security_policy"]["extension_pages"]
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "form-action 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "127.0.0.1" in csp
    assert "localhost" not in csp
    # Redundant activeTab must not be requested when host_permissions + tabs are used
    assert "activeTab" not in manifest.get("permissions", [])


def test_shared_scope_contract_golden_cases_match_python_policy() -> None:
    """Module 2: Hub scope classifier must match every golden fixture exported to the extension."""
    from hub.policy import (
        SCOPE_CONTRACT_GOLDEN_CASES,
        classify_scope_key,
        is_sidepanel_source,
        sidepanel_chat_source_key,
    )

    assert len(SCOPE_CONTRACT_GOLDEN_CASES) >= 15
    for scope, expected_sp, expected_ext, expected_kind in SCOPE_CONTRACT_GOLDEN_CASES:
        assert is_sidepanel_source(scope) is expected_sp, f"is_sidepanel_source({scope!r})"
        is_ext = bool(scope.strip()) and not is_sidepanel_source(scope)
        assert is_ext is expected_ext, f"is_external({scope!r})"
        assert classify_scope_key(scope) == expected_kind, f"classify_scope_key({scope!r})"

    assert sidepanel_chat_source_key("chat_123") == "sidepanel:chat_123"
    assert sidepanel_chat_source_key("conv_9") == "sidepanel:conv_9"
    assert sidepanel_chat_source_key("custom-id") == "sidepanel:chat:custom-id"
