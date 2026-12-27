"""Post-dispatch result finalization: tab cache sync, error fencing, sanitization, loop/batch nudges, audit."""

from __future__ import annotations

import json
import time
from typing import TYPE_CHECKING, Any

from hub.pipeline.local_network_stage import (
    _local_block_error_notice,
    _local_network_notice,
)
from hub.pipeline.recording_stage import (
    apply_screenshot_postprocessing,
    maybe_record_post_action,
)
from hub.pipeline.session_tabs import is_extension_policy_block
from hub.pipeline.stages import (
    _check_action_loop,
    _count_block,
    _record_single_mutation_nudge,
)
from hub.pipeline.target_stage import sync_tab_url_cache
from hub.policy import (
    MUTATING_TOOLS,
    USER_CONTEXT_READ_ACTIONS,
    PermissionMode,
    PolicyEvaluation,
    extract_host,
)
from hub.protocol import ToolInvokeResult
from hub.sanitizer import fence_untrusted_content, redact_secrets, sanitize_single_line
from hub.tool_registry import is_strict_int
from hub.tool_sanitizer import _safe_origin_only, is_denied_tab_url

if TYPE_CHECKING:
    from hub.server import HubState


def _measure_result_bytes(payload: Any) -> tuple[int, int]:
    """Return `(result_bytes, image_bytes)` for a finalized tool or batch response payload."""
    # Exclude backwards-compat `"completed_steps"` alias when `"steps"` is present so batch byte
    # telemetry never double-counts step payloads.
    measure_target = payload
    if isinstance(payload, dict):
        if "completed_steps" in payload and "steps" in payload:
            measure_target = {k: v for k, v in payload.items() if k != "completed_steps"}
        if isinstance(measure_target.get("result"), dict):
            res_dict = measure_target["result"]
            if "completed_steps" in res_dict and "steps" in res_dict:
                if measure_target is payload:
                    measure_target = dict(payload)
                measure_target["result"] = {k: v for k, v in res_dict.items() if k != "completed_steps"}
    try:
        serialized = json.dumps(measure_target, ensure_ascii=False, separators=(",", ":"), default=str)
        result_bytes = len(serialized.encode("utf-8"))
    except Exception:
        result_bytes = len(str(measure_target).encode("utf-8", errors="ignore"))

    image_bytes = 0
    if isinstance(payload, dict):
        top_img = payload.get("image_base64")
        if isinstance(top_img, str) and top_img:
            image_bytes += len(top_img.encode("utf-8"))
        res = payload.get("result")
        if isinstance(res, dict):
            res_img = res.get("image_base64")
            if isinstance(res_img, str) and res_img:
                image_bytes += len(res_img.encode("utf-8"))
            steps = res.get("steps")
            if isinstance(steps, list):
                for st in steps:
                    if not isinstance(st, dict):
                        continue
                    st_img = st.get("image_base64")
                    if isinstance(st_img, str) and st_img:
                        image_bytes += len(st_img.encode("utf-8"))
                    st_res = st.get("result")
                    if isinstance(st_res, dict):
                        sr_img = st_res.get("image_base64")
                        if isinstance(sr_img, str) and sr_img:
                            image_bytes += len(sr_img.encode("utf-8"))
        top_steps = payload.get("steps")
        if isinstance(top_steps, list):
            for st in top_steps:
                if not isinstance(st, dict):
                    continue
                st_img = st.get("image_base64")
                if isinstance(st_img, str) and st_img:
                    image_bytes += len(st_img.encode("utf-8"))
                st_res = st.get("result")
                if isinstance(st_res, dict):
                    sr_img = st_res.get("image_base64")
                    if isinstance(sr_img, str) and sr_img:
                        image_bytes += len(sr_img.encode("utf-8"))
    return result_bytes, image_bytes


def _safe_top_level_url(state: Any, raw_url: str | None) -> str:
    """Strip path/query/fragment/userinfo from top-level `current_url` and redact denied domains."""
    if not raw_url:
        return ""
    policy = getattr(state, "policy", None)
    if policy is not None and is_denied_tab_url(policy, raw_url):
        return "[REDACTED_DENIED_DOMAIN]"
    return _safe_origin_only(raw_url)


async def finalize_tool_result(
    state: HubState,
    res: ToolInvokeResult,
    *,
    tool: str,
    args: dict[str, Any],
    source: str,
    source_key: str,
    evaluation: PolicyEvaluation,
    host: str,
    current_url: str | None,
    pinned_tab_id: int | None,
    started: float,
    url_cache_hit: bool | None,
    active_turn_id: str | None,
    dispatch_baseline_seq: int | None,
    local_note: str,
    pre_click_shot: Any,
    skip_auto_record: bool,
    in_batch: bool,
) -> dict[str, Any]:
    """Synchronize caches, apply sanitization/loop/recording hooks, record audit/telemetry, and format response."""
    elapsed_ms = int((time.monotonic() - started) * 1000)
    final_url = res.current_url or current_url
    _, final_host = extract_host(final_url)

    # Synchronously refresh _tab_urls and per-session / active tab caches so chained/batch calls never read stale state
    res_tab_id = sync_tab_url_cache(
        state,
        tool,
        args,
        res,
        source_key=source_key,
        baseline_seq=dispatch_baseline_seq,
    )

    if not res.ok:
        return await _finalize_error_result(
            state,
            res,
            tool=tool,
            args=args,
            source=source,
            source_key=source_key,
            evaluation=evaluation,
            host=host,
            final_url=final_url,
            final_host=final_host,
            elapsed_ms=elapsed_ms,
            url_cache_hit=url_cache_hit,
            active_turn_id=active_turn_id,
        )

    # N6: stops the extension reported with the result become a notice the Hub writes itself
    local_stops = None
    if isinstance(res.result, dict) and "local_network_blocked" in res.result:
        local_stops = res.result.get("local_network_blocked")
        res.result = {k: v for k, v in res.result.items() if k != "local_network_blocked"}
    # Capture clean pre-sanitized caption BEFORE sanitize_tool_output wraps `label` in untrusted XML
    raw_res_dict = res.result if isinstance(res.result, dict) else {}
    raw_action_label = sanitize_single_line(
        str(args.get("action_summary") or "").strip()
        or str(raw_res_dict.get("label") or raw_res_dict.get("hit_label") or args.get("ref_label") or tool),
        max_len=120,
    )
    # Strip network headers when caller did not request include_headers=True to avoid token bloat
    if (
        tool == "browser_read_network"
        and not bool(args.get("include_headers"))
        and isinstance(res.result, dict)
        and isinstance(res.result.get("entries"), list)
    ):
        res.result = {
            **res.result,
            "entries": [
                {
                    k: v
                    for k, v in item.items()
                    if k not in ("requestHeaders", "responseHeaders", "request_headers", "response_headers")
                }
                if isinstance(item, dict)
                else item
                for item in res.result["entries"]
            ],
        }
    # Capture sensitive/secret literals into the per-scope URL exfil guard ring BEFORE redaction strips them.
    if hasattr(state.policy, "record_redacted_secrets_from_result"):
        state.policy.record_redacted_secrets_from_result(source_key, res.result)
    if (
        tool in ("browser_form_input", "browser_type_text")
        and hasattr(state.policy, "record_typed_input_secrets")
    ):
        state.policy.record_typed_input_secrets(source_key, tool, args, result=raw_res_dict)

    sanitized = state.sanitize_tool_output(tool, res.result, final_url, tool_args=args)
    if tool == "browser_downloads" and isinstance(raw_res_dict, dict):
        _record_downloads_taint(state, raw_res_dict, source_key=source_key)
    elif tool == "browser_user_context" and isinstance(raw_res_dict, dict):
        _record_user_context_taint(state, raw_res_dict, args=args, source_key=source_key)

    # T6: the extension's fingerprint of what the page shows after the action (loop detection only;
    # it is not part of the tool result the model sees)
    page_state = sanitized.pop("page_state", None) if isinstance(sanitized, dict) else None
    if isinstance(sanitized, dict):
        local_notice = _local_network_notice(local_stops, evaluation.mode == PermissionMode.UNATTENDED)
        if local_notice:
            sanitized["local_network_notice"] = local_notice
        if local_note:
            sanitized["local_network_note"] = local_note
    is_effective_mutation = tool in MUTATING_TOOLS and not (
        (
            tool == "browser_page_tools"
            and str(args.get("action") or "").strip().lower() == "list"
        )
        or (
            tool == "browser_user_context"
            and str(args.get("action") or "").strip().lower() in USER_CONTEXT_READ_ACTIONS
        )
    )
    if is_effective_mutation:
        state.policy.record_allow(source_key)
        loop_warn = _check_action_loop(
            state,
            tool,
            args,
            sanitized,
            final_url,
            ok=True,
            source_key=source_key,
            page_state=page_state if isinstance(page_state, str) else None,
        )
        if loop_warn and isinstance(sanitized, dict):
            sanitized["loop_warning"] = loop_warn
        nudge_tab_id = (
            res_tab_id
            if is_strict_int(res_tab_id)
            else (
                pinned_tab_id
                if is_strict_int(pinned_tab_id)
                else (args.get("tab_id") if is_strict_int(args.get("tab_id")) else None)
            )
        )
        batch_hint = _record_single_mutation_nudge(
            state,
            source_key=source_key,
            tool=tool,
            tab_id=nudge_tab_id,
            in_batch=in_batch,
        )
        if batch_hint and isinstance(sanitized, dict):
            sanitized["batch_hint"] = batch_hint

    await apply_screenshot_postprocessing(
        state,
        tool=tool,
        args=args,
        sanitized=sanitized,
        res_tab_id=res_tab_id,
        res_current_url=res.current_url,
    )
    await maybe_record_post_action(
        state,
        tool=tool,
        args=args,
        sanitized=sanitized,
        raw_res_dict=raw_res_dict,
        raw_action_label=raw_action_label,
        res_tab_id=res_tab_id,
        final_url=final_url,
        final_host=final_host,
        pre_click_shot=pre_click_shot,
        skip_auto_record=skip_auto_record,
        source=source,
        source_key=source_key,
    )

    response = {
        "ok": True,
        "result": sanitized,
        "current_url": _safe_top_level_url(state, final_url),
    }
    result_bytes, image_bytes = _measure_result_bytes(response)

    state.record_audit(
        source=source,
        tool=tool,
        origin=final_host or host,
        decision="allowed",
        ok=True,
        duration_ms=elapsed_ms,
    )
    state.telemetry.record_hub_tool(
        source=source,
        tool=tool,
        origin=final_host or host,
        decision="allowed",
        ok=True,
        duration_ms=elapsed_ms,
        url_cache_hit=url_cache_hit,
        turn_id=active_turn_id,
        result_bytes=result_bytes,
        image_bytes=(image_bytes if image_bytes > 0 else None),
    )
    return response


def _record_downloads_taint(
    state: HubState, raw_res_dict: dict[str, Any], *, source_key: str
) -> None:
    dl_items = []
    if isinstance(raw_res_dict.get("downloads"), list):
        dl_items.extend(d for d in raw_res_dict["downloads"] if isinstance(d, dict))
    if isinstance(raw_res_dict.get("download"), dict):
        dl_items.append(raw_res_dict["download"])
    if not dl_items:
        return
    tainted_any = False
    for dl in dl_items:
        dl_url = str(dl.get("finalUrl") or dl.get("url") or "")
        if dl_url:
            state.policy.record_content_read(dl_url, source_key=source_key)
            tainted_any = True
    if not tainted_any:
        state.policy.source_state(source_key).taint.record_read("downloads", is_sensitive=False)


def _record_user_context_taint(
    state: HubState,
    raw_res_dict: dict[str, Any],
    *,
    args: dict[str, Any],
    source_key: str,
) -> None:
    """Mark session tainted after browser_user_context read actions (including sensitive bookmark/history URLs)."""
    uc_action = str(args.get("action") or raw_res_dict.get("action") or "").strip().lower()
    if uc_action not in USER_CONTEXT_READ_ACTIONS:
        return
    tainted_any = False

    def _scan(node: Any, depth: int = 0) -> None:
        nonlocal tainted_any
        if depth > 5:
            return
        if isinstance(node, list):
            for item in node[:150]:
                _scan(item, depth + 1)
        elif isinstance(node, dict):
            for url_k in ("url", "finalUrl", "href"):
                raw_u = node.get(url_k)
                if isinstance(raw_u, str) and raw_u.strip():
                    state.policy.record_content_read(raw_u, source_key=source_key)
                    tainted_any = True
            for nested_k in ("tab", "window", "tabs", "children", "bookmark", "item"):
                if nested_k in node:
                    _scan(node[nested_k], depth + 1)

    for list_k in ("items", "bookmarks", "history", "sessions", "top_sites", "audit_log"):
        if list_k in raw_res_dict:
            _scan(raw_res_dict[list_k])
    if not tainted_any:
        state.policy.source_state(source_key).taint.record_read(
            f"user_context:{uc_action}", is_sensitive=False
        )


async def _finalize_error_result(
    state: HubState,
    res: ToolInvokeResult,
    *,
    tool: str,
    args: dict[str, Any],
    source: str,
    source_key: str,
    evaluation: PolicyEvaluation,
    host: str,
    final_url: str | None,
    final_host: str,
    elapsed_ms: int,
    url_cache_hit: bool | None,
    active_turn_id: str | None,
) -> dict[str, Any]:
    decision_fail = "denied_extension" if res.denied_by_user else "error"
    raw_err = res.error or "Unknown extension error"
    raw_err_low = raw_err.lower()
    err_code = res.error_code if isinstance(res.error_code, str) and res.error_code else None
    if is_extension_policy_block(res, raw_err) and evaluation.mode != PermissionMode.UNATTENDED:
        await _count_block(state, source_key, "denied" if res.denied_by_user else "blocked")
    fail_loop_warn = None
    is_effective_mutation = tool in MUTATING_TOOLS and not (
        (
            tool == "browser_page_tools"
            and str(args.get("action") or "").strip().lower() == "list"
        )
        or (
            tool == "browser_user_context"
            and str(args.get("action") or "").strip().lower() in USER_CONTEXT_READ_ACTIONS
        )
    )
    if is_effective_mutation and not res.denied_by_user:
        fail_loop_warn = _check_action_loop(
            state, tool, args, None, final_url, ok=False, source_key=source_key
        )
    is_hub_emergency_abort = bool(
        state.stopped_by_user
        or raw_err.startswith(("Aborted by emergency stop", "Stopped by user"))
    )
    if is_hub_emergency_abort:
        abort_err = (
            "Aborted by emergency stop"
            if ("emergency stop" in raw_err_low or state.stopped_by_user)
            else raw_err
        )
        err_response: dict[str, Any] = {
            "ok": False,
            "aborted": True,
            "stopped_by_user": True,
            "error": abort_err,
        }
    else:
        safe_err_url = _safe_top_level_url(state, final_url)
        fenced_err = fence_untrusted_content(
            redact_secrets(raw_err),
            origin=safe_err_url or "extension-error",
            max_chars=2000,
        )
        stop_block = res.local_network_block if isinstance(res.local_network_block, dict) else None
        err_response = {
            "ok": False,
            "error": fenced_err,
            **({"current_url": safe_err_url} if safe_err_url else {}),
            **({"error_code": err_code} if err_code else {}),
            "denied_by_user": res.denied_by_user,
            **({"loop_warning": fail_loop_warn} if fail_loop_warn else {}),
            **(
                {
                    "local_network_blocked": True,
                    "local_network_notice": _local_block_error_notice(
                        stop_block, evaluation.mode == PermissionMode.UNATTENDED
                    ),
                }
                if stop_block
                else {}
            ),
        }

    safe_raw_err = redact_secrets(raw_err)
    err_bytes, _ = _measure_result_bytes(err_response)
    state.record_audit(
        source=source,
        tool=tool,
        origin=final_host or host,
        decision=decision_fail,
        ok=False,
        duration_ms=elapsed_ms,
        detail=safe_raw_err,
    )
    state.telemetry.record_hub_tool(
        source=source,
        tool=tool,
        origin=final_host or host,
        decision=decision_fail,
        ok=False,
        duration_ms=elapsed_ms,
        url_cache_hit=url_cache_hit,
        error=safe_raw_err,
        args=None if decision_fail == "denied_policy" else args,
        turn_id=active_turn_id,
        result_bytes=err_bytes,
    )
    return err_response
