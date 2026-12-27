"""Sequential batch execution with failure recovery snapshots and live Side Panel plan updates.

Cohesive pipeline stage helpers extracted from `hub/tool_dispatcher.py` with zero circular imports.
"""

from __future__ import annotations

import re
import time
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any

from hub.pipeline.result_stage import _measure_result_bytes, _safe_top_level_url
from hub.pipeline.stages import _count_block
from hub.pipeline.target_stage import (
    _resolve_source_key,
    _sidepanel_chat_id_from_source_key,
    narrow_terminal_source_key,
)
from hub.pipeline.turn_context import _resolve_active_turn_id
from hub.policy import BATCH_ALLOWED_TOOLS, DEFAULT_SOURCE_KEY, extract_host, security_policy_scope_key
from hub.sanitizer import (
    fence_untrusted_content,
    redact_secrets,
    redact_tool_args,
    sanitize_single_line,
)
from hub.tool_registry import MAX_BATCH_ACTIONS, is_strict_int

if TYPE_CHECKING:
    from hub.server import HubState


# Any sub-action that can trigger navigation, SPA route transitions, or redirect side effects
# invalidates cached tab URLs so subsequent batch steps always evaluate policy against live URLs.
_POTENTIALLY_NAVIGATING_BATCH_TOOLS: frozenset[str] = frozenset(
    {
        "browser_click_ref",
        "browser_click_at",
        "browser_press_and_hold",
        "browser_press_key",
        "browser_type_text",
        "browser_handle_dialog",
        "browser_wait",
        "browser_navigate",
        "browser_navigate_history",
    }
)

_DIALOG_PAUSE_HINT = (
    "JS dialog opened mid-batch. Call browser_handle_dialog(accept=...) then re-run remaining actions."
)
_DIALOG_BLOCKED_ERROR_CODES: frozenset[str] = frozenset(
    {"dialog_open", "pending_dialog", "js_dialog_open", "dialog_blocked"}
)
_DIALOG_BLOCKED_ERR_RE = re.compile(
    r"A JavaScript\s+(?:\w+\s+)?dialog is open|Call browser_handle_dialog first|"
    r"blocked by a (?:modal|javascript) dialog|pending_dialog|dialog_open",
    re.IGNORECASE,
)
_DIALOG_TYPE_FROM_ERR_RE = re.compile(r"A JavaScript\s+(\w+)\s+dialog is open", re.IGNORECASE)


def _bound_redacted_value(val: Any, *, depth: int = 0) -> Any:
    """Recursively bound already-redacted batch remaining-action arg values."""
    if depth >= 5:
        return "[truncated]"
    if isinstance(val, str):
        cleaned = redact_secrets(val)
        return cleaned if len(cleaned) <= 240 else cleaned[:239] + "…"
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(val.items()):
            if idx >= 24:
                out["_truncated_keys"] = len(val) - 24
                break
            out[sanitize_single_line(str(k), max_len=64)] = _bound_redacted_value(
                v, depth=depth + 1
            )
        return out
    if isinstance(val, list):
        bounded = [_bound_redacted_value(item, depth=depth + 1) for item in val[:16]]
        return bounded
    return val


def _sanitize_remaining_actions(actions: list[Any]) -> list[dict[str, Any]]:
    """Return a strictly secret-redacted, bounded list of remaining `{tool, args}` steps."""
    out: list[dict[str, Any]] = []
    for step in actions[:MAX_BATCH_ACTIONS]:
        if not isinstance(step, dict):
            continue
        st_tool = sanitize_single_line(str(step.get("tool") or ""), max_len=64)
        raw_st_args = step.get("args") if isinstance(step.get("args"), dict) else {}
        redacted_args = redact_tool_args(st_tool, raw_st_args)
        bounded_args = _bound_redacted_value(redacted_args) if isinstance(redacted_args, dict) else {}
        out.append({"tool": st_tool, "args": bounded_args})
    return out


def _sanitize_batch_pending_dialog(
    state: Any,
    raw_dlg: Any,
    *,
    fallback_url: str = "",
    fallback_err: str = "",
) -> dict[str, Any]:
    """Build sanitized, nonce-fenced `pending_dialog` metadata (`type`, `message`, `url`, `default_prompt`)."""
    dlg = raw_dlg if isinstance(raw_dlg, dict) else {}
    raw_type = dlg.get("type")
    if isinstance(raw_type, str) and raw_type.strip():
        dlg_type = sanitize_single_line(raw_type, max_len=32)
    else:
        m = _DIALOG_TYPE_FROM_ERR_RE.search(fallback_err or "")
        dlg_type = sanitize_single_line(m.group(1), max_len=32) if m else "unknown"

    raw_url = dlg.get("url") if isinstance(dlg.get("url"), str) and dlg.get("url") else fallback_url
    safe_url = _safe_top_level_url(state, raw_url) if raw_url else ""

    raw_msg = dlg.get("message")
    if isinstance(raw_msg, str) and raw_msg.strip():
        if raw_msg.lstrip().startswith("<untrusted_web_content "):
            safe_msg = raw_msg
        else:
            safe_msg = fence_untrusted_content(
                redact_secrets(sanitize_single_line(raw_msg, max_len=500)),
                origin=safe_url or "js-dialog",
                max_chars=500,
            )
    else:
        safe_msg = ""

    raw_prompt = (
        dlg.get("default_prompt")
        if dlg.get("default_prompt") is not None
        else dlg.get("defaultPrompt")
    )
    if isinstance(raw_prompt, str) and raw_prompt.strip():
        if raw_prompt.lstrip().startswith("<untrusted_web_content "):
            safe_prompt = raw_prompt
        else:
            safe_prompt = fence_untrusted_content(
                redact_secrets(sanitize_single_line(raw_prompt, max_len=300)),
                origin=safe_url or "js-dialog",
                max_chars=300,
            )
    else:
        safe_prompt = ""

    out: dict[str, Any] = {
        "type": dlg_type,
        "message": safe_msg,
        "url": safe_url,
        "default_prompt": safe_prompt,
    }
    if dlg.get("openedBeforeDebugger") is True:
        out["openedBeforeDebugger"] = True
    return out


def _detect_dialog_blocked_failure(
    sub_tool: str,
    sub_res: dict[str, Any],
    step_result_raw: Any,
    err_str: str,
) -> tuple[bool, Any]:
    """Return `(is_dialog_blocked, raw_dialog_or_None)` when a step failed due to an open JS dialog."""
    if sub_tool == "browser_handle_dialog":
        return False, None
    if isinstance(sub_res.get("pending_dialog"), dict) and sub_res["pending_dialog"]:
        return True, sub_res["pending_dialog"]
    if isinstance(step_result_raw, dict):
        if isinstance(step_result_raw.get("pending_dialog"), dict) and step_result_raw["pending_dialog"]:
            return True, step_result_raw["pending_dialog"]
        if step_result_raw.get("dialog_opened"):
            return True, step_result_raw.get("pending_dialog")
    err_code = str(sub_res.get("error_code") or "").strip().lower()
    if err_code in _DIALOG_BLOCKED_ERROR_CODES:
        return True, None
    if err_str and _DIALOG_BLOCKED_ERR_RE.search(err_str):
        return True, None
    return False, None

_TRAILING_SNAPSHOT_SKIP_TOOLS: frozenset[str] = frozenset(
    {
        "browser_read_page",
        "browser_get_page_text",
        "browser_take_screenshot",
    }
)


async def _handle_update_plan(
    state: HubState,
    args: dict[str, Any],
    source: str,
    source_key: str = DEFAULT_SOURCE_KEY,
) -> dict[str, Any]:
    """Update the live task checklist in Hub state and broadcast to Side Panel UI clients."""
    steps = args.get("steps") or []
    plan_steps = [
        {
            "step": sanitize_single_line(s.get("step", ""), max_len=160),
            "status": str(s.get("status", "pending"))
            if str(s.get("status", "pending")) in ("pending", "in_progress", "done", "completed", "failed", "skipped")
            else "pending",
        }
        for s in (steps if isinstance(steps, list) else [])[:20]
        if isinstance(s, dict)
    ]
    plan_chat_id = _sidepanel_chat_id_from_source_key(source_key)
    plans_by_chat = getattr(state, "plans_by_chat", None)
    if plan_chat_id:
        if isinstance(plans_by_chat, dict):
            plans_by_chat[plan_chat_id] = plan_steps
        else:
            state.current_plan = plan_steps
    elif hasattr(state, "_default_plan"):
        state._default_plan = plan_steps
    else:
        state.current_plan = plan_steps
    event: dict[str, Any] = {"type": "plan_update", "steps": plan_steps}
    if plan_chat_id:
        event["chat_id"] = plan_chat_id
    await state.broadcast_to_ui(event)
    plan_resp = {
        "ok": True,
        "result": {"steps": plan_steps, **({"chat_id": plan_chat_id} if plan_chat_id else {})},
    }
    plan_bytes, _ = _measure_result_bytes(plan_resp)
    state.record_audit(source=source, tool="browser_update_plan", origin="local", decision="allowed", ok=True)
    state.telemetry.record_hub_tool(
        source=source,
        tool="browser_update_plan",
        origin="local",
        decision="allowed",
        ok=True,
        duration_ms=0,
        result_bytes=plan_bytes,
    )
    return plan_resp


def _record_batch_telemetry(
    state: HubState,
    *,
    source: str,
    last_url: str,
    decision: str,
    ok: bool,
    started: float,
    step_count: int,
    completed_steps: int,
    response: dict[str, Any],
    error: str = "",
    args: dict[str, Any] | None = None,
    turn_id: str | None = None,
    record_issue: bool = True,
) -> dict[str, Any]:
    """Emit outer `browser_batch` telemetry event with step counts, bytes, ok, and duration_ms."""
    _, host = extract_host(last_url) if last_url else ("", "")
    result_bytes, image_bytes = _measure_result_bytes(response)
    telemetry = getattr(state, "telemetry", None)
    if telemetry is not None and hasattr(telemetry, "record_hub_tool"):
        kw: dict[str, Any] = {
            "source": source,
            "tool": "browser_batch",
            "origin": host or "",
            "decision": decision,
            "ok": ok,
            "duration_ms": max(0, int((time.monotonic() - started) * 1000)),
            "error": error,
            "args": args if not ok else None,
            "turn_id": turn_id,
            "result_bytes": result_bytes,
            "image_bytes": (image_bytes if image_bytes > 0 else None),
            "step_count": step_count,
            "completed_steps": completed_steps,
        }
        if not record_issue:
            kw["record_issue"] = False
        telemetry.record_hub_tool(**kw)
    return response


async def _handle_batch(
    state: HubState,
    args: dict[str, Any],
    source: str,
    started: float,
    client_session: str | None = None,
    *,
    invoke_fn: Callable[..., Awaitable[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Execute up to `MAX_BATCH_ACTIONS` allowlisted sub-tools sequentially with recovery snapshot."""
    batch_source_key = narrow_terminal_source_key(_resolve_source_key(state, source, client_session))
    active_turn_id = _resolve_active_turn_id(state, batch_source_key)
    raw_actions = args.get("actions") or []
    if not isinstance(raw_actions, list) or not raw_actions:
        err = "browser_batch requires a non-empty actions list"
        return _record_batch_telemetry(
            state,
            source=source,
            last_url="",
            decision="error",
            ok=False,
            started=started,
            step_count=0,
            completed_steps=0,
            response={"ok": False, "error": err},
            error=err,
            args=args,
            turn_id=active_turn_id,
        )
    if len(raw_actions) > MAX_BATCH_ACTIONS:
        err = (
            f"browser_batch supports at most {MAX_BATCH_ACTIONS} actions per call; got {len(raw_actions)}. "
            f"Nothing was run. Split the actions into batches of {MAX_BATCH_ACTIONS} or fewer."
        )
        return _record_batch_telemetry(
            state,
            source=source,
            last_url="",
            decision="error",
            ok=False,
            started=started,
            step_count=len(raw_actions),
            completed_steps=0,
            response={"ok": False, "error": err},
            error=err,
            args=args,
            turn_id=active_turn_id,
        )
    step_count = len(raw_actions)
    invoke = invoke_fn if invoke_fn is not None else state.invoke_browser_tool
    batch_tab_id = args.get("tab_id") if is_strict_int(args.get("tab_id")) else None
    results_list: list[dict[str, Any]] = []
    initial_url_by_tab: dict[int | None, str] = {}
    last_url_by_tab: dict[int | None, str] = {}
    last_url = ""
    any_navigation = False
    dirty_tabs: set[int | None] = set()
    for idx, step in enumerate(raw_actions):
        if not isinstance(step, dict):
            err = f"Batch item {idx} must be an object"
            resp_bad_item = {
                "ok": False,
                "error": err,
                "steps": results_list,
                "completed_steps": results_list,
            }
            return _record_batch_telemetry(
                state,
                source=source,
                last_url=last_url,
                decision="error",
                ok=False,
                started=started,
                step_count=step_count,
                completed_steps=len(results_list),
                response=resp_bad_item,
                error=err,
                args=args,
                turn_id=active_turn_id,
            )
        sub_tool = str(step.get("tool", ""))
        if sub_tool not in BATCH_ALLOWED_TOOLS:
            err_msg = f"Tool {sub_tool!r} is not allowed inside browser_batch"
            await _count_block(state, security_policy_scope_key(batch_source_key), "blocked")
            state.record_audit(
                source=source,
                tool=sub_tool or "browser_batch",
                origin="",
                decision="denied_policy",
                ok=False,
                detail=err_msg,
            )
            resp_denied = {
                "ok": False,
                "denied_policy": True,
                "error": err_msg,
                "steps": results_list,
                "completed_steps": results_list,
            }
            return _record_batch_telemetry(
                state,
                source=source,
                last_url=last_url,
                decision="denied_policy",
                ok=False,
                started=started,
                step_count=step_count,
                completed_steps=len(results_list),
                response=resp_denied,
                error=redact_secrets(err_msg),
                args=None,
                turn_id=active_turn_id,
            )
        raw_sub_args = step.get("args")
        if raw_sub_args is None:
            sub_args: dict[str, Any] = {}
        elif isinstance(raw_sub_args, dict):
            sub_args = dict(raw_sub_args)
        else:
            err = f"Batch item {idx} args must be a JSON object"
            resp_bad_args = {
                "ok": False,
                "error": err,
                "steps": results_list,
                "completed_steps": results_list,
            }
            return _record_batch_telemetry(
                state,
                source=source,
                last_url=last_url,
                decision="error",
                ok=False,
                started=started,
                step_count=step_count,
                completed_steps=len(results_list),
                response=resp_bad_args,
                error=err,
                args=args,
                turn_id=active_turn_id,
            )
        if batch_tab_id is not None and "tab_id" not in sub_args:
            sub_args["tab_id"] = batch_tab_id
        # Strip redundant intermediate return_snapshot on non-final batch steps to avoid
        # bloating context; the batch returns one consolidated snapshot at the end.
        if idx < len(raw_actions) - 1 and sub_args.get("return_snapshot"):
            sub_args["return_snapshot"] = False
        step_tid = sub_args.get("tab_id") if is_strict_int(sub_args.get("tab_id")) else None
        effective_tid = step_tid if step_tid is not None else batch_tab_id
        if args.get("return_snapshot", True) and effective_tid not in initial_url_by_tab:
            # Capture pre-step URL per tab BEFORE executing its first step so a navigation or
            # cross-tab step yields same_url=False and takes a full snapshot instead of a stale diff.
            pre_url, _ = await state._resolve_tab_url(effective_tid, source_key=batch_source_key)
            initial_url_by_tab[effective_tid] = pre_url or ""
        force_live = (
            (effective_tid in dirty_tabs)
            or (step_tid in dirty_tabs)
            or (None in dirty_tabs and effective_tid is None)
        )
        invoke_kwargs: dict[str, Any] = {
            "tool": sub_tool,
            "args": sub_args,
            "source": source,
            "current_url": None,
            "client_session": client_session,
            "_force_live_url": force_live,
        }
        if invoke_fn is None:
            invoke_kwargs["_in_batch"] = True
        sub_res = await invoke(**invoke_kwargs)
        step_result_raw = sub_res.get("result")
        # H1: A browser_wait timeout returns ok=True with matched=False; treat it as a step failure
        # that halts the batch and attaches a recovery snapshot rather than blindly running next steps.
        wait_unmatched = (
            sub_tool == "browser_wait"
            and bool(sub_res.get("ok"))
            and isinstance(step_result_raw, dict)
            and step_result_raw.get("matched") is False
        )
        if wait_unmatched:
            wait_err = str(
                step_result_raw.get("error")
                or step_result_raw.get("reason")
                or "Wait condition timed out (matched=False)"
            )
            step_record = {
                "step": idx,
                "tool": sub_tool,
                **sub_res,
                "ok": False,
                "matched": False,
                "error": wait_err,
            }
            effective_ok = False
            effective_err: Any = wait_err
        else:
            step_record = {"step": idx, "tool": sub_tool, **sub_res}
            effective_ok = bool(sub_res.get("ok"))
            effective_err = sub_res.get("error")
        results_list.append(step_record)
        if not effective_ok:
            recovery_snapshot = None
            err_str = str(effective_err or "")
            skip_recovery = bool(
                sub_res.get("denied_by_user")
                or sub_res.get("stopped_by_user")
                or sub_res.get("denied_policy")
                or err_str.startswith("Blocked by security policy:")
            )
            if not skip_recovery:
                dlg_blocked, raw_blocked_dlg = _detect_dialog_blocked_failure(
                    sub_tool, sub_res, step_result_raw, err_str
                )
                if dlg_blocked:
                    dlg_url = str(sub_res.get("current_url") or last_url or "")
                    sanitized_dlg = _sanitize_batch_pending_dialog(
                        state,
                        raw_blocked_dlg,
                        fallback_url=dlg_url,
                        fallback_err=err_str,
                    )
                    safe_remaining = _sanitize_remaining_actions(raw_actions[idx:])
                    dlg_resp = {
                        "ok": True,
                        "paused_for_dialog": True,
                        "result": {
                            "steps_completed": idx,
                            "paused_for_dialog": True,
                            "halted_for_dialog": True,
                            "pending_dialog": sanitized_dlg,
                            "resume_from_index": idx,
                            "remaining_actions": safe_remaining,
                            "hint": _DIALOG_PAUSE_HINT,
                            "steps": results_list,
                        },
                        "current_url": _safe_top_level_url(state, dlg_url),
                    }
                    return _record_batch_telemetry(
                        state,
                        source=source,
                        last_url=dlg_url,
                        decision="allowed",
                        ok=True,
                        started=started,
                        step_count=step_count,
                        completed_steps=idx,
                        response=dlg_resp,
                        turn_id=active_turn_id,
                    )
            if args.get("return_snapshot", True) and not skip_recovery:
                rec_args: dict[str, Any] = {"interactive_only": True, "max_nodes": 180}
                # H7: Fetch recovery snapshot from the step's effective_tid (not batch_tab_id)
                if effective_tid is not None:
                    rec_args["tab_id"] = effective_tid
                rec_snap = await invoke(
                    tool="browser_read_page",
                    args=rec_args,
                    source=source,
                    current_url=None,
                    client_session=client_session,
                    _force_live_url=True,
                )
                if rec_snap.get("ok"):
                    recovery_snapshot = rec_snap.get("result")
            fail_err = f"Batch stopped at step {idx} ({sub_tool}): {effective_err}"
            fail_decision = (
                "denied_policy"
                if sub_res.get("denied_policy")
                else ("denied_extension" if sub_res.get("denied_by_user") else ("stopped" if sub_res.get("stopped_by_user") else "error"))
            )
            fail_resp = {
                "ok": False,
                "error": fail_err,
                "steps": results_list,
                "completed_steps": results_list,
                **({"wait_timed_out": True} if wait_unmatched else {}),
                **({"stopped_by_user": True} if sub_res.get("stopped_by_user") else {}),
                **({"denied_policy": True} if sub_res.get("denied_policy") else {}),
                **({"denied_by_user": True} if sub_res.get("denied_by_user") else {}),
                **({"recovery_snapshot": recovery_snapshot} if recovery_snapshot is not None else {}),
            }
            return _record_batch_telemetry(
                state,
                source=source,
                last_url=last_url,
                decision=fail_decision,
                ok=False,
                started=started,
                step_count=step_count,
                completed_steps=len(results_list),
                response=fail_resp,
                error=redact_secrets(fail_err),
                args=None if fail_decision == "denied_policy" else args,
                turn_id=active_turn_id,
                record_issue=False,
            )
        tab_urls = getattr(state, "_tab_urls", None)
        full_step_url = (
            tab_urls.get(effective_tid)
            if isinstance(tab_urls, dict) and effective_tid is not None and tab_urls.get(effective_tid)
            else sub_res.get("current_url")
        )
        if full_step_url:
            last_url = str(full_step_url)
            last_url_by_tab[effective_tid] = last_url
        if sub_tool in ("browser_navigate", "browser_navigate_history", "browser_switch_tab"):
            any_navigation = True
        if sub_tool in _POTENTIALLY_NAVIGATING_BATCH_TOOLS or not sub_res.get("current_url"):
            dirty_tabs.add(effective_tid)
            if step_tid is None:
                dirty_tabs.add(None)
        if sub_tool in ("browser_navigate", "browser_switch_tab") and isinstance(sub_res.get("result"), dict):
            new_tid = sub_res["result"].get("tab_id")
            if not is_strict_int(new_tid) and sub_tool == "browser_switch_tab":
                new_tid = sub_args.get("tab_id")
            if is_strict_int(new_tid):
                batch_tab_id = new_tid
                new_full_url = (
                    tab_urls.get(new_tid)
                    if isinstance(tab_urls, dict) and tab_urls.get(new_tid)
                    else sub_res.get("current_url")
                )
                if new_full_url:
                    last_url_by_tab[new_tid] = str(new_full_url)
                if sub_tool == "browser_navigate" or not sub_res.get("current_url"):
                    dirty_tabs.add(new_tid)
        # Pause cleanly if this step triggered a JS modal dialog unless the very next step handles it
        step_result = sub_res.get("result")
        if isinstance(step_result, dict) and (
            step_result.get("pending_dialog") or step_result.get("dialog_opened")
        ):
            next_tool = (
                str(raw_actions[idx + 1].get("tool", ""))
                if idx + 1 < len(raw_actions) and isinstance(raw_actions[idx + 1], dict)
                else ""
            )
            if next_tool != "browser_handle_dialog":
                sanitized_dlg = _sanitize_batch_pending_dialog(
                    state,
                    step_result.get("pending_dialog"),
                    fallback_url=last_url,
                )
                safe_remaining = _sanitize_remaining_actions(raw_actions[idx + 1 :])
                dlg_resp = {
                    "ok": True,
                    "paused_for_dialog": True,
                    "result": {
                        "steps_completed": len(results_list),
                        "paused_for_dialog": True,
                        "halted_for_dialog": True,
                        "pending_dialog": sanitized_dlg,
                        "resume_from_index": idx + 1,
                        "remaining_actions": safe_remaining,
                        "hint": _DIALOG_PAUSE_HINT,
                        "steps": results_list,
                    },
                    "current_url": _safe_top_level_url(state, last_url),
                }
                return _record_batch_telemetry(
                    state,
                    source=source,
                    last_url=last_url,
                    decision="allowed",
                    ok=True,
                    started=started,
                    step_count=step_count,
                    completed_steps=len(results_list),
                    response=dlg_resp,
                    turn_id=active_turn_id,
                )

    final_snapshot = None
    last_step_tool = str(results_list[-1].get("tool") or "") if results_list else ""
    if args.get("return_snapshot", True) and last_step_tool not in _TRAILING_SNAPSHOT_SKIP_TOOLS:
        tab_first_url = initial_url_by_tab.get(batch_tab_id, "")
        tab_last_url = last_url_by_tab.get(batch_tab_id, "")
        same_url = bool(tab_first_url and tab_last_url and tab_first_url == tab_last_url and not any_navigation)
        snap_args: dict[str, Any] = {
            "interactive_only": True,
            "max_nodes": 120,
            "snapshot_mode": "diff" if same_url else "full",
        }
        if batch_tab_id is not None:
            snap_args["tab_id"] = batch_tab_id
        snap_res = await invoke(
            tool="browser_read_page",
            args=snap_args,
            source=source,
            current_url=None,
            client_session=client_session,
            _force_live_url=(batch_tab_id in dirty_tabs or (None in dirty_tabs and batch_tab_id is None)),
        )
        if snap_res.get("ok"):
            final_snapshot = snap_res.get("result")
    ok_resp = {
        "ok": True,
        "result": {
            "steps_completed": len(results_list),
            "steps": results_list,
            "snapshot": final_snapshot,
        },
        "current_url": _safe_top_level_url(state, last_url),
    }
    return _record_batch_telemetry(
        state,
        source=source,
        last_url=last_url,
        decision="allowed",
        ok=True,
        started=started,
        step_count=step_count,
        completed_steps=len(results_list),
        response=ok_resp,
        turn_id=active_turn_id,
    )
