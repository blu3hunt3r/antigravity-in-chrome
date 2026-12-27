#!/usr/bin/env python3
"""Generate TypeScript security & tool registry constants from Python single sources of truth.

Sources:
- hub/tool_registry.py
- hub/policy.py

Target:
- extension/src/shared/security_constants.ts

Run with `--check` in CI/tests to verify zero contract drift.
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hub.policy import (
    BLOCKED_SCHEMES,
    BLOCKED_UPLOAD_EXTENSIONS,
    BLOCKED_UPLOAD_FILENAMES,
    BLOCKED_UPLOAD_PATH_PARTS,
    DEFAULT_DENIED_DOMAINS,
    DEFAULT_SENSITIVE_DOMAINS,
    EXTERNAL_SCOPE_PREFIXES,
    SCHEDULED_SCOPE_PREFIX,
    SCOPE_CONTRACT_GOLDEN_CASES,
    SIDEPANEL_CHAT_PREFIX,
    SIDEPANEL_SCOPED_PREFIXES,
    SIDEPANEL_SOURCE_KEY,
)
from hub.tool_registry import (
    BATCH_ALLOWED_TOOLS,
    HUB_LOCAL_TOOLS,
    MAX_BATCH_ACTIONS,
    MAX_FORM_FIELDS,
    MUTATING_TOOLS,
    READ_ONLY_TOOLS,
    TOOL_REGISTRY,
    URL_EXEMPT_TOOLS,
    VIEWPORT_HEIGHT_RANGE,
    VIEWPORT_SCALE_RANGE,
    VIEWPORT_WIDTH_RANGE,
)

TARGET_PATH = ROOT / "extension" / "src" / "shared" / "security_constants.ts"


def _fmt_string_array(values: list[str], indent: int = 2) -> str:
    pad = " " * indent
    inner = "\n".join(f"{pad}{json.dumps(v, ensure_ascii=True)}," for v in values)
    return f"[\n{inner}\n]"


def render_security_constants_ts() -> str:
    tool_names = list(TOOL_REGISTRY.keys())
    read_only = sorted(READ_ONLY_TOOLS)
    mutating = sorted(MUTATING_TOOLS)
    url_exempt = sorted(URL_EXEMPT_TOOLS)
    batch_allowed = sorted(BATCH_ALLOWED_TOOLS)
    hub_local = sorted(HUB_LOCAL_TOOLS)

    blocked_scheme_names = sorted(BLOCKED_SCHEMES)
    blocked_schemes_colon = [f"{s}:" for s in blocked_scheme_names]
    denied_domains = list(DEFAULT_DENIED_DOMAINS)
    sensitive_domains = list(DEFAULT_SENSITIVE_DOMAINS)
    blocked_upload_exts = list(BLOCKED_UPLOAD_EXTENSIONS)
    blocked_upload_names = sorted(BLOCKED_UPLOAD_FILENAMES)
    blocked_upload_parts = sorted(BLOCKED_UPLOAD_PATH_PARTS)
    sidepanel_scoped_prefixes = list(SIDEPANEL_SCOPED_PREFIXES)
    external_scope_prefixes = list(EXTERNAL_SCOPE_PREFIXES)
    golden_scope_entries = [
        (
            f"  {{ scope: {json.dumps(scope)}, isSidepanel: {'true' if is_sp else 'false'}, "
            f"isExternal: {'true' if is_ext else 'false'}, kind: {json.dumps(kind)} }},"
        )
        for scope, is_sp, is_ext, kind in SCOPE_CONTRACT_GOLDEN_CASES
    ]
    golden_scope_block = "[\n" + "\n".join(golden_scope_entries) + "\n]"

    registry_entries: list[str] = []
    for name in tool_names:
        spec = TOOL_REGISTRY[name]
        entry = (
            f"  {json.dumps(name)}: {{\n"
            f"    name: {json.dumps(spec.name)},\n"
            f"    risk: {json.dumps(spec.risk)},\n"
            f"    urlExempt: {'true' if spec.url_exempt else 'false'},\n"
            f"    batchAllowed: {'true' if spec.batch_allowed else 'false'},\n"
            f"    hubLocal: {'true' if spec.hub_local else 'false'},\n"
            f"    idempotent: {'true' if spec.idempotent else 'false'},\n"
            f"    summary: {json.dumps(spec.summary, ensure_ascii=True)},\n"
            f"  }},"
        )
        registry_entries.append(entry)

    registry_block = "{\n" + "\n".join(registry_entries) + "\n}"

    lines = [
        "// AUTO-GENERATED FILE — DO NOT EDIT MANUALLY.",
        "// Source of truth: hub/tool_registry.py and hub/policy.py.",
        "// Regenerate with: .venv/bin/python scripts/generate_contracts.py",
        "",
        f"export const TOOL_NAMES = {_fmt_string_array(tool_names)} as const;",
        "",
        "export type BrowserToolName = (typeof TOOL_NAMES)[number];",
        "",
        'export type ToolRisk = "read_only" | "mutating";',
        "",
        "export interface ToolSpecEntry {",
        "  readonly name: BrowserToolName;",
        "  readonly risk: ToolRisk;",
        "  readonly urlExempt: boolean;",
        "  readonly batchAllowed: boolean;",
        "  readonly hubLocal: boolean;",
        "  readonly idempotent: boolean;",
        "  readonly summary: string;",
        "}",
        "",
        f"export const TOOL_REGISTRY: Readonly<Record<BrowserToolName, ToolSpecEntry>> = {registry_block} as const;",
        "",
        f"export const READ_ONLY_TOOLS: ReadonlySet<BrowserToolName> = new Set<BrowserToolName>({_fmt_string_array(read_only)});",
        "",
        f"export const MUTATING_TOOLS: ReadonlySet<BrowserToolName> = new Set<BrowserToolName>({_fmt_string_array(mutating)});",
        "",
        "export const ALL_BROWSER_TOOLS: ReadonlySet<BrowserToolName> = new Set<BrowserToolName>(TOOL_NAMES);",
        "",
        f"export const URL_EXEMPT_TOOLS: ReadonlySet<BrowserToolName> = new Set<BrowserToolName>({_fmt_string_array(url_exempt)});",
        "",
        f"export const BATCH_ALLOWED_TOOLS: ReadonlySet<BrowserToolName> = new Set<BrowserToolName>({_fmt_string_array(batch_allowed)});",
        "",
        f"export const HUB_LOCAL_TOOLS: ReadonlySet<BrowserToolName> = new Set<BrowserToolName>({_fmt_string_array(hub_local)});",
        "",
        f"export const MAX_BATCH_ACTIONS = {int(MAX_BATCH_ACTIONS)} as const;",
        f"export const MAX_FORM_FIELDS = {int(MAX_FORM_FIELDS)} as const;",
        "",
        f"export const VIEWPORT_WIDTH_RANGE: readonly [number, number] = [{int(VIEWPORT_WIDTH_RANGE[0])}, {int(VIEWPORT_WIDTH_RANGE[1])}] as const;",
        f"export const VIEWPORT_HEIGHT_RANGE: readonly [number, number] = [{int(VIEWPORT_HEIGHT_RANGE[0])}, {int(VIEWPORT_HEIGHT_RANGE[1])}] as const;",
        f"export const VIEWPORT_SCALE_RANGE: readonly [number, number] = [{float(VIEWPORT_SCALE_RANGE[0])}, {float(VIEWPORT_SCALE_RANGE[1])}] as const;",
        "",
        "export const VIEWPORT_LIMITS = {",
        "  width: VIEWPORT_WIDTH_RANGE,",
        "  height: VIEWPORT_HEIGHT_RANGE,",
        "  scale: VIEWPORT_SCALE_RANGE,",
        "} as const;",
        "",
        "// Bare scheme names matching Python hub/policy.py BLOCKED_SCHEMES.",
        f"export const BLOCKED_SCHEME_NAMES: readonly string[] = {_fmt_string_array(blocked_scheme_names)} as const;",
        "",
        "// URL.protocol values (with trailing ':') matching extension/lib/policy.js BLOCKED_SCHEMES.",
        f"export const BLOCKED_SCHEMES: ReadonlySet<string> = new Set<string>({_fmt_string_array(blocked_schemes_colon)});",
        "",
        f"export const DEFAULT_DENIED_DOMAINS: readonly string[] = {_fmt_string_array(denied_domains)} as const;",
        "",
        f"export const DEFAULT_SENSITIVE_DOMAINS: readonly string[] = {_fmt_string_array(sensitive_domains)} as const;",
        "",
        f"export const BLOCKED_UPLOAD_EXTENSIONS: readonly string[] = {_fmt_string_array(blocked_upload_exts)} as const;",
        "",
        f"export const BLOCKED_UPLOAD_FILENAMES: ReadonlySet<string> = new Set<string>({_fmt_string_array(blocked_upload_names)});",
        "",
        f"export const BLOCKED_UPLOAD_PATH_PARTS: ReadonlySet<string> = new Set<string>({_fmt_string_array(blocked_upload_parts)});",
        "",
        "// Shared Hub/Extension session scope grammar (source of truth: hub/policy.py).",
        f"export const SIDEPANEL_SOURCE_KEY = {json.dumps(SIDEPANEL_SOURCE_KEY)} as const;",
        f"export const SIDEPANEL_CHAT_PREFIX = {json.dumps(SIDEPANEL_CHAT_PREFIX)} as const;",
        f"export const SIDEPANEL_SCOPED_PREFIXES: readonly string[] = {_fmt_string_array(sidepanel_scoped_prefixes)} as const;",
        f"export const EXTERNAL_SCOPE_PREFIXES: readonly string[] = {_fmt_string_array(external_scope_prefixes)} as const;",
        f"export const SCHEDULED_SCOPE_PREFIX = {json.dumps(SCHEDULED_SCOPE_PREFIX)} as const;",
        "",
        "export interface ScopeContractGoldenCase {",
        "  readonly scope: string;",
        "  readonly isSidepanel: boolean;",
        "  readonly isExternal: boolean;",
        '  readonly kind: "sidepanel" | "scheduled" | "external" | "unknown";',
        "}",
        "",
        f"export const SCOPE_CONTRACT_GOLDEN_CASES: readonly ScopeContractGoldenCase[] = {golden_scope_block} as const;",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate TS security constants from Python Hub contracts.")
    parser.add_argument("--check", action="store_true", help="Fail with exit code 1 if generated TS is out of date.")
    args = parser.parse_args(argv)

    expected = render_security_constants_ts()
    if args.check:
        if not TARGET_PATH.exists():
            print(f"MISSING: {TARGET_PATH} does not exist. Run: .venv/bin/python scripts/generate_contracts.py", file=sys.stderr)
            return 1
        actual = TARGET_PATH.read_text(encoding="utf-8")
        if actual != expected:
            diff = "".join(
                difflib.unified_diff(
                    actual.splitlines(keepends=True),
                    expected.splitlines(keepends=True),
                    fromfile=str(TARGET_PATH),
                    tofile="<generated>",
                    n=2,
                )
            )
            print(f"DRIFT DETECTED in {TARGET_PATH}:\n{diff[:2000]}", file=sys.stderr)
            return 1
        print(f"OK: {TARGET_PATH.relative_to(ROOT)} matches Python Hub contracts ({len(TOOL_REGISTRY)} tools).")
        return 0

    TARGET_PATH.parent.mkdir(parents=True, exist_ok=True)
    TARGET_PATH.write_text(expected, encoding="utf-8")
    print(f"Wrote {TARGET_PATH.relative_to(ROOT)} ({len(expected)} bytes, {len(TOOL_REGISTRY)} tools).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
