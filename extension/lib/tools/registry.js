/**
 * Central descriptor registry for all extension-bound tools (41 public + 2 internal = 43).
 */

import { CODEMODE_TOOLS } from "./codemode_tools.js";
import { INPUT_TOOLS } from "./input_tools.js";
import { INTERNAL_TOOLS } from "./internal_tools.js";
import { MEDIA_UTIL_TOOLS } from "./media_util_tools.js";
import { NAVIGATION_TOOLS } from "./navigation_tools.js";
import { READ_TOOLS } from "./read_tools.js";
import { TAB_TOOLS } from "./tab_tools.js";
import { USER_CONTEXT_TOOLS } from "./user_context_tools.js";
import { WEBMCP_TOOLS } from "./webmcp_tools.js";

export const TOOL_DESCRIPTOR_LIST = Object.freeze([
  ...INTERNAL_TOOLS,
  ...TAB_TOOLS,
  ...NAVIGATION_TOOLS,
  ...READ_TOOLS,
  ...INPUT_TOOLS,
  ...MEDIA_UTIL_TOOLS,
  ...WEBMCP_TOOLS,
  ...CODEMODE_TOOLS,
  ...USER_CONTEXT_TOOLS,
]);

export const TOOL_DESCRIPTORS = new Map();
for (const desc of TOOL_DESCRIPTOR_LIST) {
  if (!desc || typeof desc.name !== "string" || !desc.name) {
    throw new Error("Invalid tool descriptor: missing name");
  }
  if (TOOL_DESCRIPTORS.has(desc.name)) {
    throw new Error(`Duplicate tool descriptor registered: ${desc.name}`);
  }
  TOOL_DESCRIPTORS.set(desc.name, Object.freeze(desc));
}

export const DESCRIPTOR_APPROVAL_BOUND_TOOLS = new Set(
  TOOL_DESCRIPTOR_LIST.filter((d) => d.approvalBound).map((d) => d.name)
);
export const DESCRIPTOR_ORIGIN_BIND_EXEMPT_TOOLS = new Set(
  TOOL_DESCRIPTOR_LIST.filter((d) => d.originBindExempt).map((d) => d.name)
);
export const DESCRIPTOR_PAGE_STATE_TOOLS = new Set(
  TOOL_DESCRIPTOR_LIST.filter((d) => d.attachPageState).map((d) => d.name)
);
export const DESCRIPTOR_READ_ONLY_TOOLS = new Set(
  TOOL_DESCRIPTOR_LIST.filter((d) => d.readOnly).map((d) => d.name)
);
