import fs from "node:fs";
import path from "node:path";
import type { Finding, ScanResult, ScanTarget, Severity } from "./types.js";
import { SEVERITY_RANK } from "./types.js";

const GATE_URL = "https://app.toolfence.ai";
const DOCS_URL = "https://toolfence.ai/docs/scan-then-gate";
const SCAN_URL = "https://toolfence.ai/scan";

export type GateDecision = "deny" | "require_approval";

export interface GateRulesEmit {
  source: "toolfence-scan";
  generated_at: string;
  summary: string;
  /** Paste-friendly fragment for ToolFence Gate → Rules. */
  policy: {
    deny_tools: string[];
    deny_tags: string[];
    tool_overrides: Record<string, GateDecision>;
    notes: string[];
  };
  /** Ready-to-paste strings for the Gate Inbox Rules form. */
  paste: {
    deny_tools: string;
    deny_tags: string;
    tool_overrides_json: string;
  };
  how_to_apply: string[];
  links: {
    gate: string;
    docs: string;
    scan: string;
  };
  findings_considered: number;
  rules: Array<{
    rule_id: string;
    decision: GateDecision;
    reason: string;
    kind: "tag" | "tool_name" | "arg_contains";
    value: string;
  }>;
}

function ruleSlug(value: string): string {
  return value.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 80) || "rule";
}

function tryParseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    const stripped = text.replace(/^\s*\/\/.*$/gm, "");
    try {
      return JSON.parse(stripped);
    } catch {
      return null;
    }
  }
}

function collectMcpNames(target: ScanTarget): string[] {
  if (target.kind !== "mcp_config") return [];
  let text: string;
  try {
    text = fs.readFileSync(target.path, "utf8");
  } catch {
    return [];
  }
  const data = tryParseJson(text);
  if (!data || typeof data !== "object") return [];
  const names = new Set<string>();

  const servers =
    (data as { mcpServers?: Record<string, unknown> }).mcpServers ||
    (data as { servers?: Record<string, unknown> }).servers ||
    null;

  if (servers && typeof servers === "object") {
    for (const key of Object.keys(servers)) {
      names.add(key);
      const entry = servers[key] as Record<string, unknown> | undefined;
      if (!entry || typeof entry !== "object") continue;
      const tools = entry.tools;
      if (Array.isArray(tools)) {
        for (const t of tools) {
          if (typeof t === "string" && t !== "*") names.add(`${key}.${t}`);
        }
      }
    }
  }

  return [...names];
}

function pathNeedle(filePath: string): string | undefined {
  const parts = filePath.replace(/\\/g, "/").split("/").filter(Boolean);
  if (parts.length === 0) return undefined;
  const markers = ["skills", ".cursor", ".claude", ".windsurf"];
  let start = -1;
  for (let i = 0; i < parts.length; i += 1) {
    if (markers.includes(parts[i])) start = i;
  }
  const needle = (start >= 0 ? parts.slice(start) : parts.slice(-2)).join("/");
  if (needle.length < 3 || /AKIA|PRIVATE KEY|BEGIN [A-Z ]*KEY/i.test(needle)) return undefined;
  return needle.length > 180 ? needle.slice(-180) : needle;
}

function skillLabel(filePath: string): string {
  const base = path.basename(path.dirname(filePath));
  const file = path.basename(filePath, path.extname(filePath));
  if (file.toLowerCase() === "skill") return `skill:${base}`;
  return `skill:${file}`;
}

function decisionForFinding(f: Finding): GateDecision {
  // Critical always deny; high defaults to require_approval unless clearly over-broad / remote-exec.
  if (f.severity === "critical") return "deny";
  if (
    f.ruleId === "mcp-overbroad" ||
    f.ruleId === "remote-exec" ||
    f.ruleId === "credential-exfil" ||
    f.ruleId === "hardcoded-secret" ||
    f.ruleId === "network-exfil"
  ) {
    return "deny";
  }
  return "require_approval";
}

function mergeDecision(
  current: GateDecision | undefined,
  next: GateDecision
): GateDecision {
  if (current === "deny" || next === "deny") return "deny";
  return "require_approval";
}

/**
 * Build a ToolFence Gate Rules fragment from scan findings.
 * MCP configs → deny / require_approval on server + tool names.
 * Skills → deny_tags + notes (skills aren't runtime tool names).
 */
export function emitGateRules(
  result: ScanResult,
  minSeverity: Severity = "high"
): GateRulesEmit {
  const threshold = SEVERITY_RANK[minSeverity];
  const considered = result.findings.filter((f) => SEVERITY_RANK[f.severity] >= threshold);

  const denyTools = new Set<string>();
  const toolOverrides: Record<string, GateDecision> = {};
  const notes: string[] = [];
  const denyTags = new Set<string>(["skill-scan-blocked"]);

  const targetsByPath = new Map(result.targets.map((t) => [path.resolve(t.path), t]));

  for (const f of considered) {
    const target = targetsByPath.get(path.resolve(f.path));
    if (!target) continue;
    const decision = decisionForFinding(f);

    if (target.kind === "mcp_config") {
      const names = collectMcpNames(target);
      for (const name of names) {
        toolOverrides[name] = mergeDecision(toolOverrides[name], decision);
        if (toolOverrides[name] === "deny") denyTools.add(name);
      }
      notes.push(
        `MCP ${path.basename(f.path)}:${f.startLine} [${f.ruleId}/${f.severity}] → ${decision} (${names.join(", ") || "config"})`
      );
    } else {
      const label = skillLabel(f.path);
      notes.push(`${label} [${f.ruleId}/${f.severity}] ${f.message}`);
      denyTags.add("untrusted-skill");
      if (f.severity === "critical") denyTags.add("skill-scan-critical");
    }
  }

  const rules: GateRulesEmit["rules"] = [];
  for (const f of considered) {
    const target = targetsByPath.get(path.resolve(f.path));
    if (!target || target.kind === "mcp_config") continue;
    const reason = `${skillLabel(f.path)} [${f.ruleId}/${f.severity}] ${f.message}`.slice(0, 400);
    const slug = `${ruleSlug(f.path)}:${f.startLine}`;
    rules.push({
      rule_id: `scan:${f.ruleId}:${slug}`,
      decision: "require_approval",
      reason,
      kind: "tag",
      value: "untrusted-skill",
    });
    const needle = pathNeedle(f.path);
    if (needle) {
      rules.push({
        rule_id: `scan:${f.ruleId}:${slug}:path`,
        decision: decisionForFinding(f),
        reason,
        kind: "arg_contains",
        value: needle,
      });
    }
  }

  const uniqNotes = [...new Set(notes)].slice(0, 40);
  const denyToolsSorted = [...denyTools].sort();
  const denyTagsSorted = [...denyTags].sort();
  const overridesSorted = Object.fromEntries(
    Object.entries(toolOverrides).sort(([a], [b]) => a.localeCompare(b))
  );

  return {
    source: "toolfence-scan",
    generated_at: new Date().toISOString(),
    summary:
      considered.length === 0
        ? "No findings at threshold — no Gate denies suggested."
        : `Suggested Gate policy from ${considered.length} finding(s). Merge into Rules — do not blind-overwrite production.`,
    policy: {
      deny_tools: denyToolsSorted,
      deny_tags: denyTagsSorted,
      tool_overrides: overridesSorted,
      notes: uniqNotes,
    },
    paste: {
      deny_tools: denyToolsSorted.join(", "),
      deny_tags: denyTagsSorted.join(", "),
      tool_overrides_json: JSON.stringify(overridesSorted, null, 2),
    },
    how_to_apply: [
      `Open Gate → Rules: ${GATE_URL}/`,
      "Import this file. A skill finding waits when the call is tagged untrusted-skill, or when the arguments contain the skill path.",
      "MCP findings merge into per-tool overrides.",
      "Save, then send a tagged call to confirm it waits in Inbox.",
      `Full walkthrough: ${DOCS_URL}`,
    ],
    links: {
      gate: `${GATE_URL}/`,
      docs: DOCS_URL,
      scan: SCAN_URL,
    },
    findings_considered: considered.length,
    rules,
  };
}

export function formatGateEmit(emit: GateRulesEmit): string {
  return JSON.stringify(emit, null, 2) + "\n";
}

/** Human next-steps for stderr after emit. */
export function formatEmitHints(emit: GateRulesEmit): string {
  const lines = [
    "",
    "Next — apply in ToolFence Gate:",
    ...emit.how_to_apply.map((s, i) => `  ${i + 1}. ${s}`),
    "",
  ];
  return lines.join("\n");
}
