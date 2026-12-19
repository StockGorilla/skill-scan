import { SEVERITY_RANK, type Severity } from "../types.js";
import type { RadarFinding } from "./types.js";

export interface RadarGateEmit {
  source: "toolfence-radar";
  generated_at: string;
  summary: string;
  policy: {
    deny_tools: string[];
    deny_tags: string[];
    tool_overrides: Record<string, "require_approval">;
    notes: string[];
  };
  paste: {
    deny_tools: string;
    deny_tags: string;
    tool_overrides_json: string;
  };
  how_to_apply: string[];
  findings_considered: number;
}

const GATE_URL = "https://app.toolfence.ai";

export function emitRadarGateRules(
  findings: RadarFinding[],
  minSeverity: Severity = "high"
): RadarGateEmit {
  const threshold = SEVERITY_RANK[minSeverity];
  const considered = findings.filter((finding) => SEVERITY_RANK[finding.severity] >= threshold);
  const toolOverrides: Record<string, "require_approval"> = {};
  const notes: string[] = [];

  for (const finding of considered) {
    if (finding.tool && finding.tool !== "unknown") {
      toolOverrides[finding.tool] = "require_approval";
    }
    notes.push(`${finding.tool} [${finding.ruleId}/${finding.severity}] ${finding.message}`);
  }

  const uniqNotes = [...new Set(notes)].slice(0, 40);
  const overridesSorted = Object.fromEntries(
    Object.entries(toolOverrides).sort(([a], [b]) => a.localeCompare(b))
  );
  const denyTags = considered.length ? ["radar-review"] : [];

  return {
    source: "toolfence-radar",
    generated_at: new Date().toISOString(),
    summary:
      considered.length === 0
        ? "No Radar findings at threshold — no Gate approval suggested."
        : `Suggested Gate approval for ${Object.keys(overridesSorted).length} tool(s) from ${considered.length} Radar finding(s).`,
    policy: {
      deny_tools: [],
      deny_tags: denyTags,
      tool_overrides: overridesSorted,
      notes: uniqNotes,
    },
    paste: {
      deny_tools: "",
      deny_tags: denyTags.join(", "),
      tool_overrides_json: JSON.stringify(overridesSorted, null, 2),
    },
    how_to_apply: [
      `Open Gate → Rules: ${GATE_URL}/`,
      "Merge paste.tool_overrides_json into per-tool overrides so the next call waits for approval.",
      "Merge paste.deny_tags into deny tags if you tag agent sessions.",
      "Save policy, then retry the tool to confirm Inbox behavior.",
    ],
    findings_considered: considered.length,
  };
}

export function formatRadarGateEmit(emit: RadarGateEmit): string {
  return JSON.stringify(emit, null, 2);
}
