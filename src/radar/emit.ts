import { SEVERITY_RANK, type Severity } from "../types.js";
import { BLOCKING_RULES, type RadarFinding } from "./types.js";

export interface RadarGateRule {
  rule_id: string;
  decision: "deny" | "require_approval";
  reason: string;
  kind: "arg_contains" | "tag";
  value: string;
}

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
  rules: RadarGateRule[];
}

function ruleSlug(value: string): string {
  return value.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 80) || "rule";
}

const GATE_URL = "https://app.toolfence.ai";

export function emitRadarGateRules(
  findings: RadarFinding[],
  minSeverity: Severity = "high"
): RadarGateEmit {
  const threshold = SEVERITY_RANK[minSeverity];
  const considered = findings.filter((finding) => SEVERITY_RANK[finding.severity] >= threshold);
  const notes: string[] = [];
  const argRules: RadarGateRule[] = [];
  const tagRules: RadarGateRule[] = [];
  const seen = new Set<string>();

  for (const finding of considered) {
    const decision = BLOCKING_RULES.has(finding.ruleId) ? "deny" : "require_approval";
    const reason = `${finding.tool} [${finding.ruleId}/${finding.severity}] ${finding.message}`.slice(0, 400);
    notes.push(reason);
    if (finding.match) {
      const ruleId = `radar:${finding.ruleId}:${ruleSlug(finding.match)}`;
      if (!seen.has(ruleId)) {
        seen.add(ruleId);
        argRules.push({
          rule_id: ruleId,
          decision,
          reason,
          kind: "arg_contains",
          value: finding.match,
        });
      }
    }
    const tagId = `radar:${finding.ruleId}:tag`;
    if (!seen.has(tagId)) {
      seen.add(tagId);
      tagRules.push({
        rule_id: tagId,
        decision,
        reason,
        kind: "tag",
        value: "radar-review",
      });
    }
  }

  const uniqNotes = [...new Set(notes)].slice(0, 40);
  const denyTags = considered.length ? ["radar-review"] : [];
  const rules = [...argRules, ...tagRules];

  return {
    source: "toolfence-radar",
    generated_at: new Date().toISOString(),
    summary:
      considered.length === 0
        ? "No Radar findings at threshold — no Gate approval suggested."
        : `Suggested Gate rules from ${considered.length} Radar finding(s).`,
    policy: {
      deny_tools: [],
      deny_tags: denyTags,
      tool_overrides: {},
      notes: uniqNotes,
    },
    paste: {
      deny_tools: "",
      deny_tags: denyTags.join(", "),
      tool_overrides_json: "{}",
    },
    how_to_apply: [
      `Open Gate → Rules: ${GATE_URL}/`,
      "Import this file. A critical pattern is denied. A high pattern waits for approval.",
      "Tag the call radar-review, or repeat the matched argument text, and Gate applies the rule.",
      "The hook can also POST the hit when TOOLFENCE_GATE_URL and TOOLFENCE_GATE_TOKEN are set.",
      "Those hits are listed in Gate → Radar for the workspace.",
    ],
    findings_considered: considered.length,
    rules,
  };
}

export function formatRadarGateEmit(emit: RadarGateEmit): string {
  return JSON.stringify(emit, null, 2);
}
