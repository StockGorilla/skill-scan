import { redactEvent, redactString } from "./redact.js";
import type { RadarEvent, RadarFinding } from "./types.js";

export function formatRadarText(
  events: RadarEvent[],
  findings: RadarFinding[],
  version: string
): string {
  const lines = [
    `toolfence-radar v${version} · ${events.length} event${events.length === 1 ? "" : "s"} · ${findings.length} finding${findings.length === 1 ? "" : "s"}`,
    "",
  ];
  if (!findings.length) {
    lines.push("No Radar findings.");
    return lines.join("\n");
  }
  for (const finding of findings) {
    lines.push(`[${finding.severity.toUpperCase()}] ${finding.ruleId}`);
    lines.push(`  ${finding.sessionId} · ${finding.tool} · ${finding.ts || "no timestamp"}`);
    lines.push(`  ${redactString(finding.message)}`);
    if (finding.detail) lines.push(`  > ${finding.detail}`);
    lines.push(`  fix: ${finding.remediation}`);
    lines.push("");
  }
  return lines.join("\n").trimEnd();
}

export function formatRadarJson(events: RadarEvent[], findings: RadarFinding[]): string {
  const safeFindings = findings.map((finding) => ({
    ...finding,
    message: redactString(finding.message),
    detail: finding.detail ? redactString(finding.detail) : undefined,
  }));
  return JSON.stringify(
    {
      source: "toolfence-radar",
      eventCount: events.length,
      findings: safeFindings,
      events: events.map(redactEvent),
    },
    null,
    2
  );
}
