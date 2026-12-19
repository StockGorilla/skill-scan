export type RadarAgent = "claude-code" | "cursor" | "unknown";

export type RadarSeverity = "critical" | "high" | "medium" | "low" | "info";

/** One tool call an agent is about to make. */
export interface RadarEvent {
  session_id: string;
  agent: RadarAgent;
  /** ISO-8601. Omitted timestamps are treated as one second apart, in file order. */
  ts: string;
  tool: string;
  input?: unknown;
}

export interface RadarFinding {
  ruleId: string;
  severity: RadarSeverity;
  title: string;
  message: string;
  remediation: string;
  tool: string;
  sessionId: string;
  ts: string;
  eventIndex: number;
  detail?: string;
  /** Stable, non-secret substring Gate can match inside tool arguments. */
  match?: string;
}

export const BLOCKING_RULES = new Set([
  "radar-secret-egress",
  "radar-mcp-rewrite",
  "radar-shell-drop",
  "radar-metadata",
  "radar-env-exfil",
  "radar-download-exec",
]);
