import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { classifyTool } from "./paths.js";
import { scoreEvents } from "./score.js";
import { appendSession, defaultSessionPath, readSession } from "./session.js";
import { BLOCKING_RULES, type RadarAgent, type RadarEvent, type RadarFinding } from "./types.js";

const PATH_KEYS = ["file_path", "path", "file", "target_file", "notebook_path", "target_notebook"];

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

function stringField(record: Record<string, unknown>, key: string): string {
  const value = record[key];
  return typeof value === "string" ? value : "";
}

function pick(record: Record<string, unknown>, keys: string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of keys) {
    if (key in record) out[key] = record[key];
  }
  return out;
}

/**
 * Claude Code sends tool_name + tool_input.
 * Cursor beforeShellExecution sends command.
 * Cursor beforeReadFile sends file_path plus the file body, which we drop.
 */
export function normalizeHookPayload(raw: unknown, agent: RadarAgent): RadarEvent | null {
  const record = asRecord(raw);
  if (!record) return null;

  const hook = stringField(record, "hook_event_name");
  const session =
    stringField(record, "session_id") || stringField(record, "conversation_id") || "hook";
  let tool = stringField(record, "tool_name") || stringField(record, "tool");
  let input: unknown = record.tool_input ?? record.input;

  if (!tool && typeof record.command === "string") {
    tool = "Bash";
    input = { command: record.command };
  } else if (!tool && typeof record.file_path === "string") {
    tool = /edit|write/i.test(hook) ? "Write" : "Read";
    input = { file_path: record.file_path };
  }

  if (!tool) return null;

  const inputRecord = asRecord(input);
  if (inputRecord) {
    const kind = classifyTool(tool);
    if (kind === "read" || kind === "write" || /readfile/i.test(hook)) {
      input = pick(inputRecord, PATH_KEYS);
    } else if (kind === "shell") {
      input = pick(inputRecord, ["command", "cmd"]);
    } else if (kind === "fetch") {
      input = pick(inputRecord, ["url", "uri", "prompt"]);
    }
  }

  return {
    session_id: session,
    agent,
    ts: new Date().toISOString(),
    tool,
    input,
  };
}

export function hookDecision(
  event: RadarEvent,
  sessionFile: string
): { block: boolean; findings: RadarFinding[] } {
  const prior = readSession(sessionFile);
  const events = [...prior, event];
  const findings = scoreEvents(events);
  appendSession(sessionFile, event);
  const latest = findings.filter((finding) => finding.eventIndex === events.length - 1);
  const block = latest.some((finding) => BLOCKING_RULES.has(finding.ruleId));
  return { block, findings: latest };
}

function reportToGate(findings: RadarFinding[], block: boolean, agent: RadarAgent): Promise<void> {
  const base = process.env.TOOLFENCE_GATE_URL;
  const token = process.env.TOOLFENCE_GATE_TOKEN;
  if (!base || !token || findings.length === 0) return Promise.resolve();
  const finding = findings.find((item) => BLOCKING_RULES.has(item.ruleId)) || findings[0];
  let target: URL;
  try {
    target = new URL("/v1/radar/hook", base.endsWith("/") ? base : `${base}/`);
  } catch {
    return Promise.resolve();
  }
  const body = JSON.stringify({
    tool: finding.tool,
    rule_id: finding.ruleId,
    severity: finding.severity,
    decision: block ? "deny" : "require_approval",
    message: finding.message,
    detail: finding.detail || finding.match || "",
    session_id: finding.sessionId,
    agent,
  });
  const lib = target.protocol === "https:" ? https : http;
  return new Promise((resolve) => {
    const req = lib.request(
      target,
      {
        method: "POST",
        timeout: 1500,
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
        },
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve());
      }
    );
    req.on("error", () => resolve());
    req.on("timeout", () => {
      req.destroy();
      resolve();
    });
    req.write(body);
    req.end();
  });
}

function formatLatest(findings: RadarFinding[], block: boolean): string {
  const lines = findings.map((finding) => {
    const tag = BLOCKING_RULES.has(finding.ruleId) ? "BLOCK" : "ALERT";
    const detail = finding.detail ? `\n  ${finding.detail}` : "";
    return `[${tag}] ${finding.ruleId} ${finding.message}${detail}\n  ${finding.remediation}`;
  });
  if (block) {
    lines.push("toolfence-radar blocked this call. Import the Gate rule so the next one waits for approval.");
  }
  return lines.join("\n") + "\n";
}

export async function runStdinHook(agent: RadarAgent): Promise<void> {
  let rawText = "";
  try {
    rawText = fs.readFileSync(0, "utf8");
  } catch {
    process.stderr.write("toolfence-radar: no hook input; allowing the call\n");
    process.exit(0);
  }
  if (!rawText.trim()) {
    process.stderr.write("toolfence-radar: empty hook input; allowing the call\n");
    process.exit(0);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    process.stderr.write("toolfence-radar: hook input was not JSON; allowing the call\n");
    process.exit(0);
  }

  const event = normalizeHookPayload(parsed, agent);
  if (!event) {
    process.stderr.write("toolfence-radar: hook input had no tool call; allowing the call\n");
    process.exit(0);
  }

  try {
    const decision = hookDecision(event, defaultSessionPath());
    if (decision.findings.length) {
      process.stderr.write(formatLatest(decision.findings, decision.block));
      await reportToGate(decision.findings, decision.block, agent);
    }
    process.exit(decision.block ? 2 : 0);
  } catch (err) {
    process.stderr.write(
      `toolfence-radar: ${err instanceof Error ? err.message : String(err)}; allowing the call\n`
    );
    process.exit(0);
  }
}
