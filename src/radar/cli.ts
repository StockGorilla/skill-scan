import fs from "node:fs";
import path from "node:path";
import { SEVERITY_RANK, type Severity } from "../types.js";
import { packageVersion, TOOL_NAME } from "../version.js";
import { emitRadarGateRules, formatRadarGateEmit } from "./emit.js";
import { formatRadarJson, formatRadarText } from "./format.js";
import { parseEvents, scoreEvents } from "./score.js";
import type { RadarFinding } from "./types.js";

interface RadarArgs {
  help: boolean;
  events: string | null;
  format: "text" | "json";
  failOn: Severity;
  output: string | null;
  quiet: boolean;
  emitGate: boolean;
}

function printRadarHelp(): void {
  process.stdout.write(`${TOOL_NAME} radar — score an agent session for misuse

Usage:
  ${TOOL_NAME} radar --events <session.jsonl> [options]

Options:
  --events <file>                   JSONL of tool-call events (required)
  --format <text|json>              Output format (default: text)
  --fail-on <critical|high|medium|low|info>
                                    Exit 1 at this severity (default: high)
  --emit-gate-rules                 Write Gate require_approval overrides for the tools that fired
  --output <file>                   Write the report to a file
  --quiet                           Skip the stderr hint
  -h, --help                        Show help

A session event is one JSON object per line:
  {"session_id":"s","agent":"claude-code","ts":"2026-12-19T17:00:00Z","tool":"Read","input":{"file_path":".env"}}

Exit codes:
  0  clean, or below --fail-on
  1  findings at or above --fail-on
  2  error

Hooks (block on critical, alert on high):
  hooks/claude-code.mjs     Claude Code PreToolUse
  hooks/cursor.mjs          Cursor beforeShellExecution / beforeMCPExecution / beforeReadFile / preToolUse
`);
}

function parseRadarArgs(argv: string[]): RadarArgs {
  const args: RadarArgs = {
    help: false,
    events: null,
    format: "text",
    failOn: "high",
    output: null,
    quiet: false,
    emitGate: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    if (flag === "-h" || flag === "--help") {
      args.help = true;
      continue;
    }
    if (flag === "--quiet") {
      args.quiet = true;
      continue;
    }
    if (flag === "--emit-gate-rules") {
      args.emitGate = true;
      continue;
    }
    if (flag === "--events") {
      args.events = argv[++i] || null;
      if (!args.events) throw new Error("--events requires a path");
      continue;
    }
    if (flag === "--format") {
      const value = argv[++i];
      if (value !== "text" && value !== "json") throw new Error("Invalid --format");
      args.format = value;
      continue;
    }
    if (flag === "--fail-on") {
      const value = argv[++i] as Severity;
      if (!value || !(value in SEVERITY_RANK)) throw new Error("Invalid --fail-on");
      args.failOn = value;
      continue;
    }
    if (flag === "--output") {
      args.output = argv[++i] || null;
      if (!args.output) throw new Error("--output requires a path");
      continue;
    }
    throw new Error(`Unknown option: ${flag}`);
  }
  return args;
}

function fails(findings: RadarFinding[], failOn: Severity): boolean {
  const threshold = SEVERITY_RANK[failOn];
  return findings.some((finding) => SEVERITY_RANK[finding.severity] >= threshold);
}

function finish(code: number, body: string, output: string | null, quiet: boolean, label: string): void {
  const text = body.endsWith("\n") ? body : `${body}\n`;
  if (output) {
    fs.mkdirSync(path.dirname(path.resolve(output)), { recursive: true });
    fs.writeFileSync(output, text, "utf8");
    if (!quiet) process.stderr.write(`Wrote ${label} → ${output}\n`);
    process.exit(code);
  }
  process.stdout.write(text, (err) => {
    process.exit(err ? 2 : code);
  });
}

export function runRadar(argv: string[]): void {
  const args = parseRadarArgs(argv);
  if (args.help) {
    printRadarHelp();
    process.exit(0);
  }
  if (!args.events) throw new Error("--events is required");
  if (!fs.existsSync(args.events)) throw new Error(`session file not found: ${args.events}`);

  const events = parseEvents(fs.readFileSync(args.events, "utf8"));
  const findings = scoreEvents(events);
  const code = fails(findings, args.failOn) ? 1 : 0;

  if (args.emitGate) {
    const emit = emitRadarGateRules(findings, args.failOn);
    if (!args.quiet) {
      process.stderr.write(emit.how_to_apply.map((step, i) => `${i + 1}. ${step}`).join("\n") + "\n");
    }
    finish(code, formatRadarGateEmit(emit), args.output, args.quiet, "gate-rules");
    return;
  }

  const body =
    args.format === "json"
      ? formatRadarJson(events, findings)
      : formatRadarText(events, findings, packageVersion());
  finish(code, body, args.output, args.quiet, args.format);
}
