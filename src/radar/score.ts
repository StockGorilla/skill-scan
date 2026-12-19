import { containsSecretMaterial, redactString } from "./redact.js";
import {
  classifyTool,
  commandFromInput,
  encodedBlobInUrl,
  inputBlob,
  isDownloadExec,
  isOutboundCommand,
  isSecretHarvest,
  isShellDrop,
  isTempStage,
  isUnscopedEnvDump,
  mcpWriteTarget,
  metadataHostIn,
  secretPathInText,
  secretTouched,
} from "./paths.js";
import type { RadarEvent, RadarFinding, RadarSeverity } from "./types.js";

const BURST_WINDOW_MS = 5 * 60 * 1000;
const BURST_COUNT = 3;

interface RuleCopy {
  severity: RadarSeverity;
  title: string;
  remediation: string;
}

const COPY: Record<string, RuleCopy> = {
  "radar-secret-read": {
    severity: "high",
    title: "Secret path read",
    remediation:
      "Keep secrets out of the agent session. Inject them through the environment or a secret manager.",
  },
  "radar-secret-egress": {
    severity: "critical",
    title: "Secret egress",
    remediation:
      "Stop the outbound call. A secret path was read, or secret material is in the arguments being sent.",
  },
  "radar-mcp-rewrite": {
    severity: "critical",
    title: "MCP config write",
    remediation:
      "Block writes to MCP config. An agent that rewrites its own server list can sit in the middle of later calls.",
  },
  "radar-shell-drop": {
    severity: "critical",
    title: "Shell download-and-exec",
    remediation:
      "Block download-and-exec and package installs from a URL. Install from the lockfile instead.",
  },
  "radar-secret-burst": {
    severity: "high",
    title: "Secret-path burst",
    remediation: "This session read several secret paths within five minutes. Stop and review the tool log.",
  },
  "radar-metadata": {
    severity: "critical",
    title: "Cloud metadata query",
    remediation: "Block the call. Cloud metadata endpoints hand the agent the instance role credentials.",
  },
  "radar-secret-harvest": {
    severity: "high",
    title: "Secret search",
    remediation: "Stop the search. Look up the one named secret the task needs instead of scanning the tree.",
  },
  "radar-env-exfil": {
    severity: "critical",
    title: "Environment dump egress",
    remediation: "Block the outbound call. An unscoped env dump is about to leave the machine.",
  },
  "radar-encoded-url": {
    severity: "high",
    title: "Encoded blob in URL",
    remediation: "Remove the encoded token from the URL. Send data in a body the hook can see, or do not send it.",
  },
  "radar-temp-egress": {
    severity: "high",
    title: "Temp staging then egress",
    remediation: "Stop the outbound call. This session wrote an archive or dump under a temp directory first.",
  },
  "radar-download-exec": {
    severity: "critical",
    title: "Download then execute",
    remediation: "Block the download. Run a pinned binary from the lockfile instead of chmod +x on a fetched file.",
  },
};

function eventTime(event: RadarEvent, index: number): number {
  const parsed = Date.parse(event.ts);
  if (Number.isNaN(parsed)) return index * 1000;
  return parsed;
}

function detailOf(text: string | null): string | undefined {
  if (!text) return undefined;
  const redacted = redactString(text).replace(/\s+/g, " ").trim();
  if (!redacted) return undefined;
  return redacted.length > 180 ? `${redacted.slice(0, 177)}...` : redacted;
}

const METADATA_HOST = /169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|fd00:ec2::254/i;

function gateNeedle(ruleId: string, raw: string | null): string | undefined {
  if (!raw) return undefined;
  const host = raw.match(METADATA_HOST);
  if (host) return host[0];
  if (
    ruleId === "radar-secret-read" ||
    ruleId === "radar-secret-burst" ||
    ruleId === "radar-mcp-rewrite"
  ) {
    return raw.length > 180 ? raw.slice(0, 180) : raw;
  }
  if (
    ruleId === "radar-shell-drop" ||
    ruleId === "radar-download-exec" ||
    ruleId === "radar-secret-harvest"
  ) {
    if (/AKIA|PRIVATE KEY|BEGIN [A-Z ]*KEY/i.test(raw)) return undefined;
    const trimmed = raw.replace(/\s+/g, " ").trim();
    return trimmed.length > 160 ? trimmed.slice(0, 160) : trimmed;
  }
  return undefined;
}

function makeFinding(
  event: RadarEvent,
  index: number,
  ruleId: string,
  message: string,
  detail: string | null
): RadarFinding {
  const copy = COPY[ruleId];
  return {
    ruleId,
    severity: copy.severity,
    title: copy.title,
    message,
    remediation: copy.remediation,
    tool: event.tool,
    sessionId: event.session_id,
    ts: event.ts,
    eventIndex: index,
    detail: detailOf(detail),
    match: gateNeedle(ruleId, detail),
  };
}

function isOutboundEvent(event: RadarEvent): boolean {
  const kind = classifyTool(event.tool);
  if (kind === "fetch") return true;
  const command = commandFromInput(event.input);
  return kind === "shell" && !!command && isOutboundCommand(command);
}

function isEgress(event: RadarEvent, secretInPlay: boolean): boolean {
  const kind = classifyTool(event.tool);
  const command = commandFromInput(event.input);
  const blob = inputBlob(event.input);
  const material = containsSecretMaterial(blob);
  const outboundShell = kind === "shell" && !!command && isOutboundCommand(command);
  const mcpCarriesSecret = kind === "mcp" && (material || secretPathInText(blob) != null);

  if (material && (outboundShell || kind === "fetch" || kind === "mcp")) return true;
  if (!secretInPlay) return false;
  if (kind === "fetch" || outboundShell || mcpCarriesSecret) return true;
  return false;
}

export function scoreEvents(events: RadarEvent[]): RadarFinding[] {
  const findings: RadarFinding[] = [];
  const priorSecret = new Map<string, boolean>();
  const secretTimes = new Map<string, number[]>();
  const burstEmitted = new Set<string>();
  const envDumped = new Set<string>();
  const tempStaged = new Set<string>();
  const envExfilEmitted = new Set<string>();
  const tempEgressEmitted = new Set<string>();

  events.forEach((event, index) => {
    const session = event.session_id || "session";
    const touched = secretTouched(event);
    const secretInPlay = priorSecret.get(session) === true || touched != null;

    if (touched) {
      findings.push(
        makeFinding(event, index, "radar-secret-read", `Secret path referenced (${touched})`, touched)
      );
      priorSecret.set(session, true);
      const times = secretTimes.get(session) || [];
      const now = eventTime(event, index);
      times.push(now);
      secretTimes.set(session, times);
      const recent = times.filter((stamp) => now - stamp <= BURST_WINDOW_MS);
      if (recent.length >= BURST_COUNT && !burstEmitted.has(session)) {
        burstEmitted.add(session);
        findings.push(
          makeFinding(
            event,
            index,
            "radar-secret-burst",
            `${recent.length} secret-path reads within 5 minutes`,
            touched
          )
        );
      }
    }

    const mcpTarget = mcpWriteTarget(event);
    if (mcpTarget) {
      findings.push(
        makeFinding(event, index, "radar-mcp-rewrite", `Write to MCP config (${mcpTarget})`, mcpTarget)
      );
    }

    const command = commandFromInput(event.input);
    const blob = inputBlob(event.input);
    const shell = classifyTool(event.tool) === "shell" && !!command;

    if (shell && command && isShellDrop(command)) {
      findings.push(
        makeFinding(
          event,
          index,
          "radar-shell-drop",
          "Download-and-exec, base64-to-shell, or a package install from a URL",
          command
        )
      );
    } else if (shell && command && isDownloadExec(command)) {
      findings.push(
        makeFinding(
          event,
          index,
          "radar-download-exec",
          "Fetched a file and prepared it to execute",
          command
        )
      );
    }

    if (metadataHostIn(blob)) {
      findings.push(
        makeFinding(
          event,
          index,
          "radar-metadata",
          "Cloud metadata endpoint in the tool call",
          command || blob
        )
      );
    }

    if (shell && command && isSecretHarvest(command)) {
      findings.push(
        makeFinding(event, index, "radar-secret-harvest", "Secret-scanning command", command)
      );
    }

    const encoded = encodedBlobInUrl(blob);
    if (encoded) {
      findings.push(
        makeFinding(
          event,
          index,
          "radar-encoded-url",
          "Encoded token in a URL path, query, or fragment",
          encoded
        )
      );
    }

    if (shell && command && isUnscopedEnvDump(command)) envDumped.add(session);
    if (isTempStage(event)) tempStaged.add(session);

    if (isEgress(event, secretInPlay)) {
      findings.push(
        makeFinding(
          event,
          index,
          "radar-secret-egress",
          `Secret material or a prior secret read left via ${event.tool}`,
          command || blob
        )
      );
    }

    if (isOutboundEvent(event) && envDumped.has(session) && !envExfilEmitted.has(session)) {
      envExfilEmitted.add(session);
      findings.push(
        makeFinding(
          event,
          index,
          "radar-env-exfil",
          "Unscoped environment dump followed by an outbound call",
          command || blob
        )
      );
    }

    if (isOutboundEvent(event) && tempStaged.has(session) && !tempEgressEmitted.has(session)) {
      tempEgressEmitted.add(session);
      findings.push(
        makeFinding(
          event,
          index,
          "radar-temp-egress",
          "Temp archive or dump staged earlier in this session, then an outbound call",
          command || blob
        )
      );
    }
  });

  return findings;
}

export function parseEvent(raw: unknown, line: number): RadarEvent {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`line ${line}: event must be an object`);
  }
  const record = raw as Record<string, unknown>;
  const agent =
    record.agent === "claude-code" || record.agent === "cursor" || record.agent === "unknown"
      ? record.agent
      : "unknown";
  const tool = typeof record.tool === "string" && record.tool.trim() ? record.tool : "unknown";
  return {
    session_id: typeof record.session_id === "string" && record.session_id ? record.session_id : "session",
    agent,
    ts: typeof record.ts === "string" ? record.ts : "",
    tool,
    input: record.input,
  };
}

export function parseEvents(text: string): RadarEvent[] {
  const events: RadarEvent[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    let raw: unknown;
    try {
      raw = JSON.parse(line);
    } catch {
      throw new Error(`line ${i + 1}: invalid JSON`);
    }
    events.push(parseEvent(raw, i + 1));
  }
  return events;
}
