import fs from "node:fs";
import path from "node:path";
import { redactEvent } from "./redact.js";
import { parseEvents } from "./score.js";
import type { RadarEvent } from "./types.js";

export function defaultSessionPath(): string {
  return (
    process.env.TOOLFENCE_RADAR_SESSION ||
    path.join(process.cwd(), ".toolfence", "radar-session.jsonl")
  );
}

export function readSession(filePath: string): RadarEvent[] {
  if (!fs.existsSync(filePath)) return [];
  return parseEvents(fs.readFileSync(filePath, "utf8"));
}

/** Append a redacted copy. Secret bytes never land in the session file. */
export function appendSession(filePath: string, event: RadarEvent): void {
  fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true });
  fs.appendFileSync(filePath, `${JSON.stringify(redactEvent(event))}\n`, "utf8");
}
