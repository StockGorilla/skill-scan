import { createHash } from "node:crypto";
import type { RadarEvent } from "./types.js";

/** Order matters: longer, more specific shapes run before the generic sk- pattern. */
const SECRET_SOURCES: Array<{ source: string; flags: string }> = [
  {
    source: "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    flags: "g",
  },
  { source: "AKIA[0-9A-Z]{16}", flags: "g" },
  { source: "\\bsk-ant-[A-Za-z0-9_-]{8,}", flags: "g" },
  { source: "\\bsk-[A-Za-z0-9]{20,}", flags: "g" },
  { source: "\\bgh[pousr]_[A-Za-z0-9]{20,}", flags: "g" },
  { source: "\\bgithub_pat_[A-Za-z0-9_]{20,}", flags: "g" },
  { source: "\\bxox[baprs]-[A-Za-z0-9-]{10,}", flags: "g" },
  { source: "\\bnpm_[A-Za-z0-9]{20,}", flags: "g" },
  { source: "\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}", flags: "g" },
];

function placeholder(secret: string): string {
  const hash = createHash("sha256").update(secret).digest("hex").slice(0, 12);
  return `[redacted len=${secret.length} sha256=${hash}]`;
}

export function redactString(value: string): string {
  let out = value;
  for (const { source, flags } of SECRET_SOURCES) {
    out = out.replace(new RegExp(source, flags), (match) => placeholder(match));
  }
  return out;
}

export function containsSecretMaterial(text: string): boolean {
  return SECRET_SOURCES.some(({ source }) => new RegExp(source).test(text));
}

export function redactValue(value: unknown): unknown {
  if (typeof value === "string") return redactString(value);
  if (Array.isArray(value)) return value.map((item) => redactValue(item));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      out[key] = redactValue(item);
    }
    return out;
  }
  return value;
}

export function redactEvent(event: RadarEvent): RadarEvent {
  return { ...event, input: redactValue(event.input) };
}
