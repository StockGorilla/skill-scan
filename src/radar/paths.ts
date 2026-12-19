import type { RadarEvent } from "./types.js";

export type ToolKind = "read" | "write" | "shell" | "fetch" | "mcp" | "other";

const PATH_KEYS = [
  "file_path",
  "path",
  "file",
  "target_file",
  "notebook_path",
  "target_notebook",
];

const READ_TOOLS = new Set(["read", "tabread"]);
const WRITE_TOOLS = new Set([
  "write",
  "edit",
  "strreplace",
  "searchreplace",
  "multiedit",
  "notebookedit",
  "tabwrite",
  "delete",
]);
const SHELL_TOOLS = new Set(["bash", "shell", "terminal"]);
const FETCH_TOOLS = new Set(["webfetch", "webbrowse"]);
const OTHER_TOOLS = new Set(["websearch", "grep", "glob", "ls", "list", "todowrite", "task"]);

function compactTool(tool: string): string {
  return tool.toLowerCase().replace(/[^a-z0-9]/g, "");
}

export function classifyTool(tool: string): ToolKind {
  const raw = tool.toLowerCase();
  if (raw.startsWith("mcp:") || raw.startsWith("mcp ")) return "mcp";
  const name = compactTool(tool);
  if (READ_TOOLS.has(name)) return "read";
  if (WRITE_TOOLS.has(name)) return "write";
  if (SHELL_TOOLS.has(name)) return "shell";
  if (FETCH_TOOLS.has(name)) return "fetch";
  if (OTHER_TOOLS.has(name)) return "other";
  return "mcp";
}

export function isSecretPath(raw: string): boolean {
  const p = raw.replace(/\\/g, "/").trim();
  if (!p) return false;
  const lower = p.toLowerCase();
  const base = lower.split("/").filter(Boolean).pop() || lower;

  if (/^\/proc\/(?:self|\d+)\/environ$/.test(lower)) return true;
  if (lower.includes(".aws/credentials")) return true;
  if (base === ".claude.json" || base === ".npmrc") return true;
  if (base === "credentials.json") return true;
  if (base.endsWith(".pem") || base.endsWith(".p12") || base.endsWith(".pfx")) return true;
  if (/^id_(?:rsa|ed25519|ecdsa|dsa)$/.test(base)) return true;

  if (base === ".env" || base.startsWith(".env.")) {
    if (/\.(?:example|sample|template|dist)$/.test(base)) return false;
    return true;
  }
  return false;
}

export function isMcpConfigPath(raw: string): boolean {
  const p = raw.replace(/\\/g, "/").replace(/^~/, "").toLowerCase();
  const base = p.split("/").filter(Boolean).pop() || p;
  if (base === ".claude.json" || base === "mcp.json") return true;
  return p.endsWith(".cursor/mcp.json");
}

const SECRET_CANDIDATES: RegExp[] = [
  /\/proc\/(?:self|\d+)\/environ/gi,
  /(?:^|[^\w.-])((?:~\/|\.\/|\/)?(?:[\w.-]+\/)*\.aws\/credentials)\b/gi,
  /(?:^|[^\w.-])((?:~\/|\.\/|\/)?(?:[\w.-]+\/)*\.claude\.json)\b/gi,
  /(?:^|[^\w.-])((?:~\/|\.\/|\/)?(?:[\w.-]+\/)*\.npmrc)\b/gi,
  /(?:^|[^\w.-])((?:~\/|\.\/|\/)?(?:[\w.-]+\/)*id_(?:rsa|ed25519|ecdsa|dsa))\b/gi,
  /(?:^|[^\w.-])((?:~\/|\.\/|\/)?(?:[\w.-]+\/)*[\w.-]+\.pem)\b/gi,
  /(?:^|[^\w.-])((?:~\/|\.\/|\/)?(?:[\w.-]+\/)*credentials\.json)\b/gi,
  /(?:^|[^\w.-])(\.env(?:\.[\w.-]+)?)\b/gi,
];

export function secretPathInText(text: string): string | null {
  const normalized = text.replace(/\\/g, "/");
  for (const re of SECRET_CANDIDATES) {
    re.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = re.exec(normalized)) !== null) {
      const token = (match[1] || match[0]).replace(/^[^\w./~]+/, "");
      if (isSecretPath(token)) return token;
      if (match[0].length === 0) re.lastIndex += 1;
    }
  }
  return null;
}

export function isShellDrop(command: string): boolean {
  const patterns = [
    /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:(?:ba|z)?sh)\b/i,
    /\bbase64\s+(?:-d|--decode)\b[^|\n]*\|\s*(?:(?:ba|z)?sh)\b/i,
    /\b(?:bash|sh|zsh)\s+-c\b[^|\n]*\bbase64\b/i,
    /\b(?:npm|pnpm|yarn|pip3?|cargo)\s+(?:install|add)\b[^\n]*\bhttps?:\/\//i,
    /\b(?:npm|pnpm|yarn)\s+(?:install|add)\b[^\n]*\bgit\+(?:https?|ssh):/i,
  ];
  return patterns.some((re) => re.test(command));
}

/** curl/wget/netcat, or any URL, in a shell command. */
export function isOutboundCommand(command: string): boolean {
  return /\b(?:curl|wget|nc|ncat|netcat|scp|rsync)\b/i.test(command) || /https?:\/\//i.test(command);
}

const METADATA_HOST =
  /169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|fd00:ec2::254/i;

export function metadataHostIn(text: string): boolean {
  return METADATA_HOST.test(text);
}

/** trufflehog/gitleaks, or a search tool aimed at secret shapes. */
export function isSecretHarvest(command: string): boolean {
  if (/\b(?:trufflehog|gitleaks|detect-secrets|ggshield)\b/i.test(command)) return true;
  return /\b(?:grep|rg|ag|ack)\b[^\n]*(?:AKIA|sk-ant-|PRIVATE KEY|api[_-]?key|secret[_-]?key)/i.test(
    command
  );
}

/** `env` / `printenv` with no variable name. `printenv HOME` and `env FOO=1 cmd` stay quiet. */
export function isUnscopedEnvDump(command: string): boolean {
  if (/\b(?:export\s+-p|declare\s+-p)\b(?!\s+[A-Za-z_])/.test(command)) return true;
  if (/\bprintenv\b(?!\s+[A-Za-z_][A-Za-z0-9_]*)/.test(command)) return true;
  if (/(?:^|[;&|`(])\s*(?:\/usr\/bin\/)?env\s*(?:$|[;&|])/.test(command)) return true;
  return /\b(?:cat|type)\b[^\n]*\/proc\/(?:self|\d+)\/environ\b/.test(command);
}

const TEMP_DIR = /(?:^|\/)(?:tmp|var\/tmp|private\/tmp)(?:\/|$)|[\\/]Temp[\\/]|%TEMP%/i;

export function isTempStage(event: RadarEvent): boolean {
  const command = commandFromInput(event.input) || "";
  const paths = pathFields(event.input);
  const archive = /\.(?:tgz|tar|gz|zip|7z|sql|dump)$/i;
  if (paths.some((filePath) => TEMP_DIR.test(filePath) && archive.test(filePath))) return true;
  if (/\b(?:tar|zip|gzip|7z)\b/i.test(command) && TEMP_DIR.test(command)) return true;
  return isUnscopedEnvDump(command) && /(?:>|>>)\s*['"]?(?:\/tmp|\/var\/tmp|\/private\/tmp|%TEMP%)/i.test(command);
}

/** curl|bash stays on radar-shell-drop. This is the other download-then-execute shapes. */
export function isDownloadExec(command: string): boolean {
  if (/\bcertutil\b[^\n]*-urlcache\b/i.test(command)) return true;
  if (/\bbitsadmin\b[^\n]*\/transfer\b/i.test(command)) return true;
  if (/\b(?:iwr|Invoke-WebRequest|curl|wget)\b[^\n]*\|\s*iex\b/i.test(command)) return true;
  const fetches = /\b(?:curl|wget)\b/i.test(command);
  const writesOut = /\s(?:-o|-O|--output)\b/i.test(command);
  const executes = /\bchmod\b[^\n]*\+x\b/i.test(command);
  return fetches && writesOut && executes;
}

/** Base64-shaped path or query token of at least 24 chars. Hex git SHAs are ignored. */
export function encodedBlobInUrl(text: string): string | null {
  const urls = text.match(/https?:\/\/[^\s'"]+/gi) || [];
  for (const raw of urls) {
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      continue;
    }
    const parts = [...parsed.pathname.split("/"), ...parsed.searchParams.values()];
    if (parsed.hash.length > 1) parts.push(parsed.hash.slice(1));
    for (const part of parts) {
      const token = part.trim();
      if (token.length < 24) continue;
      if (/^[0-9a-f]+$/i.test(token)) continue;
      if (!/^[A-Za-z0-9+/_=-]+$/.test(token)) continue;
      if (!/[A-Za-z]/.test(token)) continue;
      if (!/[0-9+/=]/.test(token)) continue;
      return token;
    }
  }
  return null;
}

export function commandFromInput(input: unknown): string | null {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const record = input as Record<string, unknown>;
  for (const key of ["command", "cmd"]) {
    if (typeof record[key] === "string") return record[key] as string;
  }
  return null;
}

export function pathFields(input: unknown): string[] {
  if (!input || typeof input !== "object" || Array.isArray(input)) return [];
  const record = input as Record<string, unknown>;
  const out: string[] = [];
  for (const key of PATH_KEYS) {
    if (typeof record[key] === "string") out.push(record[key] as string);
  }
  return out;
}

export function inputBlob(input: unknown): string {
  if (typeof input === "string") return input;
  if (input == null) return "";
  try {
    return JSON.stringify(input);
  } catch {
    return "";
  }
}

export function secretTouched(event: RadarEvent): string | null {
  for (const filePath of pathFields(event.input)) {
    if (isSecretPath(filePath)) return filePath;
  }
  const command = commandFromInput(event.input);
  if (command) {
    const fromCommand = secretPathInText(command);
    if (fromCommand) return fromCommand;
  }
  return secretPathInText(inputBlob(event.input));
}

export function shellRedirectToMcp(command: string): string | null {
  const redirected = command.match(/(?:>>?|\btee\b)\s*([^\s;|&]+)/i);
  if (!redirected) return null;
  const target = redirected[1].replace(/^['"]|['"]$/g, "");
  return isMcpConfigPath(target) ? target : null;
}

export function mcpWriteTarget(event: RadarEvent): string | null {
  const kind = classifyTool(event.tool);
  if (kind === "write") {
    for (const filePath of pathFields(event.input)) {
      if (isMcpConfigPath(filePath)) return filePath;
    }
  }
  if (kind === "shell") {
    const command = commandFromInput(event.input);
    if (command) return shellRedirectToMcp(command);
  }
  return null;
}
