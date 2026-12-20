import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const MAX_BYTES = 1_000_000;
const BLOCKED = new Set(["localhost", "metadata.google.internal", "169.254.169.254"]);

export function unsafeRemoteHost(raw: string): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return "URL is not valid";
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return "URL must be http or https";
  const host = url.hostname.replace(/\.$/, "").toLowerCase();
  if (!host || BLOCKED.has(host) || host.endsWith(".local") || host.endsWith(".localhost")) {
    return "That host is not allowed";
  }
  if (
    host === "0.0.0.0" ||
    host.startsWith("127.") ||
    host.startsWith("10.") ||
    host.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
    host === "::1" ||
    host === "[::1]"
  ) {
    return "That host is not allowed";
  }
  return null;
}

function download(raw: string): string {
  const script = `
    const https = require("https");
    const http = require("http");
    const url = new URL(process.argv[1]);
    const lib = url.protocol === "https:" ? https : http;
    const req = lib.get(url, { timeout: 10000 }, (res) => {
      const status = res.statusCode || 0;
      if (status < 200 || status >= 300) {
        res.resume();
        console.error("status " + status);
        process.exit(1);
      }
      const chunks = [];
      let size = 0;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size > ${MAX_BYTES}) process.exit(2);
        chunks.push(chunk);
      });
      res.on("end", () => process.stdout.write(Buffer.concat(chunks)));
    });
    req.on("error", (err) => {
      console.error(err.message);
      process.exit(1);
    });
    req.on("timeout", () => {
      req.destroy();
      process.exit(1);
    });
  `;
  const result = spawnSync(process.execPath, ["-e", script, raw], {
    encoding: "utf8",
    timeout: 12000,
    maxBuffer: MAX_BYTES + 1024,
  });
  if (result.status !== 0) {
    throw new Error((result.stderr || "Remote skill failed").trim());
  }
  return result.stdout || "";
}

/** Replace http(s) roots with a temp skill folder. Other roots stay as paths. */
export function materializeUrlRoots(roots: string[], allowUrl: boolean): string[] {
  return roots.map((root) => {
    if (!/^https?:\/\//i.test(root)) return root;
    if (!allowUrl) throw new Error(`Pass --allow-url to scan ${root}`);
    const blocked = unsafeRemoteHost(root);
    if (blocked) throw new Error(`${blocked}: ${root}`);
    const body = download(root);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "toolfence-url-"));
    fs.writeFileSync(path.join(dir, "SKILL.md"), body, "utf8");
    return dir;
  });
}
