# What toolfence-scan checks (and what it doesn’t)

Honesty beats inflated marketing. Use this when comparing us to Snyk Agent Scan, MCP-Scan, SkillSpector, or a runtime proxy.

## We check (static, pre-install)

| Area | Examples |
|------|----------|
| **Instruction packs** | Cursor skills/rules, Claude/`AGENTS.md`/`GEMINI.md`/`CODEX.md`, Copilot instructions/prompts/agents, Windsurf/Continue paths |
| **MCP configs** | `.cursor/mcp.json`, `.vscode/mcp.json`, Claude Desktop, content-detected `mcpServers` JSON |
| **Bundled scripts** | `.sh` / `.py` / `.js` / `.ts` next to skills — `eval`, `child_process`, decode-then-exec |
| **Prompt injection & concealment** | Ignore-previous / jailbreak / hide-from-user language; hidden Unicode |
| **Secrets** | Common key shapes (AWS, GitHub, GitLab, Slack, Stripe, JWT, npm, PEM) — not a full gitleaks corpus |
| **Exfil patterns** | Callback hosts, webhook URLs, static “read secret → POST” chains in one file |
| **Scan rules for agent misuse** | Secret-path reads, MCP config writes, cloud metadata hosts, secret-scanner commands, download-then-execute and URL installs |
| **MCP over-permission** | Shell commands (string or array), `/` mounts, `tools: "*"`, auto-approve |
| **Shadowing / drift** | Duplicate MCP names; optional content-hash drift baseline (`--drift`) |
| **CI outputs** | text / JSON / SARIF 2.1 (repo-relative) / HTML; baseline; `--rules-dir` packs |

## Radar (opt-in session hook)

`toolfence-scan radar` scores a JSONL log of tool calls. The Claude Code and Cursor hooks in `hooks/` append that log and block a critical hit (exit 2). A high hit is an alert and the call still proceeds.

| Rule | Severity | What it catches |
|------|----------|-----------------|
| `radar-secret-read` | high | `.env` (not `.env.example`), SSH keys, PEM files, `.aws/credentials`, `.npmrc`, `~/.claude.json`, `/proc/self/environ` |
| `radar-secret-egress` | critical | A secret path was already read, or secret material is in the arguments, and the call is WebFetch, an outbound shell, or an MCP tool |
| `radar-mcp-rewrite` | critical | Write or shell redirect to `~/.claude.json`, `mcp.json`, or `.cursor/mcp.json` |
| `radar-shell-drop` | critical | `curl\|bash`, base64 piped to a shell, package install from a URL |
| `radar-secret-burst` | high | Three or more secret-path reads in one session inside five minutes |
| `radar-metadata` | critical | `169.254.169.254`, `169.254.170.2`, or `metadata.google.internal` |
| `radar-secret-harvest` | high | `trufflehog`, `gitleaks`, or `grep`/`rg` aimed at secret shapes |
| `radar-env-exfil` | critical | Unscoped `env` / `printenv` (not `printenv HOME`) followed by an outbound call |
| `radar-encoded-url` | high | Base64-shaped token of 24+ characters in a URL path, query, or fragment |
| `radar-temp-egress` | high | Archive or env dump written under `/tmp`, then an outbound call |
| `radar-download-exec` | critical | `curl -o` plus `chmod +x`, `certutil -urlcache`, or a download piped to `iex` |

The session file stores paths, tool names, and destinations. Secret-shaped argument values are replaced with a length and a hash before write. Radar does not see OS auth logs, DNS, the keychain, or process trees outside the hook.

A high or critical finding can emit Gate `require_approval` for that tool name (`--emit-gate-rules`).

## We do **not** check (yet / by design)

| Gap | Who owns it |
|-----|-------------|
| **Runtime** arg tampering between approve and execute | **ToolFence Gate** |
| OS auth logs, DNS tunnels, keychain, full host EDR | Out of scope for Radar v1 |
| Live MCP tool-poisoning via a **running proxy** | MCP-Scan / Invariant-style products |
| Full malware AV / YARA / binary unpacking | Specialist AV |
| LLM “rewrite this skill for me” | Deferred until FP rate is low |
| Exhaustive secret entropy / every SaaS token format | gitleaks / trufflehog |
| Token-bloat / context cost as a security verdict | Optional later; not a lead signal |
| Guaranteeing zero false positives | Pattern scanners always need suppressions / baselines |

## Trust controls

- Line suppressions: `# toolfence-scan-ignore` / `# skill-scan-ignore` (optional `:rule-id`)
- `.toolfence-scanignore` / `.skill-scanignore` path globs
- `--baseline` so only **new** findings fail CI
- `--fail-on` severity gate
- Fixture suite under `fixtures/` (known-bad + benign)

## Version

See `package.json` / `toolfence-scan --version`. Docs that claim features not listed here are wrong — file an issue.
