# toolfence-scan
Listed in [Spark](https://spark.entire.vc/assets/stockgorilla-skill-scan)

**ToolFence Scan** — pre-install security for AI coding agents.

Scan **Cursor / Claude / Copilot / Windsurf / VS Code** skills, instructions, prompts, bundled scripts, and **MCP configs** for prompt injection, secrets, shadowing, and over-broad permissions **before** you trust them.

Part of [ToolFence](https://toolfence.ai/#suite):

> **Scan** what you install → **Gate** what can hurt you → **Radar** on agent misuse.

```bash
npx toolfence-scan@0.3.4 .
```

(`toolfence-scan` is also installed as the `skill-scan` command.)

## Install

Scan a folder before you trust a skill:

```bash
npx toolfence-scan@0.3.4 .
npx toolfence-scan@0.3.4 . --fail-on high
```

Radar watches the session after that. The hook is a file in this package, so install it in the project. `npx` alone does not leave that file on disk.

```bash
npm install toolfence-scan@0.3.4
```

The Claude Code and Cursor hook blocks are in [Radar](#radar).

**What we check vs don’t:** [WHAT_WE_CHECK.md](./WHAT_WE_CHECK.md)

## 30-second demo

```bash
npx toolfence-scan ./fixtures --format text --fail-on high
```

Expect critical/high findings on planted bad fixtures (non-zero exit). Clean fixtures under `fixtures/clean-skill` and `fixtures/benign-docs` stay quiet.

```bash
npx toolfence-scan .
npx toolfence-scan . --format sarif --output results.sarif
npx toolfence-scan . --format html --output report.html
npx toolfence-scan . --fail-on high
npx toolfence-scan . --emit-gate-rules --output gate-rules.json
npx toolfence-scan . --baseline .toolfence-baseline.json
npx toolfence-scan . --fix   # remediation checklist
npx toolfence-scan rules --rules-dir ./my-rules
npx toolfence-scan https://example.com/SKILL.md --allow-url
```

## What it scans

| Kind | Examples |
|------|----------|
| Skills | `SKILL.md`, `.cursor/skills/**`, `.claude/skills/**`, `.windsurf/skills/**` |
| Cursor / IDE rules | `.cursorrules`, `.cursor/rules/**`, Continue/Windsurf rules |
| Agents | `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md` |
| **GitHub Copilot** | `.github/copilot-instructions.md`, prompts, agents |
| MCP | `.cursor/mcp.json`, `.vscode/mcp.json`, Claude Desktop, content-detected `mcpServers` |
| Scripts | `.sh` / `.py` / `.js` next to skills |
| Globals | `--include-global` → `~/.cursor`, `~/.claude`, … |

`toolfence-scan --inventory .` lists discovered files by kind.

## Rules (v0.3.0)

See [RULES.md](./RULES.md). Highlights: prompt injection, hidden Unicode, secrets, MCP overbroad (string **or** array `command`), embedded script danger, static exfil chains, tool shadowing, optional `--drift` rug-pull hashes.

Scan rules added for agent misuse (these are file checks, not the Radar session hook): secret-path reads, MCP config writes, cloud metadata hosts, secret-scanner commands, and download-then-execute or URL installs. A high finding emits a Gate rule with `--emit-gate-rules`.

Suppress with `# toolfence-scan-ignore` / `# skill-scan-ignore` (optional `:rule-id`), `.toolfence-scanignore`, or `--baseline`.

Config file (optional): `.toolfence-scan.yml`

```yaml
failOn: high
ignore:
  - "**/vendor/**"
disableRules:
  - tool-shadowing
rulesDir: ./my-rules
```

Custom packs: `--rules-dir ./my-rules` (YAML/JSON regex rules). `toolfence-scan rules --rules-dir ./my-rules` prints the pack version, file, and rule ids. A pack with no version is skipped.

`--allow-url` scans one `http://` or `https://` skill. The download is capped at 1 MB and refuses localhost, link-local, and private addresses.

## GitHub Action

```yaml
- uses: StockGorilla/skill-scan@v0.3.4
  with:
    path: .
    fail-on: high
    version: "0.3.4"
    # optional: ignore: "**/fixtures/**"
```

Uploads SARIF to GitHub code scanning when permissions allow (`security-events: write`).

## pre-commit

```yaml
# .pre-commit-config.yaml
- repo: https://github.com/StockGorilla/skill-scan
  rev: v0.3.4
  hooks:
    - id: toolfence-scan
```

## Radar

Radar scores the tool call an agent is about to make. A critical hit blocks the call. A high hit alerts and lets it through. Install the package first ([Install](#install)), then point the agent at the hook file.

Claude Code, in `~/.claude/settings.json` or the project `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "type": "command",
            "command": "node ./node_modules/toolfence-scan/hooks/claude-code.mjs"
          }
        ]
      }
    ]
  }
}
```

Exit 0 lets the call continue. Exit 2 blocks it. Stderr is the reason. A hook that cannot parse its input allows the call.

Cursor, in `.cursor/hooks.json`:

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [{ "command": "node ./node_modules/toolfence-scan/hooks/cursor.mjs" }],
    "beforeMCPExecution": [{ "command": "node ./node_modules/toolfence-scan/hooks/cursor.mjs" }],
    "beforeReadFile": [{ "command": "node ./node_modules/toolfence-scan/hooks/cursor.mjs" }],
    "preToolUse": [{ "command": "node ./node_modules/toolfence-scan/hooks/cursor.mjs" }]
  }
}
```

`beforeReadFile` logs the path. The file body is not written to the session.

The hook appends `.toolfence/radar-session.jsonl` in the working directory. Set `TOOLFENCE_RADAR_SESSION` to put it somewhere else. Secret-shaped values are stored as a length and a SHA-256 prefix. Paths and destinations stay.

Replay a session, or turn the hits into a Gate file:

```bash
npx toolfence-scan@0.3.4 radar --events .toolfence/radar-session.jsonl
npx toolfence-scan@0.3.4 radar --events .toolfence/radar-session.jsonl --emit-gate-rules --output gate-rules.json
```

Import that file in [Gate](https://app.toolfence.ai/) → Rules. A critical pattern becomes `deny` when the arguments contain the matched text. A high pattern becomes `require_approval`. The `radar-review` tag carries the same decision. The tool name alone is not paused. Set `TOOLFENCE_GATE_URL` and `TOOLFENCE_GATE_TOKEN` and the hook POSTs the redacted hit to Gate. Add `TOOLFENCE_GATE_ORG` when that token is in more than one workspace. A high hit opens Inbox. A critical hit is an audit deny. The hook also asks Gate before the call and waits when a skill path or a session hold matches. If that approval is still open when the wait ends, the call stays blocked. Retry the same call after a decision in Inbox. The same hits are listed in Gate → Radar for the workspace. That team feed is +$79/mo on Pro and included in Business. The hook is the stop on this machine.

Rules and the honesty boundary: [WHAT_WE_CHECK.md](./WHAT_WE_CHECK.md).

## Bridge to ToolFence Gate

```bash
npx toolfence-scan . --emit-gate-rules --output gate-rules.json
```

Guide: [Scan → Gate](https://toolfence.ai/docs/scan-then-gate).

## Develop locally

```bash
git clone https://github.com/StockGorilla/skill-scan.git
cd skill-scan
npm install
npm test
node dist/cli.js --help
```

## License

MIT
