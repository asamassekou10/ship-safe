# Claude Code integration

Ship Safe can connect to **Claude Code** in two complementary ways:

1. **MCP server (on-demand tools):** exposes `ship_safe_status`, `scan_secrets`, `analyze_file`, `scan_repo`, `get_findings`, `get_checklist`, and `suppress_finding` over local `stdio`.
2. **Lifecycle hooks (`PreToolUse` / `PostToolUse`):** intercepts tool calls in your Claude Code session to block critical secrets or dangerous shell commands before execution and scan completed writes.

See the [official Claude Code MCP documentation](https://code.claude.com/docs/en/mcp) for how Claude Code discovers and manages MCP servers.

## Supported surfaces

| Surface | Status | Notes |
| --- | --- | --- |
| Claude Code CLI / IDE (project `.mcp.json`, local `stdio`) | Documented below | Runs `ship-safe` locally inside the repository working directory. |
| Claude Code lifecycle hooks (`PreToolUse` / `PostToolUse`) | Documented below | Configured via `npx ship-safe@11.4.0 hooks install`. |
| Claude Desktop (`claude_desktop_config.json`) | Separate client | Launches without a project working directory; not covered by project `.mcp.json`. |
| Claude on the web (`claude.ai`) | Not supported | Browser sessions cannot launch a local `stdio` MCP server on your machine. |

Do not treat unverified clients or proposed future workflows as supported until they appear in [Tested versions](#tested-versions).

## Quickstart: Connect the local `stdio` MCP server

### 1. Configure project scope (recommended)

Create `.mcp.json` in your repository root with a pinned Ship Safe version so the server does not change unexpectedly between sessions:

```json
{
  "mcpServers": {
    "ship-safe": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "ship-safe@11.4.0", "mcp"]
    }
  }
}
```

Or register the same pinned server with the Claude Code CLI:

```bash
claude mcp add --transport stdio --scope project ship-safe -- npx -y ship-safe@11.4.0 mcp
```

- **Workspace scope:** From Ship Safe `11.2.0` onward, MCP tools default to **read-only** access confined to the server's working directory (the project root).
- **Optional permissions:** Pass `--root /path/to/dir` (repeatable) to allow reading an additional directory, `--allow-write` to permit `suppress_finding` and `scan_repo` `outputFile` writes inside allowed roots, or `--allow-llm` to enable `scan_repo` with `llm: true`. An agent cannot enable these flags itself.
- **No credentials in `.mcp.json`:** Ship Safe's MCP server runs deterministically with no API keys required. Do not store secrets in `.mcp.json`.

### 2. Approve the server

Claude Code does not start a server from a project `.mcp.json` until you approve it. Until then, `claude mcp list` shows it as `Pending approval`. Run `claude` in the project and approve `ship-safe` when it asks. Each person who uses the repository approves it for themselves.

### 3. Verify the connection

In Claude Code, check registered servers or ask the agent to call `ship_safe_status`:

```text
Call the ship-safe ship_safe_status tool.
```

`ship_safe_status` reads no project files and changes nothing. A healthy connection returns `state: "available"` and `protected: false`, along with `permissions.roots` showing the workspace path(s) the server can read (redacted home paths in reports):

```json
{
  "state": "available",
  "protected": false,
  "permissions": {
    "roots": ["~/workspace/my-project"],
    "write": false,
    "llm": false
  }
}
```

### 4. Run one harmless review on a synthetic fixture

Test a read-only scan against an inert, synthetic fixture (never real credentials):

```text
Run ship-safe scan_secrets on ./sample-fixture.js.
```

Example redacted output for a clean fixture:

```json
{
  "findings": [],
  "filesScanned": 1
}
```

## MCP availability vs. Claude Code hooks

- **MCP tools (`protected: false`):** Ship Safe only runs when Claude chooses to call an MCP tool. It does **not** intercept Claude's built-in file edits, bash commands, or other tool calls, and does not claim continuous protection.
- **Claude Code hooks (`PreToolUse` / `PostToolUse`):** Hooks run on Claude Code's tool lifecycle (`ship-safe hooks install`), blocking critical secrets and dangerous commands before execution and scanning completed writes. Even with hooks installed, hooks do not intercept actions outside Claude Code's hook lifecycle or replace a full repository scan (`npx ship-safe@11.4.0 .`).

## Troubleshooting

- **Missing `npx` or `node` executable:** Claude Code must find `npx` on its `PATH`. Verify `node -v` and `npx -v` in your shell, or set `"command"` to the full path to `npx`.
- **Wrong working directory / empty `permissions.roots`:** If the MCP server starts in `$HOME` or `/`, `ship_safe_status` reports no workspace roots and scans are refused. Launch Claude Code from the repository root or pass `"--root", "/path/to/repo"` in `args`.
- **Server shows `Pending approval`:** run `claude` in the project and approve `ship-safe`. See [Approve the server](#2-approve-the-server).
- **Unavailable or refused tools (`Not permitted`):** Write operations (`suppress_finding`, `scan_repo` `outputFile`) require `--allow-write`, and `llm: true` requires `--allow-llm`. If a tool is missing, run `claude mcp list` and restart the session after editing `.mcp.json`.

## Remove the MCP server

```bash
claude mcp remove ship-safe
```

Or delete the `"ship-safe"` entry from `.mcp.json` (and remove `.mcp.json` if it has no other servers).

---

## Claude Code hooks (lifecycle enforcement)

Ship Safe can protect Claude Code sessions with local `PreToolUse` and `PostToolUse` hooks.

### Install

```bash
npx ship-safe@11.4.0 hooks install
```

The installer copies stable hook scripts to `~/.ship-safe/hooks/` and registers them in `~/.claude/settings.json`:

- `PreToolUse` blocks critical secrets and dangerous shell commands before execution.
- `PostToolUse` scans completed writes and reports advisory findings in the session.
- `statusLine` shows `Ship Safe hooks active` only when both enforcement hooks and their scripts are ready, `Ship Safe hooks incomplete` when only some are, and `Ship Safe hooks off` otherwise. It reports configuration, not proof that a hook ran, and it does not mean the full repository scanner is running.

Check the installation with:

```bash
npx ship-safe@11.4.0 hooks status
npx ship-safe@11.4.0 hooks status --json
```

The machine-readable schema, state definitions, exit codes, privacy boundary,
and compatibility guidance are documented in the
[protection-status contract](./protection-status.md).

The status line is local and does not send source code or credentials anywhere. It is an indicator of the installed hook lifecycle, not a replacement for a full repository scan.

### Existing status lines

Claude Code supports one status-line command. If another integration already owns it, Ship Safe preserves that command and still installs its security hooks. The status output will show the conflict instead of claiming the badge is active.

### Remove hooks

```bash
npx ship-safe@11.4.0 hooks remove
```

Removal only removes Ship Safe's registered hooks and status line. Other Claude Code settings are preserved.

## Tested versions

| Surface | Client / Transport | Node.js version | Ship Safe version | OS | Date | Result |
| --- | --- | --- | --- | --- | --- | --- |
| Local `stdio` MCP server | JSON-RPC over stdio (`cli/__tests__/mcp-claude-code-quickstart.test.js`) | 24.21.0 | 11.2.0 | Linux | 2026-12-27 | `initialize`, `ship_safe_status` (`state: "available"`, `protected: false`), and `scan_secrets` on an inert fixture succeeded |
| Claude Code CLI, connection only | Claude Code 2.1.231, user-scope server, `claude mcp list` | 26.8.1 | 11.2.0 | macOS | 2026-12-29 | Connected. No tool was called from a live session |
| Claude Code CLI session or IDE calling the tools | Not verified in live client | — | — | — | — | Requires interactive Claude Code session |
