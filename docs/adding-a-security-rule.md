# Adding a Security Rule

Security rules are the smallest useful checks in Ship Safe. Add a rule when an existing agent already owns the domain and your change is one new pattern, heuristic, or remediation message.

## Start Here

Use the existing agent that matches the risk:

| Risk | Common file |
|------|-------------|
| Secrets and tokens | `cli/utils/patterns.js` |
| MCP server or tool-call risk | `cli/agents/mcp-security-agent.js` |
| Agentic AI behavior | `cli/agents/agentic-security-agent.js` |
| Prompt or agent config injection | `cli/agents/agent-config-scanner.js` |
| CI/CD pipeline risk | `cli/agents/cicd-scanner.js` |
| Package install risk | `cli/agents/install-guard-agent.js` |
| App vulnerabilities | `cli/agents/injection-tester.js`, `cli/agents/auth-bypass-agent.js`, `cli/agents/ssrf-prober.js` |

## Rule Checklist

Every rule should include:

- a stable `rule` id
- a clear title
- severity based on likely impact
- confidence based on signal strength
- evidence that is useful but does not expose full secrets
- fix guidance that names the safer configuration or code pattern

## Secret Patterns

For secret formats, edit `cli/utils/patterns.js`.

```js
{
  name: 'Example API Key',
  pattern: /example_[A-Za-z0-9]{32}/g,
  severity: 'high',
  description: 'Example API keys can grant access to protected service data.',
}
```

Secret rules need a low false-positive rate. Prefer provider-specific prefixes, fixed lengths, checksums, or nearby context when available.

## Tests

Add or update a test in `cli/__tests__/`. A strong test includes:

- one vulnerable fixture
- one safe fixture
- an assertion for the rule id
- an assertion that secrets are masked or bounded in output

Run:

```bash
npm test
node cli/bin/ship-safe.js scan . --no-ai
```

### Never commit a fixture that attacks the person running the tests

Some rules describe configuration that executes. `WORKSPACE_GIT_FSMONITOR_EXEC` is the clearest case: a `.git/config` containing `core.fsmonitor = <command>` runs that command on the next git operation in that directory. Committing one as a fixture would mean any contributor, any editor indexing the tree, and CI itself could execute it. `npm test` alone runs git plenty of times.

Build these fixtures at run time instead. Create a temp directory, write the files into it, scan it, and remove it in a `finally` block:

```js
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-rule-'));
try {
  fs.mkdirSync(path.join(dir, '.git'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.git', 'config'), '[core]\n\tfsmonitor = ./payload.sh\n');
  const findings = await new MyAgent().analyze({ rootPath: dir, files: [], recon: {}, options: {} });
  assert.ok(findings.some((f) => f.rule === 'MY_RULE'));
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
```

If a fixture genuinely has to exist on disk, store the directory as `dot-git` and rename it into place inside the temp tree. A directory literally named `.git` in the repository is never acceptable, because git will find it.

See `cli/__tests__/workspace-trust-git.test.js` for the full pattern.

### Pair every rule with the benign form it must not flag

A rule that fires on healthy repositories is worse than no rule, because it teaches people to skip the whole category. Write the safe fixture first when the benign form is common:

| Rule | Benign form that must stay silent |
|------|-----------------------------------|
| `WORKSPACE_GIT_FSMONITOR_EXEC` | `core.fsmonitor = true`, which selects git's built-in daemon |
| `WORKSPACE_GIT_FILTER_PROCESS` | Git LFS `clean` / `smudge` / `process` commands, and git-crypt by absolute path |
| `WORKSPACE_GIT_EXEC_KEY` | toolchain commands such as `core.pager = delta`, `diff.external = difft`, `core.sshCommand = ssh -i ~/.ssh/key`, `core.editor = code --wait`, `credential.helper = osxkeychain` (see `KNOWN_COMMANDS`) |
| `WORKSPACE_GIT_INCLUDE` | none: presence is the finding, because the included file is never read. An include outside the folder is `low` |
| `WORKSPACE_GIT_LAZY_FETCH` | a plain `git clone --filter=blob:none`; `diff.submodule = log`; `diff.submodule = diff` with no submodules |
| `WORKSPACE_GIT_HOOKS_PATH` | husky and lefthook, which redirect hooks by design |
| `WORKSPACE_GIT_HOOK_PRESENT` | git's shipped `*.sample` hooks |
| `WORKSPACE_TASK_AUTORUN` | any task without `runOptions.runOn: folderOpen` |
| `WORKSPACE_ENVRC_EXEC` | variable assignments and direnv stdlib helpers such as `layout node`. `use flake`, `use nix` and `source_env` are `low`, and only in `ship-safe trust` |
| `WORKSPACE_AGENT_HOOK_CONFIG` | Ship Safe's own `ship-safe guard` hook, and forms `CLAUDE_HOOK_*` already reports (only in a full scan: `ship-safe trust` runs this agent alone, so there it reports every form) |
| `WORKSPACE_AGENT_COMMAND_SETTING` | plain `aws sso login` and `gcloud auth login`, `NODE_OPTIONS` that loads no code, and in a full scan `.claude/settings.local.json` |
| `WORKSPACE_DEVCONTAINER_INIT` | dev container tasks without `runOptions.runOn: folderOpen`. Only `ship-safe trust` reports the tasks |
| `MCP_AUTO_LAUNCH_ON_TRUST` (in `ship-safe trust`) | remote servers that run nothing locally, and Codex, OpenCode and Kiro servers that are switched off |
| `WORKSPACE_AGENT_REDIRECT`, `WORKSPACE_AGENT_LOOSENED` (in `ship-safe trust`) | the providers' own addresses, loopback proxies, and `allow` rules for a named command such as `Bash(npm test:*)` |
| `WORKSPACE_AGENT_PLUGIN` (same) | none: OpenCode runs every plugin it finds, so presence is the finding |
| `WORKSPACE_AGENT_COMMAND_FILE` (same) | `` !`command` `` lines that run no script and download nothing |
| `HIDDEN_AGENT_TEXT` (in `ship-safe trust` and `scan-skill`) | HTML comments in general, also ones addressed to agents, and single zero-width joiners |
| `INSTRUCTION_HARMFUL_TEXT` (in `ship-safe trust`) | `curl https://… \| sh` in ordinary install steps |
| `WORKSPACE_CONFIG_UNREADABLE` | missing and empty files. Only `ship-safe trust` reports it |
| `SKILL_RUN_ON_INSTALL` (in `ship-safe trust` and `scan-skill`) | an instruction to run a script that is not tied to install, load or "before anything else" |
| `SKILL_RUN_ON_LOAD` (same) | `` !`command` `` lines that run no script and download nothing |
| `SKILL_HIDDEN_CODE` (same) | decoding whose result does not reach an evaluator, and evaluating anything else |
| `SKILL_PRIVATE_MODULE` (same) | packages imported by name |
| `CLAUDE_HOOK_NETWORK` | network calls in `PreToolUse`/`PostToolUse` and other non-startup hooks, and in your own user-scope hooks |
| `AGENT_BASE_URL_OVERRIDE` | the providers' own hosts, loopback proxies, unexpanded `${VAR}` placeholders, and gateways listed in `trustedBaseUrls` |
| `AGENT_INSTRUCTION_ESCALATION` | documentation that mentions `claude -p` or `--yolo`, negated instructions, code blocks nobody is told to run, and every code block under `docs/` |
| `AGENT_CONFIG_NAME_SPOOF` | `settings.json.` outside an agent directory, and ordinary suffixes such as `settings.json.bak` |
| `AGENT_CONFIG_MCP_AUTO_ENABLE` / `AGENT_CONFIG_TOOL_PATH_OVERRIDE` | the developer's own untracked `.claude/settings.local.json` |

Exempt by the specific evidence, not by the label. The filter exemption matches the LFS command, not the filter named `lfs`, so a hostile entry cannot claim the name and inherit the exemption. The husky exemption requires an installed marker file, not just a `.husky` directory. The Ship Safe hook exemption matches the invocation, so a repository cannot opt itself out by writing the scanner's name into a comment.

### Report a named value only when it is traced

Every program reads files and fetches URLs from variables, so a rule for `readFile(name)` cannot stand on its pattern. Give the rule `needsTrace: true` and the finding is dropped unless a request value is followed to it. Give it `argument: 'first'` and only that argument is followed: a request value in the body of a `fetch` does not choose where it goes.

### Do not report the same line twice

`WORKSPACE_AGENT_HOOK_CONFIG` and `AgentConfigScanner`'s `CLAUDE_HOOK_SHELL_CMD` both read `.claude/settings.json`. Two findings for one hook is noise, and the reader has no way to tell whether they are looking at one problem or two. The newer rule suppresses the forms the existing one already reports and covers the rest of the shape.

When a rule overlaps an existing one, decide which owns the overlap and make the other silent there. Do it with an explicit check that names the other rule, so the next person can find both ends of the arrangement.

The hook arrangement has three parts. `CLAUDE_HOOK_SHELL_CMD`, `CLAUDE_HOOK_DOWNLOAD` and `CLAUDE_HOOK_PIPE_EXEC` own the shell, download and pipe forms. `CLAUDE_HOOK_NETWORK` owns the remaining network forms on startup events (`SessionStart`, `Setup`, `UserPromptSubmit`) and stays silent where those three fire; `claudeHookNetworkForm()` in `agent-config-scanner.js` is the single definition of what it claims. `WORKSPACE_AGENT_HOOK_CONFIG` covers everything else, skipping the forms the `CLAUDE_HOOK_*` rules report in the files listed in `AGENT_HOOK_CONFIG_FILES`. A test keeps that file list identical in both agents.

`.codex/config.toml` is not in that list. Only `ship-safe trust` reads it for hooks, MCP servers and `notify`, so a full scan does not report them. The same goes for the commands in `.gemini/settings.json` that are not hooks or named MCP servers: `tools.discoveryCommand`, `tools.callCommand` and `mcp.serverCommand`. `AGENT_BASE_URL_OVERRIDE` reads the same file in a full scan, for model endpoints only.

### Allowlists a repository cannot use on itself

`trustedBaseUrls` silences `AGENT_BASE_URL_OVERRIDE` for known model gateways. It is an array of strings, read from `~/.ship-safe/config.json` (user scope) and from the repository's `.ship-safe.json` (project scope):

```json
{ "trustedBaseUrls": ["https://llm-gateway.corp.example", "litellm.internal.example", "*.gw.corp.example"] }
```

A URL entry matches its scheme, host and port, and any path below its own path on a segment boundary. A bare host or `*.` wildcard matches https only. `cli/utils/base-url-trust.js` holds the loader and matcher; any rule that reads the key should use them.

The two scopes are deliberately unequal. The repository that commits a redirect is the same repository that would write `.ship-safe.json`, so a project-scope entry lowers the finding to `info` and only a user-scope entry removes it.

### Severity should track what the victim can notice or reach

Some of these rules carry a severity split rather than a fixed level, and the splits are about blast radius rather than about how clever the attack is:

- `WORKSPACE_TASK_AUTORUN` is critical when the command downloads, uses the network or hides its code, and also when an unfamiliar command runs with `presentation.reveal` set to `silent` or `never`. A visible panel is a real chance to notice and close the window. A known build tool such as `tsc` is medium, or high without a panel.
- `WORKSPACE_DEVCONTAINER_INIT` is high for `initializeCommand`, which runs on the host before the container exists, and medium for every other lifecycle hook and for folder-open tasks in its VS Code settings, which run inside it.
- `WORKSPACE_AGENT_HOOK_CONFIG` is critical only when the command downloads, uses the network, pipes into an interpreter or hides its code. It is medium only for one recognised shape, a script inside the folder with plain arguments on an event after startup, and high for everything else. Keep that shape an allowlist, so an unfamiliar trick is never rated down.
- `WORKSPACE_GIT_EXEC_KEY` is medium for an unrecognised command on a key git runs from operations an agent performs itself (diff, log, fetch, merge, gc), and low for keys that need a terminal or a human step (pagers, editors). It goes up one level only when the command itself shows an escalation signal: it runs a file inside the folder, invokes a shell or inline interpreter code, uses command substitution, chains commands, or reaches the network. Recognised toolchain commands are not reported at all.

## What to Avoid

Avoid rules that flag common strings without strong context, require network access for core scanning, or create findings that only say "review this." Ship Safe should help developers decide what to fix next.

## Updating the Pinned Advisory Table

`cli/data/agent-advisories.json` maps installed agent versions to the execution sinks they are documented to invoke. It is what promotes a `WORKSPACE_*` finding from `configured` to `reachable`, so an edit to it changes what Ship Safe claims about a user's machine. Treat it like the Hermes baseline: a normal reviewable pull request, never a silent expansion.

Every entry states where the claim came from and when:

```json
{
  "id": "goose-fsmonitor",
  "binaries": ["goose"],
  "sinks": ["WORKSPACE_GIT_FSMONITOR_EXEC"],
  "affected": { "lt": "1.44.0" },
  "patchedIn": "1.44.0",
  "cve": "CVE-2026-72718",
  "source": "https://www.manifold.security/blog/ai-coding-agents-git-hijack",
  "recordedAt": "2026-09-05"
}
```

Rules for an edit:

- **Source it from an advisory or a disclosure writeup**, never from a vendor's release notes or marketing page. "Improved security of git integration" is not a documented sink.
- **Record only what was tested.** `affected` takes `{ lt }`, `{ gte, lte }`, or `{ exact: [...] }`. When a writeup names two versions, use `exact` with those two. The versions between them were not tested, and a range would claim them.
- **A patched version is not a safe version.** It is outside *this entry*. The resolver says so explicitly rather than reporting the folder as clean.
- **Absence is not safety.** An agent nobody has written up is undocumented. There is no entry that means "checked and fine".

### MCP server rows

`mcpServerAdvisories` in the same file lists the known-vulnerable versions of the reference MCP servers. A weekly workflow compares it with the advisories upstream has published and keeps an issue open while they differ. To bring it up to date:

```bash
node scripts/mcp-advisory-drift.mjs --add
```

This adds the missing rows locally and never changes existing ones. Check each new row against its advisory before opening a pull request. A new package also needs an entry in `mcpServerPackages`, with a version scheme that matches the versions it has actually released.

Three properties are enforced by `cli/__tests__/agent-advisories.test.js` and should stay that way: an unreadable version resolves to `unresolved` and never to `reachable`; a table that fails to load behaves like one that assessed nothing rather than one that cleared everything; and version detection never resolves a binary from inside the folder being inspected, because running a repository-supplied executable is the attack `ship-safe trust` exists to warn about.
