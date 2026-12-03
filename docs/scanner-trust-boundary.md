# Scanner trust boundary

Ship Safe scans repositories it has no reason to trust. This page describes
what a passive scan (`scan`, `audit`, `ci`, `diff`, `env-audit`, `investigate`,
`red-team`, `watch`, `trust`) will and will not do with a hostile repository,
and where the limits are. It describes engineering controls, not an OS sandbox.

## Passive scans do not execute repository code

| Path | Control |
|------|---------|
| `.ship-safe/agents/*.js` plugins | Not imported unless the person running the scan passes `--allow-plugins` or sets `SHIP_SAFE_ALLOW_PLUGINS=1`. Nothing in the repository can enable them. |
| Dependency audit (`npm`/`yarn`/`pnpm audit`) | Runs in a temp directory holding only `package.json` (with `scripts`, `packageManager`, `devEngines`, `pnpm` and `config` removed) and the lockfile. A project `.npmrc`, `.yarnrc` (`yarn-path`), `.yarnrc.yml` (`yarnPath`) or Corepack pin never applies. |
| `pip-audit` | Runs with `--no-deps --disable-pip`, so requirements are never installed and no `setup.py` runs. Unpinned requirements are no longer resolved by installing them; run `pip-audit` yourself in an isolated environment if you need that. |
| Package-manager binaries | `PATH` entries that are empty, relative, or inside the scanned folder are dropped, so the repository cannot supply `npm`, `yarn` or `pip-audit`. |
| `doctor` version probes | Run from the system temp directory, not the project. |
| MCP servers, agent tasks, hooks | Never started. Config is parsed as data. |
| Network | No passive scan contacts a host chosen by the repository. Provider calls (`--deep`, `--verify`, EPSS) are opt-in. |

Active commands the user asks for in their own project (`deps --fix`,
`autofix`, `agent-fix --branch/--pr`, `remediate`, the `/git` passthrough in
`shell`) run tools in place and honour the project's git hooks and filters,
exactly as if the user ran them.

## Git

Every git process goes through `cli/utils/safe-git.js` with an argument
vector and no shell. Passive calls pin, via command-line config that outranks
the repository's `.git/config`:

- `core.fsmonitor=false`, `core.hooksPath=<null device>`, `--no-pager` and
  `core.pager=cat`
- `--no-ext-diff --no-textconv` on every diff-producing command
  (`diff.external`, `diff.<driver>.command`, `diff.<driver>.textconv`)
- every `filter.<driver>.clean/smudge/process` the config defines, emptied
- `gc.auto=0`, `maintenance.auto=false` (no automatic gc, so no
  `gc.recentObjectsHook`), `log.showSignature=false` (no `gpg.program`)
- `protocol.allow=never` and `GIT_NO_LAZY_FETCH=1` (no promisor lazy fetch,
  no `ext::` or other transport)
- `safe.bareRepository=explicit`, `GIT_NO_REPLACE_OBJECTS=1`,
  `GIT_OPTIONAL_LOCKS=0` (no opportunistic index write, so no
  `post-index-change` hook), `GIT_TERMINAL_PROMPT=0`

Revisions from users or CI are rejected if they start with `-` or contain
whitespace or control characters, and are passed after `--end-of-options`.
Paths always follow `--`. Values from repository content (such as a secret
prefix searched with `git grep`) are passed as `-e` arguments, never bare.
Paths that come back from git are kept to regular files inside the scan root.

`gh` (PR comments) runs git internally; it gets the fsmonitor, pager,
signature and bare-repository pins through `GIT_CONFIG_COUNT`.

Limits: git still reads the repository's config files; a future git key that
executes a program is not covered until it is added. System and global git
config are honoured because they belong to the user (Git for Windows needs
them for line endings). `core.worktree` can move the work tree; callers filter
paths to the root rather than trusting git's view of it.

## Filesystem

- Discovery never follows or returns a symlink (`cli/utils/glob.js`). A link
  whose target is inside the root loses nothing: the target is scanned at its
  real path. Links out of the root, loops, dangling links, links to devices,
  FIFOs and sockets are never opened.
- A bounded census (50,000 directories, depth 64) records what was not
  followed. `audit` and `ci` print a one-line summary and add a
  `skippedCoverage` object to JSON output with each path, the reason, and the
  link text as written. The link's target is never read. Symlinks into
  sensitive locations are also reported as `SYMLINK_SENSITIVE_TARGET`
  findings.
- Files over the per-file limit (1 MB) are skipped and counted as
  `too-large`.
- Ship Safe's own state under `.ship-safe/` (cache, history, memory, playbook,
  baseline), reports and SARIF/baseline outputs are written without following
  a symlink at any component below the scan root, and never over a FIFO or
  device.

## Output

- HTML reports mask credential values in matched text and code context, and
  escape repository-controlled text.
- The on-disk cache stores masked matched text.
- Agent error messages are redacted before they reach JSON output, because
  parser errors can quote file content.
- `audit` JSON and SARIF omit matched text; `ci` JSON includes it masked.

## Known gaps

- Discovery and every path list are bounded to the root, but several agents
  also open fixed file names directly (`package.json`, `.mcp.json`, workflow
  and agent config files). Those reads still follow a symlink. They are parsed
  as data and never executed, and links into sensitive locations are reported
  as `SYMLINK_SENSITIVE_TARGET`, but they should move to
  `readStateFile`/`classifyPath` in `cli/utils/fs-boundary.js`.

- `.ship-safe/context.json`, `memory.json` and `.ship-safe.policy.json` are
  read from the scanned folder. A repository can commit them to suppress its
  own findings in a local `audit` (`ci` does not use the cache). Treat
  suppression counts in the output as part of the result.
- Recommended: run Ship Safe from outside an untrusted checkout
  (`ship-safe audit ./untrusted` from a parent directory, or a global
  install). `npx ship-safe` started inside the checkout lets npm read that
  checkout's `.npmrc` before Ship Safe starts.
