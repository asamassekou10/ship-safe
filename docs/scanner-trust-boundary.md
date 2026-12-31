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
- Agents that open a fixed file name rather than a discovered path
  (`package.json`, `.mcp.json`, `.claude/settings*.json`, `.vscode/tasks.json`,
  `.envrc`, devcontainer files, `vercel.json`, `netlify.toml`, `go.mod`,
  `Cargo.toml`, `requirements.txt`, `node_modules/*/package.json`,
  `.gitignore`, `.ship-safe.json`, `.ship-safe.policy.json`, `.git/config`,
  workflow files, hook scripts and the `core.hooksPath` directory) read through
  `readRepoFile`/`checkRepoPath`/`isRepoDirectory` in
  `cli/utils/fs-boundary.js`. A symlink is followed only when its real target
  is a regular file (or, for a directory, a directory) inside the root; a link
  out of the root, a regular file reached through a symlinked parent that
  leaves the root, a loop, a FIFO or a device is not opened and is recorded in
  `skippedCoverage`, so a config that was not read shows up in the report.
  Hook scripts are never followed at all: a symlinked hook is reported as
  present without its target being stat'd or read.
- Every agent read (`BaseAgent.readFile` and the fixed-name helpers) opens
  with `O_NONBLOCK` and checks the descriptor with `fstat` before reading, so
  a FIFO, `/dev/zero` or another device is refused instead of blocking or
  reading forever, and reads are capped (8 MB). `BaseAgent.readFile` still
  follows a final symlink, because agents also use it for the user's own files
  under their home directory (dotfile managers link those); repository files
  at fixed names go through `readRepoFile`.
- `.git` itself must be a real directory, a regular `gitdir:` pointer file, or
  a symlink to a directory inside the root. Files that may legitimately sit
  outside the root (the git index and config of a submodule or linked
  worktree, a `.ship-safeignore` found above the root, MCP lockfiles next to a
  config) are read without following a final symlink and without blocking.
- Ship Safe's own state under `.ship-safe/` (cache, history, memory, playbook,
  baseline), reports and SARIF/baseline outputs are written without following
  a symlink at any component below the scan root, and never over a FIFO or
  device.

## Ship Safe's own state

`.ship-safe/context.json` (the incremental cache), `memory.json` (learned
false positives) and `llm-cache.json` (cached AI classifications) can each
stop a finding from being reported, and they live in a folder the repository
controls. They are authenticated (`cli/utils/state-auth.js`):

- A per-user key, 32 random bytes, is created on first write at
  `~/.ship-safe/state-key` (file `0600`, directory `0700`, created with
  `O_EXCL|O_NOFOLLOW`). It is never stored in a scanned folder. A key file
  that is a symlink or owned by another user is not used.
- Each state file (the whole cache, each memory entry, each LLM cache entry)
  carries an HMAC-SHA256 over a domain tag, the kind of state, the real path
  of the scan root, and a key-sorted JSON encoding of the content.
- On load, anything without a valid MAC is treated as absent: the cache is
  rebuilt, an LLM classification is fetched again, and a memory entry
  suppresses nothing. A cache whose `generatedAt` is more than five minutes in
  the future is rejected even when its MAC is valid, so a timestamp cannot
  extend the 24-hour TTL.
- Binding to the root's real path means state copied from another checkout
  (or committed by accident from one) does not verify. Moving a project also
  invalidates its state: the cache is rebuilt, and memory entries become
  unverified.
- Backward compatible: state written by earlier versions has no MAC and is
  treated like repository-supplied state. A cache is simply rebuilt. Memory
  entries are kept in `memory.json` under `unverified`, listed by
  `ship-safe memory list`, and re-activated with `ship-safe memory adopt`
  after review.

Limits: this stops a repository from supplying state; it does not protect
against a process running as the same user, which can read the key. Deleting
`~/.ship-safe/state-key` invalidates all state on the machine. Where no key
can be created (read-only home), state is written unsigned and never reused.
`.ship-safe/playbook.md` (prompt context for `--deep`) and baselines are not
authenticated; see Known gaps.

## Output

- HTML reports mask credential values in matched text and code context, and
  escape repository-controlled text.
- The on-disk cache stores masked matched text.
- Agent error messages are redacted before they reach JSON output, because
  parser errors can quote file content.
- `audit` JSON and SARIF omit matched text; `ci` JSON includes it masked.
- Symlink link text in findings (`SYMLINK_SENSITIVE_TARGET`,
  `SYMLINK_ESCAPES_REPO`) and in `skippedCoverage` never carries a home
  directory or an unknown absolute path: a target in the scanning user's home
  is shown as `~/...`, one in any other home (`/Users/<name>`, `/home/<name>`,
  `/root`, `C:\Users\<name>`) as `<home>/...`, one inside the root as
  `./...`, a well-known system location (`/etc`, `/proc`, `/dev`, ...) as
  written, and anything else as `<outside-root>/<name>`. Matching still uses
  the link text as written.

## Known gaps

- A `.git` file's `gitdir:` pointer is followed even when it leaves the root,
  because that is how submodules and linked worktrees are laid out. A folder
  that arrives as an archive can use it to make the workspace-trust and
  agent-config checks parse another repository's git config or index on the
  same machine. Those files are parsed as data, read without blocking and
  without following a final symlink.
- `.ship-safe.policy.json`, `.ship-safeignore` and baselines are project
  configuration and are honoured from the scanned folder by design: a
  repository can use them to change what is reported for itself. Treat
  suppression counts in the output as part of the result. With
  `ci --base-report`, ignore rules, policy rules, inline `ship-safe-ignore` comments and a baseline
  file that the base branch does not have are not used, and the output names
  them. The base report has to come from the base branch. In a GitHub or GitLab pull
  request without a base report, `ci` reads those settings from the base commit in
  git. If that commit is not in the checkout, `ci` says that they were not compared.
- `.ship-safe/playbook.md` is read from the scanned folder as prompt context
  for `--deep` and is not authenticated.
- A check-then-open race remains for fixed-name reads (the final open uses
  `O_NOFOLLOW` on the resolved path, but a parent directory could be swapped
  between the check and the open). A passive scan of a checkout nothing else
  is modifying is not exposed to it.
- Recommended: run Ship Safe from outside an untrusted checkout
  (`ship-safe audit ./untrusted` from a parent directory, or a global
  install). `npx ship-safe` started inside the checkout lets npm read that
  checkout's `.npmrc` before Ship Safe starts.
