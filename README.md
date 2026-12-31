<p align="center">
  <img src=".github/assets/ship-safe-logo-2026.png" alt="Ship Safe Logo" width="180" />
</p>
<p align="center"><strong>See what a repo will run before your AI agent opens it. Then check the code your agent wrote.</strong></p>
<p align="center"><a href="https://shipsafe.sh">Website</a> · <a href="https://shipsafe.sh/docs">Docs</a> · <a href="https://shipsafe.sh/security">Security & Data Flow</a> · <a href="https://shipsafe.sh/benchmarks">Benchmark</a> · <a href="https://shipsafe.sh/blog">Blog</a> · <a href="https://github.com/asamassekou10/ship-safe/contribute">Contribute</a></p>

<p align="center">
  <a href="https://www.npmjs.com/package/ship-safe"><img src="https://badge.fury.io/js/ship-safe.svg" alt="npm version" /></a>
  <a href="https://www.npmjs.com/package/ship-safe"><img src="https://img.shields.io/npm/dm/ship-safe.svg" alt="npm downloads" /></a>
  <a href="https://github.com/asamassekou10/ship-safe/actions/workflows/ci.yml"><img src="https://github.com/asamassekou10/ship-safe/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <a href="https://github.com/asamassekou10/ship-safe/stargazers"><img src="https://img.shields.io/github/stars/asamassekou10/ship-safe?style=social" alt="GitHub stars" /></a>
  <a href="https://github.com/sponsors/asamassekou10"><img src="https://img.shields.io/badge/Sponsor-%E2%9D%A4-ea4aaa?logo=github" alt="Sponsor" /></a>
</p>

## Check a repo before your AI agent opens it

A repository can carry config that runs commands when a coding agent or editor opens it. See what would run, before you open it:

```bash
npx ship-safe@latest trust path/to/repo
```

<p align="center">
  <img src=".github/assets/demo-trust.gif" alt="ship-safe trust reporting a Claude Code SessionStart hook that downloads a script and pipes it into a shell" width="800" />
</p>

It reads the hooks and MCP servers a repository sets for Claude Code, Cursor, Codex, Gemini CLI, GitHub Copilot, Kiro, Windsurf, Devin, Roo Code, Amazon Q, Qwen Code, Factory and Continue. It also reads Claude Code settings that run a command, change the address of the model or switch off its questions, OpenCode plugins, VS Code tasks with the npm scripts and other tasks they start, dev containers, `.envrc`, git config and hooks, agent skills with their scripts, and the project files Hermes Agent uses. In instruction files such as `AGENTS.md` and `.cursor/rules` it looks for hidden text, and for common wordings that ask for your keys or run a hidden command. A harmful sentence written in other words can pass, so read them yourself. It follows `@imports` in those files, and a note at the top that says to read another file. For Junie, Kilo Code, Zed, Amp, Crush, Cline, Aider and Goose recipes it tells you there is a file to read, and does not check it. It runs nothing from the folder and uploads nothing ([tests](cli/__tests__/trust-command.test.js)).

**A finding means "read this first", not "this repo is malicious".** Plenty of legitimate projects ship hooks, MCP servers and dev containers. The command shows you what each one runs so you can decide. It exits 1 when a finding is medium or higher. Low ones are for your information.

If a hook or a task starts a script in the folder, that script is read for the same few harmful shapes, and so are the scripts it starts in turn. What could not be followed is listed. A script it says nothing about was not proven safe. It does not read the rest of the source code. For that, use `audit`.

To check one skill before you install it:

```bash
npx ship-safe@latest scan-skill path/to/skill-folder
```

It first lists what the skill asks for: tools, shell commands, file edits, acting without
asking you, and the programs and web addresses in its scripts. Then it lists any problems.

If it showed you something you did not expect, a star helps other people find it.

## Check the code

```bash
npx ship-safe@latest audit .
```

This runs 32 [agents](docs/agents.md) over your code, secrets, dependencies, CI workflows, containers and AI agent setup, then writes a plan of what to fix first. It keeps its history in a `.ship-safe/` folder and writes `ship-safe-report.html`, both inside the project, so you may want to ignore them in git (keep `.ship-safe/baseline.json` if you use a baseline). It runs on your machine and needs no account or API key. Add `--no-ai` to be sure nothing is sent to a model provider ([data flow](https://shipsafe.sh/security)).

Needs Node.js 22.13+ or 24+. Keep `@latest` in the command: without it, `npx` on an older Node.js quietly runs an old version of Ship Safe that misses newer checks.

### What "critical" means

Critical stops a build, so only rules that have been right on code we checked may say it ([source and list](cli/utils/critical-evidence.js), [tests](cli/__tests__/may-be-critical.test.js)):

- outside input that runs as a command, as code or as a database query, on the line or followed there
- a secret in a known provider's format, outside tests and docs
- a stranger's pull request that runs with your CI secrets
- something that runs, or hides text, when an agent opens a folder or a skill

Anything else is high at most. **That includes real holes:** a request value that picks a file or an address, a public bucket, a privileged container, an MCP server without a login. These rules were wrong too often to stop a build by themselves. `ci` tells you when outside input reaches a high finding, and `--fail-on high` makes those count. In a pull request with `--base-report` that is what we suggest, because only new findings count there. A line whose values we followed and found safe is medium, and so are most lines where only the shape looks risky.

### How often is it right?

We ran it on 22 pinned apps and read the code behind every critical.

| | Criticals | Real | Worth a look | False |
| --- | ---: | ---: | ---: | ---: |
| 20 maintained apps | 1 | 0 | 0 | 1 |
| 2 apps built to be vulnerable | 24 | 12 | 10 | 2 |

Those numbers come after we tuned on these apps. On apps it had never met, the first run was wrong far more often: 1 of 22 criticals was useful in the first round, 4 of 14 in the second, 0 of 1 in the third. We fixed the causes each time. On ten more apps, run once with the rules as they are now, it raised 2 criticals: 1 worth a look and 1 wrong. The [benchmark](benchmarks/real-apps/) has a label and a reason for every critical in the table, and what it does not show.

On four libraries with no known holes it reports 36 findings in total and no criticals ([data](benchmarks/false-positives/)):

| | Findings | Critical | Grade |
| --- | ---: | ---: | :---: |
| [express](https://github.com/expressjs/express) | 9 | 0 | A |
| [requests](https://github.com/psf/requests) | 6 | 0 | A |
| [flask](https://github.com/pallets/flask) | 17 | 0 | B |
| [chalk](https://github.com/chalk/chalk) | 4 | 0 | A |

**High findings are noisier.** The 20 maintained apps get 311 of them, about 16 each. We read 40 picked by a hash, and 5 deserved a look ([list with reasons](benchmarks/real-apps/high-sample.json)). So start with the criticals. Large apps often get a D or an F. The grade counts everything we would look at, so read it as a to-do list and not as a verdict on the project.

### See the reasoning

```bash
npx ship-safe@latest investigate .
```

Each finding ends as confirmed, likely, unresolved or refuted, with the lines it was decided from:

```
CONFIRMED: traced end to end

  NoSQL Injection via $where [critical]
  app/data/allocations-dao.js:78  NOSQL_INJECTION_WHERE
  why: threshold is assigned from the HTTP request and reaches the sink without validation on that path.
  decided by: dataflow
    1. value reaches NOSQL_INJECTION_WHERE here  app/data/allocations-dao.js:78
    2. getByUserIdAndThreshold is called here with threshold  app/routes/allocations.js:23
    3. threshold is assigned here  app/routes/allocations.js:20
  fix: Replace $where with standard MongoDB operators ($eq, $gt, $regex, etc.)
```

<sub>Output from OWASP NodeGoat. The value is read in a route file and used in a data file.</sub>

It follows values through JavaScript, TypeScript and Python, through objects and up to three function calls, also into other files, and through PHP inside one file, with the request objects of Laravel and Symfony. It reads the checks on the way, such as an allow list or a check that a path stays in one folder, also when they are in a function of the project. A value that is checked in a way it cannot judge is high and not critical, and the finding names the line of that check. A server request that only an administrator can steer is high. "Unresolved" means unknown, not safe.

### Fix

```bash
npx ship-safe@latest agent .   # plan, diff, ask, then write
npx ship-safe@latest undo      # take the last fix back
```

Nothing is written before you approve the diff. Afterwards it scans again, which shows that the finding is gone and not that the hole is ([what a fix result means](docs/fix-verification.md)).

## In CI

```yaml
name: Security
on: [push, pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2   # lets ci see the base branch's ignore rules
      - run: npx ship-safe@latest ci . --sarif results.sarif
```

`ci` fails on any critical finding and on a dependency with a critical known vulnerability. It follows values in JavaScript, TypeScript, Python and PHP. In other languages it looks for keys and a few known lines, so a project mostly in those gets "not rated" and no grade. Add `--fail-on-unchecked` if anything that was not checked should stop a build: a language like that, an ignored or very large file, or a test folder your own code loads.

To fail only on what a pull request adds, compare it with a report from the base branch:

```bash
# on the base branch
npx ship-safe@latest ci . --fail-on none --write-baseline-report /tmp/base.json
# on the pull request
npx ship-safe@latest ci . --base-report /tmp/base.json --fail-on high
```

The base report holds hashes, relative paths, rule names and your ignore rules, and no secrets. In a pull request only ignore rules, ignore comments and baselines that are already on the base branch count, so a change cannot hide its own code. Without a base report `ci` reads them from git on GitHub and GitLab, which needs the base commit in the checkout. When it is missing and there are such rules, `ci` says so. `ci` also says which code files it did not check or count. There is a [GitLab version](docs/examples/gitlab-security-workflow.yml), and a GitHub Action that comments on the changed lines:

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2
      - uses: asamassekou10/ship-safe@v12.0.0
        with:
          fail-on: high
          inline: true
```

Use `pull_request`, not `pull_request_target`. The Action refuses the second one, because it would give a stranger's code your credentials.

## When a finding is wrong

```python
password = get_password()  # ship-safe-ignore
```

An ignore comment works on everything below critical. It cannot hide a critical, because an AI agent can write a comment as easily as a person can ([tests](cli/__tests__/cannot-hide-critical.test.js)). A critical that was lowered to high for lack of evidence stays in the report too. Ignored findings are counted in the report. To skip whole folders, list them in `.ship-safeignore`.

If you read a critical and it is wrong, accept it with `npx ship-safe@latest baseline .`, commit `.ship-safe/baseline.json` and run `ci --baseline`. If a later change makes it more serious, or lets outside input reach it, it counts again. This needs a baseline made with 12.0.0 or later. Please also [open an issue](https://github.com/asamassekou10/ship-safe/issues/new/choose). Those are the reports that help most.

## Other tools

Use Ship Safe next to CodeQL, Gitleaks, Semgrep and Trivy, not in place of them. CodeQL follows data much further, Gitleaks knows more secrets, and Trivy has a real vulnerability database. Ship Safe looks at what they mostly do not: agent hooks, skills, MCP config, and what an agent can reach. The [comparison](docs/comparison.md) shows where each one wins.

## More

- [All agents](docs/agents.md) and [LLM providers](docs/llm-providers.md)
- [Hermes Agent coverage](docs/hermes-coverage-matrix.md), with what is not covered
- Use it from [Claude Code](docs/integrations/claude-code.md), [Codex](docs/integrations/codex.md) or [Cursor](docs/integrations/cursor.md)
- `npx ship-safe@latest --help` lists every command
- JSON reports carry `schemaVersion: 1` and paths relative to the project
- [Roadmap](ROADMAP.md) and [changelog](CHANGELOG.md)

The CLI is MIT-licensed. There is also a paid [hosted version](docs/cloud.md) with scan history and team features, built in a separate private repository.

## Contributing

Small, focused changes are the easiest to merge: a rule with a test, or a false finding with the code that caused it.

[Good first issues](https://github.com/asamassekou10/ship-safe/contribute) · [Contributor guide](CONTRIBUTING.md) · [Add a rule](docs/adding-a-security-rule.md) · [Add an agent](docs/adding-an-agent.md)

To report a vulnerability in Ship Safe itself, see [SECURITY.md](SECURITY.md).
