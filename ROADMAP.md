# Roadmap

What Ship Safe is working on, what just shipped, and what we are deliberately
not building. Updated when a release goes out.

The [11.0 milestone](https://github.com/asamassekou10/ship-safe/milestone/3) is
closed, and the issues left from it moved to the
[next one](https://github.com/asamassekou10/ship-safe/milestone/4). Every new
rule still needs a false-positive story before it is considered finished.

---

## Just shipped — 12.0.0, critical means something

A critical finding needs evidence. We ran Ship Safe on 22 real apps, read every
critical, and [published the result](benchmarks/real-apps/), including the first
runs that went badly. Two ways to hide from the scanner are closed, and rules for
a Hermes API that never existed are gone.

Next to it on the list: high findings are still mostly noise (9 of 40 in a random
sample deserved a look), and nobody outside the project has checked our labels yet.

Full detail in the [changelog](CHANGELOG.md).

---

## Before that — 11.4.0, `trust` reads Hermes Agent files

`ship-safe trust` now reads what a repository can hand to Hermes Agent: project
skills and plugins, the commands `hermes verify` runs, and the files behind
CVE-2026-154437, which Hermes fixed in 1.0.0.

Full detail in the [changelog](CHANGELOG.md).

---

## Before that — 11.3.0, `trust` checks agent skills

`ship-safe trust` now reads the skills in a folder and the scripts they ship. It
reports instructions to run a script on install, scripts that decode hidden code
and run it, and code loaded from a `node_modules` folder inside the skill.
`ship-safe scan-skill` accepts a whole skill folder.

Full detail in the [changelog](CHANGELOG.md).

---

## Earlier — 11.2.4, `trust` reads Gemini CLI commands

`ship-safe trust` now reports the settings in `.gemini/settings.json` that run a
command: `tools.discoveryCommand`, `tools.callCommand` and `mcp.serverCommand`.

Full detail in the [changelog](CHANGELOG.md).

---

## Earlier — 11.2.3, `trust` reads the Codex config

`ship-safe trust` now reports the MCP servers, hooks and `notify` command in
`.codex/config.toml`, and the tasks a dev container runs when its folder opens.

Full detail in the [changelog](CHANGELOG.md).

---

## Earlier — 11.2.2, `trust` rates hooks by what they do

`ship-safe trust` keeps critical for commands that download, use the network,
pipe into an interpreter or hide their code. Ordinary project hooks are still
reported, at a lower rating and with calmer wording.

Full detail in the [changelog](CHANGELOG.md).

---

## Earlier — 11.2.1, `trust` reports every startup hook

`ship-safe trust` skipped the most dangerous agent hooks and called those
folders clean. It now reports them, along with repository MCP servers, Cursor
and Codex hook files, and config it could not read.

Full detail in the [changelog](CHANGELOG.md).

---

## Earlier — 11.2.0, an MCP server with limits you set

The MCP server does only what the person who set it up allows. Reads stay in the
project unless you add `--root`, and writing files or sending code to an AI
provider are off until you turn them on. This is the first part of the
[connected-agent contract](docs/connected-agent-contract.md)
([#226](https://github.com/asamassekou10/ship-safe/issues/226)).

Full detail in the [changelog](CHANGELOG.md).

---

## Before that — 11.1.2, safer MCP file handling

Reports saved through the MCP server stay inside the workspace and never replace
your own files, and `suppress_finding` now works.

Full detail in the [changelog](CHANGELOG.md).

---

## Before that — 11.1.1, current MCP advisories

The known-vulnerable MCP server table had fallen behind upstream within days of
11.1.0. It is current again, covers `mcp-server-fetch` and `server-memory` as
well, and a weekly check now reports when it differs from what upstream has
published.

Full detail in the [changelog](CHANGELOG.md).

---

## Before that — 11.1.0, repository-borne execution

A scanner that reads hostile
repositories has to be one that a hostile repository cannot drive, so 11.1
closes the ways a scanned folder could run code or hide findings during a
scan: repository plugins are opt-in, dependency audits run in an isolated
copy, git never runs repository-configured programs, symlinks are not
followed out of the root, and Ship Safe's own cache and memory are
authenticated.

New detections, each tied to a dated advisory or incident and each with a
false-positive story:

- command-valued git config keys, includes, worktree and submodule configs
- reference MCP servers pinned at versions covered by published GHSAs, plus
  opencode and Docker Sandboxes rows in the advisory table
- native binaries in agent skill and plugin folders
- model base-URL overrides, startup-hook network calls and escalating
  instruction files in agent config, with a `trustedBaseUrls` allowlist
- secrets sent to webhooks and publishes reachable from untrusted CI triggers
- Supabase anon grants on tables without RLS and permissive anon policies

Also in 11.1: A2A agent card scanning (#103), machine-readable hook status
(#135) and an honest status line (#136). Capability-graph nodes (#206) and
language scoping (#105) move to a later release.

Static rules cover the class of issue behind each advisory, not the specific
incident. Full detail in the [changelog](CHANGELOG.md).

---

## Before that — 11.0.0, Untrusted Inputs

This major release raises the runtime floor to Node.js 22.13+ on the 22.x line
or Node.js 24+, and improves evidence quality across the scanner: versioned
JSON/SARIF reports, recursive path redaction, more precise prompt-injection and
credential findings, safer ReDoS probes, and a glob implementation with a
nesting limit. The publish workflow now gates npm publication on deterministic
security benchmarks and the dependency audit.

Full detail in the [changelog](CHANGELOG.md).

---

## Before that — 10.1.0, attestation precision

A small, single-purpose release. The pinned advisory table in
`cli/data/agent-advisories.json` records disclosure URLs as *evidence*, and the
attestation agent was reporting those URLs as unsigned executable resources —
Ship Safe flagging its own citations. The exemption is scoped to the
package-owned table, so a project file that happens to reuse that filename is
still scanned, and a regression test covers both halves.

Published with [provenance](https://www.npmjs.com/package/ship-safe): the npm
tarball carries a signed SLSA attestation naming the workflow and commit that
built it.

Full detail in the [changelog](CHANGELOG.md).

---

## Before that — 10.0.0, Hermes Agent coverage

The 10.0 milestone is closed: twelve issues, no open work. Ship Safe records a
pinned Hermes v0.21.0 baseline and traces security-relevant reachability across
plugin manifests, network adapters, terminal backends, ACP, TUI, cron jobs and
credential-scoping paths. The coverage matrix records what is checked and where
external or custom schedulers stay outside the model.

Also in 10.0.0: cron lifecycle evidence — schedule definition, persistence,
execution identity, cancellation, cleanup, and symmetry between guarded creation
and later updates, including that run-scoped authority is cleaned up on
exception and retry paths. And MCP protocol compatibility across legacy
initialize versions and the modern discovery request.

Full detail in the [changelog](CHANGELOG.md).

---

## Remaining work — carried over from 11.0

An agent reads your repository before you type anything. Ship Safe 11.0 reads it
first, and says which files can cause execution and which agent versions are
documented to reach them. Scope and evidence model in
[#202](https://github.com/asamassekou10/ship-safe/issues/202).

**Landed so far**

- [#203](https://github.com/asamassekou10/ship-safe/issues/203) workspace trust —
  nine `WORKSPACE_*` rules over repo-borne execution sinks
- [#204](https://github.com/asamassekou10/ship-safe/issues/204) pinned advisory
  table mapping agent versions to documented execution sinks
- [#205](https://github.com/asamassekou10/ship-safe/issues/205) baseline drift —
  a reviewable workflow for tracking upstream Hermes releases
- [#125](https://github.com/asamassekou10/ship-safe/issues/125) language-scoped
  rules for `RAGSecurityAgent`
- [#103](https://github.com/asamassekou10/ship-safe/issues/103) A2A agent card
  scanning and [#135](https://github.com/asamassekou10/ship-safe/issues/135)
  machine-readable hook status, both shipping in 11.1

**Open, and claimable — comment on an issue to take it**

| issue | |
|---|---|
| [#105](https://github.com/asamassekou10/ship-safe/issues/105) | Give rules a language scope so JS patterns stop running against Python and Ruby — *good first issue* |
| [#136](https://github.com/asamassekou10/ship-safe/issues/136) | A truthful session indicator — status line wording lands in 11.1; outdated-install state still open |
| [#206](https://github.com/asamassekou10/ship-safe/issues/206) | Capability graph: repository-origin and A2A-delegation nodes |

Umbrella tracker: [#202](https://github.com/asamassekou10/ship-safe/issues/202)
defines the 11.0 scope and evidence model; it is not a separate implementation
task.

### Two ideas shaping the work

**Posture-aware severity.** Hermes publishes an unusually explicit
[security policy](https://github.com/NousResearch/hermes-agent/blob/main/SECURITY.md).
It names OS-level isolation as the only real boundary and says plainly that
in-process heuristics are not boundaries. A report that ignores that is noise to
anyone who has read it. So Hermes findings carry a posture: `boundary` for
classes their policy treats as in scope, `hygiene` for everything else, rendered
separately.

**Read their policy before writing rules.** See
[docs/hermes-security-model.md](docs/hermes-security-model.md). A rule that flags
something a trust model deliberately permits is a false positive no matter how
clever the regex.

**Note on scope.** Hermes coverage is built for our users who run Hermes. It is
not coordinated with Nous Research, and nothing here should be read as an
endorsement by them.

---

## Not planned

Saying this out loud so nobody builds it and gets turned away.

- **A new composite score.** The score saturates and we stopped gating on it.
  Proposals to re-weight it are unlikely to land; severity-based gating is the
  direction.
- **Rules without a false-positive story.** Every new rule needs a run of
  `node benchmarks/false-positives/run.mjs` showing the clean corpus holding
  and NodeGoat and DVWA unchanged. A rule that fires on a mature codebase is
  not finished.
- **Auto-fixing security findings without review.** `agent` and `fix` propose
  and require approval. That stays.
- **Runtime or agent-side containment.** Ship Safe detects and investigates
  repository and configuration evidence. CI can gate on its verdicts, but the
  report itself is not an OS isolation boundary.

---

## How to help

Best entry points, roughly by size:

1. **Run the benchmark and tell us what is wrong.** Seriously. Nearly every
   fix in 9.7.0 came from someone pointing the scanner at a real codebase and
   looking at the output honestly.
2. **Convert one agent to language-scoped rules** ([#105](https://github.com/asamassekou10/ship-safe/issues/105)).
   Self-contained, one file, clear success criteria.
3. **Take a [`good first issue`](https://github.com/asamassekou10/ship-safe/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).**
   Linked live rather than counted here, because a number in a file is a
   number that goes stale.
4. **Write a Hermes rule.** Read
   [docs/hermes-security-model.md](docs/hermes-security-model.md) first.

[Contributor guide](CONTRIBUTING.md) has the mechanics.
