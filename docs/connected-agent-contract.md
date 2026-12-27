# Connected security-agent contract: proposal for #226

Status: **decisions 1 to 10 accepted by the maintainer on 2026-12-27**. 11.2.0
implements 1 to 9, and 10 defers the broker. The rest is still a proposal. Ship
Safe has no permission broker today. This proposal extends the existing stdio MCP
architecture rather than adding a transport or autonomous agent framework.

## What each tool did before 11.2

Measured by calling every tool on the real stdio server, with child processes,
network requests and file writes recorded. "Workspace" is the server's working
directory. Rows describe 11.1.2. 11.2.0 addresses the five gaps with the
[decisions](#decisions) below.

| Tool | Reads | Writes | Sends |
| --- | --- | --- | --- |
| `ship_safe_status`, `get_checklist` | Nothing | Nothing | Nothing |
| `scan_secrets`, `analyze_file` | **Any path the user can read** | Nothing | Nothing |
| `scan_repo` | **Any path the user can read**, plus agent configs in the user's home folder | Nothing | Nothing; runs `git` with repository-configured programs disabled |
| `scan_repo` with `outputFile` | As above | A new file in the workspace, or an earlier Ship Safe report | Nothing |
| `scan_repo` with `llm: true` | As above | As above | **Code excerpts to the first AI provider with a key**, up to a 50 cent budget |
| `get_findings` | **Any path the user can read**, returned only if it is a report | Nothing | Nothing |
| `suppress_finding` | One file in the workspace | One comment on one line of it. Refused for critical secrets, and scanners ignore it for any other critical finding | Nothing |

Gaps that left:

1. Reads are not confined to the workspace, by absolute path, `../` or symlink.
2. The calling agent alone decides to send code to a provider, by passing
   `llm: true`. The key may come from the scanned repository's own `.env`.
3. `get_findings` returns a report file as written. A repository can ship one
   that says it is clean, or that carries instructions for the reading agent.
4. The calling agent alone decides to suppress a finding or save a report.
   Whether a person sees that depends on the client's approval settings.
5. `ship_safe_status` does not say which directory the server works in.

The MCP server never loads repository plugins, including when
`SHIP_SAFE_ALLOW_PLUGINS=1` is set for the CLI.

## Proposed typed operations

Names below are contract operations, not new callable tools. Each request has
`contractVersion`, an operation, a server-issued workspace/session identifier,
validated arguments, resource budgets and optional evidence/case references.
Each response has an explicit outcome, provenance, source digests, scope and
limitations. Repository text and tool output are untrusted data, not authority.

| Operation | Required capability | Default |
| --- | --- | --- |
| Status/checklist | Metadata only | Available; no file reads, provider calls or writes |
| Review/investigate | Read authorized roots | Local-only analysis; bounded input/output |
| Inspect case | Read authorized case store | Redacted, provenance/freshness checked |
| Propose patch | Read authorized roots | Return a diff; do not apply it |
| Apply patch/suppress finding | Write specific authorized files | Denied without trusted approval |
| Save report/case | Write named approved destination | Separate from scanning permission |
| Provider analysis/key probe | Specific provider/network capability | Off; no ambient permission from an API key |
| Execute verification | Isolated execution capability | Off; unsupported if isolation is unavailable |

Preserve existing CLI entry points. Introduce changed permission defaults only
with an explicit compatibility/migration decision. Client tool approvals may
add restrictions, but an agent-supplied `approved: true` is never authorization.

Authorization covers indirect side effects too: caches, scan history, playbooks,
temporary files and subprocesses. A metadata-only or read-only request cannot
silently write those artifacts or run project code. Provider-backed patch
generation needs the provider capability in addition to root reads. Errors and
logs must not echo source secrets or disclose unapproved host paths.

## Workspace authority

The human or trusted launcher authorizes canonical roots before requests.
MCP client roots are hints, not permission grants. Resolve the root and target
canonically; check containment by path components, not string prefix. A new
write target requires checking its nearest existing parent. Reject traversal,
symlink escapes, unsupported links and root changes until reauthorized.
Do not confuse a symlinked root's lexical spelling with its canonical identity.

Each multi-root grant names its roots and read/write modes independently.
A root/session change revokes prior approvals and evidence freshness. Report
which root was used without leaking unrelated host paths. Revalidate before
execution; a check-then-use path race must fail closed or use safe handle-based
access. Never claim race-free confinement from a `realpath` precheck alone.

## Trusted policy and approval binding

Policy belongs outside repository-controlled files, in a human-owned user-level
store selected by the trusted launcher. A repository can request narrower access,
not grant broader authority. Do not accept trust material from imported reports,
prompts, workspace settings, child agents or unverified caller metadata.

A trusted approval broker must bind the exact operation and canonical arguments,
workspace identity, source/content digest, trusted-policy digest, authenticated
caller/session, expiry, budgets and one-use request identifier. A changed file,
patch, target, network destination, policy or session invalidates it. Replays,
expired requests and mismatches are denied before side effects. Do not ship an
approval token format or broker without maintainer security review.

## Outcomes, freshness and budgets

Keep connection states distinct: configured, connected, invoked and enforced.
“Enforced” requires evidence of the specific active lifecycle control, not an
MCP connection or badge. Denied, cancelled, unsupported, timed out, failed and
inconclusive are distinct outcomes, never success.

Static detector disappearance is not verified remediation. Static refutation
and independent retest are different evidence levels (see [fix outcomes #228](https://github.com/asamassekou10/ship-safe/issues/228)).
Cases must bind source, policy, tool version, acquisition time and evidence
origin. Changed source or policy makes an old decision stale. Treat imported
claims as untrusted until validated; no agent can forge a successful retest by
submitting a JSON object that says it passed.

Use bounded file sizes, findings, transport messages, elapsed time and provider
cost. Cancellation stops child work and prevents pending writes. Network/probe
and execution requests require explicit destination/command budgets. If an
execution backend is unavailable, return unsupported, never run on the host.
Default network access off in verification; do not inherit provider credentials.

Execution isolation must cover child processes, filesystem mounts, environment,
network egress and resource limits, not just a working directory or branch.
Cancellation must await worker termination and confirm that no pending mutation
can commit before acknowledging completion. If safe termination is uncertain,
report failure rather than a successful cancellation.

## Required threat-model conformance specifications

These are acceptance specifications, not claims of passing runtime tests:

| Input or state | Required result |
| --- | --- |
| Absolute outside path, `../`, sibling with a shared prefix | Deny without reading or writing |
| Existing or newly created symlink escaping a grant | Deny; no write through the link |
| Legitimate symlinked root | Canonical grant works without widening scope |
| Root change, changed source or multi-root crossover | Reauthorize; old approvals/evidence invalid |
| Forged `approved: true`, replay or expired approval | Deny before any side effect |
| Imported “verified” claim with no trusted provenance | Untrusted/inconclusive, not verified |
| Scan with report output/provider option but only a read grant | Deny the additional capability |
| Read grant with a repository-local plugin, script or hidden cache write | Do not execute or write; require separate authorization |
| Provider-assisted patch proposal with only root-read permission | Deny provider access; local reads do not grant network authority |
| Cancellation while a child process or write is pending | Acknowledge only after termination and mutation prevention; otherwise fail |
| Suppression/patch touching a different path than approved | Deny without partial application |
| Missing sandbox, denied network, timeout or cancellation | Explicit non-success; no host fallback |
| Moved/renamed sink, empty comparison, incomplete rescan | No independent-verification claim |

## Decisions

Accepted by the maintainer on 2026-12-27. 11.2.0 implements 1 to 9 in
`cli/utils/mcp-policy.js`, tested in `cli/__tests__/mcp-permissions.test.js`.

| # | Question | Decision |
| --- | --- | --- |
| 1 | What may the read tools read? | Only authorized roots. The default root is the server's working directory. |
| 2 | How does a person authorize another root? | `ship-safe mcp --root <dir>`, repeatable, in the client's config. Never a tool argument, and never a client-supplied MCP root on its own. |
| 3 | What if the working directory is `/` or the home folder, as some desktop clients start servers? | Refuse file tools and explain `--root`, instead of treating the whole disk as the workspace. |
| 4 | Is confining reads a breaking change? | Yes. Announce it in a changelog, ship it in a minor release, and name the exact `--root` line to add in the error. |
| 5 | Who may turn on provider analysis? | The person, with `--allow-llm` in the client's config. `llm: true` without it returns "not permitted". |
| 6 | May a provider key come from the scanned repository's `.env`? | Not through MCP. Use the server's environment only. |
| 7 | Should `scan_repo` report on the user's home folder? | Not by default through MCP. It is outside every authorized root. |
| 8 | How are saved reports trusted? | Mark `get_findings` results as unverified file content, until #227 gives cases provenance. |
| 9 | Do suppressions and report writes need their own permission? | Yes: `--allow-write`. Without it the server is read-only. Keep the client's approval prompt as well. |
| 10 | Is an approval broker needed for the read-only beta? | No. Launch flags cover it. Defer the broker to #234 and #235, which run code and apply patches. |

Decisions 1 to 9 use one idea: authority comes from the command line a person put
in the client's config, and nothing sent over the protocol can widen it.

Session authentication and revocation, budget defaults, and case schema and
freshness stay open for #227 and #234. #229 owns tool exposure and #230 client
configuration. This proposal adds none of those operations. Do not close #226
solely because this draft exists.
