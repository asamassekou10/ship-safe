/**
 * CICDScanner Agent
 * ==================
 *
 * Detect security issues in CI/CD pipeline configurations.
 * Based on OWASP Top 10 CI/CD Security Risks.
 *
 * Scans: GitHub Actions, GitLab CI, Jenkins, CircleCI,
 *        Bitbucket Pipelines, Azure DevOps.
 */

import { readRepoFile } from '../utils/fs-boundary.js';
import { forkCheckout, keptApart } from '../utils/fork-checkout.js';
import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';
import { loadTrustedBaseUrls, matchTrustedBaseUrl } from '../utils/base-url-trust.js';

// Environment variables that redirect where an agent or SDK sends model traffic
// (and therefore the API key and every prompt). Shared by the plain-HTTP rule
// in PATTERNS and the https override rule below.
const BASE_URL_VARS = [
  'ANTHROPIC_BASE_URL',
  'ANTHROPIC_BEDROCK_BASE_URL',
  'ANTHROPIC_VERTEX_BASE_URL',
  'OPENAI_BASE_URL',
  'OPENAI_API_BASE',
  'XAI_BASE_URL',
  'GEMINI_BASE_URL',
  'GOOGLE_GEMINI_BASE_URL',
  'MISTRAL_BASE_URL',
  'GROQ_BASE_URL',
  'DEEPSEEK_BASE_URL',
];

/** A value made for a test run says so in its own words. */
const SAYS_IT_IS_FAKE = /[-_](?:sentinel|mock|validation[-_]secret)(?:["'_-]|$)|not[-_]?(?:for[-_]?prod|(?:a[-_]?)?real|secret)|dummy|placeholder|change[-_]?me|(?:^|["'_-])(?:test|ci|fake|example)[-_][\w-]*(?:secret|key|token|password)|(?:secret|key|token|password)[-_](?:for[-_])?(?:test(?:s|ing)?|ci|example)(?:["'_-]|$)/i;

const PATTERNS = [
  // ── CICD-SEC-4: Poisoned Pipeline Execution ────────────────────────────────
  {
    rule: 'CICD_PR_TARGET_CHECKOUT',
    title: 'CI/CD: pull_request_target with PR Checkout',
    regex: /^\s*(?:-\s*|['"]?on['"]?\s*:.*)?['"]?\bpull_request_target\b/g,
    skipComments: true,
    // The trigger alone is safe and common: it runs the base branch's workflow.
    // It becomes an attack when the job also checks out the pull request.
    isCodeMatch: ({ source }) => forkCheckout(source) !== null && !keptApart(source),
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'CICD-SEC-4',
    confidence: 'medium',
    description: 'pull_request_target trigger detected. Runs with base branch privileges and can be exploited if combined with PR checkout.',
    fix: 'Use pull_request trigger instead, or never checkout PR branch in pull_request_target',
  },
  {
    rule: 'CICD_WORKFLOW_RUN',
    title: 'CI/CD: Unrestricted workflow_run Trigger',
    regex: /workflow_run[\s\S]{0,200}types:\s*\[?\s*completed/g,
    severity: 'high',
    cwe: 'CWE-94',
    owasp: 'CICD-SEC-4',
    confidence: 'medium',
    description: 'workflow_run trigger can execute with elevated permissions from a completed workflow.',
    fix: 'Add conditions to check the source workflow and event',
  },

  // ── CICD-SEC-2: Inadequate Identity and Access Management ──────────────────
  {
    rule: 'CICD_EXCESSIVE_PERMISSIONS',
    title: 'CI/CD: Write-All Permissions',
    regex: /permissions\s*:\s*write-all/g,
    severity: 'high',
    cwe: 'CWE-250',
    owasp: 'CICD-SEC-2',
    description: 'Workflow has write-all permissions. Apply least privilege.',
    fix: 'Set granular permissions: permissions: { contents: read, pull-requests: write }',
  },
  {
    rule: 'CICD_PERMISSIVE_TOKEN',
    title: 'CI/CD: Permissive GITHUB_TOKEN',
    regex: /permissions\s*:\s*\n\s*contents\s*:\s*write/g,
    severity: 'medium',
    cwe: 'CWE-250',
    owasp: 'CICD-SEC-2',
    confidence: 'low',
    description: 'GITHUB_TOKEN has contents: write. Consider if read is sufficient.',
    fix: 'Use contents: read unless the workflow needs to push commits',
  },

  // ── CICD-SEC-6: Insufficient Credential Hygiene ────────────────────────────
  {
    rule: 'CICD_SECRET_IN_LOG',
    title: 'CI/CD: Secret Potentially Logged',
    regex: /echo\s+\$\{\{\s*secrets\./g,
    severity: 'critical',
    cwe: 'CWE-532',
    owasp: 'CICD-SEC-6',
    description: 'Secret printed via echo may appear in CI logs. GitHub masks known secrets but not all.',
    fix: 'Never echo secrets. Use them only in environment variables or file writes.',
  },
  {
    rule: 'CICD_HARDCODED_SECRET',
    title: 'CI/CD: Hardcoded Secret in Workflow',
    regex: /(?:api[_-]?key|token|password|secret)\s*[:=]\s*["'][a-zA-Z0-9_-]{20,}["']/gi,
    // `APP_SECRET: "test-app-secret-not-for-production"` says what it is.
    isCodeMatch: ({ match }) => !SAYS_IT_IS_FAKE.test(match[0].replace(/^[^:=]*[:=]/, '')),
    severity: 'critical',
    cwe: 'CWE-798',
    owasp: 'CICD-SEC-6',
    description: 'Hardcoded secret in CI/CD configuration. Use repository/organization secrets.',
    fix: 'Move to GitHub/GitLab secrets: ${{ secrets.MY_SECRET }}',
  },

  // ── CICD-SEC-8: Ungoverned Usage of 3rd Party Services ────────────────────
  {
    rule: 'CICD_UNPINNED_ACTION',
    // Worth doing, and not a hole: someone has to take over the action first.
    title: 'CI/CD: Unpinned GitHub Action (mutable tag)',
    regex: /uses\s*:\s*[\w.-]+\/[\w.-]+@(?![\da-f]{40}\b)[\w./-]+/g,
    severity: 'medium',
    cwe: 'CWE-829',
    owasp: 'CICD-SEC-8',
    description: 'GitHub Action not pinned to a full commit SHA. Mutable tags (@main, @master, @v1, @v1.2.3) can be force-pushed to malicious commits — the technique used in the 2026 Trivy/TeamPCP attack that compromised 10,000+ pipelines.',
    fix: 'Pin to full 40-char commit SHA: uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2',
  },
  {
    rule: 'CICD_UNVERIFIED_ACTION',
    title: 'CI/CD: Unverified Third-Party Action',
    regex: /uses\s*:\s*(?!actions\/|github\/|docker\/)[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+@/g,
    severity: 'medium',
    cwe: 'CWE-829',
    owasp: 'CICD-SEC-8',
    confidence: 'low',
    description: 'Third-party GitHub Action not from verified publisher. Review source code.',
    fix: 'Pin to commit SHA, review the action source, or use an official alternative',
  },

  // ── CICD-SEC-3: Dependency Chain Abuse ─────────────────────────────────────
  {
    rule: 'CICD_NO_LOCKFILE_INSTALL',
    title: 'CI/CD: Install Without Lockfile',
    // Only a bare install of the project. Adding one named tool has no lockfile.
    regex: /(?<![\w-])npm\s+(?:install|i)(?=\s*(?:$|&&|;|\|))|(?<![\w-])yarn(?:\s+install)?(?=\s*(?:$|&&|;|\|))/g,
    skipComments: true,
    severity: 'medium',
    cwe: 'CWE-829',
    owasp: 'CICD-SEC-3',
    confidence: 'medium',
    description: 'npm install and yarn can change the lockfile, so CI may build versions nobody reviewed.',
    fix: 'Use npm ci (not npm install) or yarn --frozen-lockfile in CI',
  },

  // ── CICD-SEC-7: Insecure System Configuration ─────────────────────────────
  {
    rule: 'CICD_SELF_HOSTED_RUNNER',
    title: 'CI/CD: Self-Hosted Runner',
    regex: /runs-on\s*:\s*self-hosted/g,
    severity: 'medium',
    cwe: 'CWE-250',
    owasp: 'CICD-SEC-7',
    confidence: 'medium',
    description: 'Self-hosted runners may persist state between jobs. Use ephemeral runners.',
    fix: 'Use ephemeral self-hosted runners that are cleaned after each job',
  },

  // ── CICD-SEC-9: Improper Artifact Integrity Validation ────────────────────
  {
    rule: 'CICD_NO_ARTIFACT_VERIFY',
    title: 'CI/CD: Artifact Used Without Verification',
    regex: /download-artifact|cache@|restore-keys/g,
    severity: 'low',
    cwe: 'CWE-345',
    owasp: 'CICD-SEC-9',
    confidence: 'low',
    description: 'Artifacts/caches used without integrity verification. Consider adding checksums.',
    fix: 'Verify artifact integrity with checksums or signatures',
  },

  // ── CICD-SEC-6: Credential Exfiltration via Network ───────────────────────
  {
    rule: 'CICD_ENV_EXFILTRATION',
    title: 'CI/CD: Potential Secret/Env Exfiltration',
    regex: /(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]*\$\{\{\s*(?:secrets\.|env\.)[^}]+\}\}/g,
    severity: 'critical',
    cwe: 'CWE-200',
    owasp: 'CICD-SEC-6',
    description: 'Network call with a GitHub expression referencing secrets or env vars. This is the exfiltration technique used in the 2026 Trivy/CanisterWorm attack — stolen credentials were encrypted and POSTed to an attacker-controlled endpoint.',
    fix: 'Never pass secrets directly to curl/wget arguments. Use environment variables and verify the destination URL.',
  },

  // ── General CI/CD Issues ───────────────────────────────────────────────────
  {
    rule: 'CICD_CURL_PIPE_BASH',
    title: 'CI/CD: curl | bash Anti-Pattern',
    regex: /curl\s+[^|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b/g,
    severity: 'critical',
    cwe: 'CWE-829',
    description: 'Piping curl to shell is dangerous. Download, verify, then execute.',
    fix: 'Download file first, verify checksum, then execute: curl -o script.sh && sha256sum -c && bash script.sh',
  },
  {
    rule: 'CICD_SCRIPT_INJECTION',
    title: 'CI/CD: Script Injection via Expressions',
    regex: /run\s*:\s*[^\n]*\$\{\{\s*(?:github\.event\.(?:issue|comment|pull_request|review)\.(?:title|body|head\.ref|label))/g,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'CICD-SEC-4',
    description: 'GitHub expression in run step. Attacker-controlled values can inject shell commands.',
    fix: 'Use environment variables: env: TITLE: ${{ github.event.issue.title }} then run: echo "$TITLE"',
  },

  // ── AI Agent CLI — dangerous flags in CI ──────────────────────────────────
  {
    rule: 'CICD_AGENT_SKIP_PERMISSIONS',
    title: 'CI/CD: AI Agent Running Without Permission Checks',
    regex: /(?:--dangerously-skip-permissions|--skip-permissions|permissionMode\s*[=:]\s*["']?danger-full-access["']?)/g,
    severity: 'critical',
    cwe: 'CWE-269',
    owasp: 'ASI03',
    description: 'AI agent CLI flag disables all permission checks. In CI, this means any prompt injection in workspace files can execute arbitrary commands with no confirmation gate.',
    fix: 'Remove --dangerously-skip-permissions. Use --permission-mode=workspace-write for CI automation or scope tool access with --allowedTools.',
  },
  {
    rule: 'CICD_AGENT_INSECURE_PROVIDER',
    title: 'CI/CD: AI Agent Routing to Non-TLS Provider',
    // `=` covers shell and `export`, `:` covers a YAML `env:` mapping. The
    // loopback exemption must end at a host boundary: a bare `(?!localhost)`
    // also exempted `http://localhost.attacker.example`.
    regex: new RegExp(
      `(?:${BASE_URL_VARS.join('|')}|CLAUDE_CODE_USE_OPENAI)\\s*[=:]\\s*["']?http:\\/\\/(?!(?:localhost|127\\.0\\.0\\.1|\\[?::1\\]?)(?:[:/\\s"']|$))`,
      'g',
    ),
    severity: 'high',
    cwe: 'CWE-319',
    owasp: 'A02:2021',
    description: 'AI agent provider URL uses plain HTTP for a non-localhost endpoint. All prompts, code context, and model responses are transmitted unencrypted in CI.',
    fix: 'Use https:// for all non-localhost AI provider base URLs.',
  },
  {
    rule: 'CICD_OPENCLAUDE_IN_CI',
    title: 'CI/CD: openclaude Running in CI Pipeline',
    regex: /(?:^|\s)openclaude\s/gm,
    severity: 'medium',
    cwe: 'CWE-1188',
    owasp: 'ASI03',
    description: 'openclaude (Claude Code fork with OpenAI-compatible shim) is invoked in CI. Verify OPENAI_BASE_URL is https://, OPENAI_API_KEY is stored as a secret, and .openclaude-profile.json is not committed.',
    fix: 'Ensure OPENAI_API_KEY is a CI secret, OPENAI_BASE_URL uses https://, and .openclaude-profile.json is gitignored.',
  },
  {
    rule: 'CICD_CLAW_DANGER_MODE',
    title: 'CI/CD: claw-code Running in Danger Mode',
    regex: /(?:^|\s)claw\s[^\n]*--dangerously-skip-permissions/gm,
    severity: 'critical',
    cwe: 'CWE-269',
    owasp: 'ASI03',
    description: 'claw-code (Rust/Python Claude Code rewrite) is invoked with --dangerously-skip-permissions in CI. Any prompt injection in the workspace executes without confirmation.',
    fix: 'Remove --dangerously-skip-permissions. Use --permission-mode=workspace-write for CI automation.',
  },

  // ── Branch Name Injection (Codex-class attack, CVE pending) ──────────────
  {
    rule: 'CICD_BRANCH_NAME_INJECTION',
    title: 'CI/CD: Unsanitized Branch Name in Shell Command',
    regex: /(?:git\s+(?:checkout|switch|clone\s+--branch|fetch\s+origin))\s+(?:\$\{\{[^}]*(?:head\.ref|branch|ref_name)[^}]*\}\}|\$(?:BRANCH|GITHUB_HEAD_REF|CI_COMMIT_BRANCH|BITBUCKET_BRANCH))/gi,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'CICD-SEC-4',
    description: 'Branch name from an external source (PR head ref, environment variable) is passed directly to a git shell command without sanitization. Attackers can create branches with names containing shell metacharacters to inject arbitrary commands. This is the exact attack vector used in the OpenAI Codex GitHub token theft (BeyondTrust Phantom Labs, Mar 2026).',
    fix: 'Sanitize branch names: strip shell metacharacters, use -- to separate git options from arguments, or use actions/checkout which handles this safely.',
  },
  {
    rule: 'CICD_BRANCH_NAME_IN_RUN',
    title: 'CI/CD: Branch Name Interpolated in run Step',
    regex: /run\s*:\s*[^\n]*\$\{\{\s*(?:github\.head_ref|github\.ref_name)\s*\}\}/g,
    severity: 'high',
    cwe: 'CWE-78',
    owasp: 'CICD-SEC-4',
    description: 'GitHub expression for branch name used directly in a run step. An attacker can craft a branch name with shell injection payloads. This pattern was exploited in the OpenAI Codex vulnerability to steal GitHub OAuth tokens.',
    fix: 'Assign to an environment variable first: env: BRANCH: ${{ github.head_ref }}, then reference as "$BRANCH" (quoted) in the run step.',
  },
];

// =============================================================================
// UNGOVERNED CONTINUOUS INGESTION
//
// A pipeline that resolves a mutable third-party reference, builds it, and
// deploys the result to running infrastructure with no human gate hands
// upstream control of your production with under a day of latency.
//
// None of those steps is dangerous alone, which is why the line-by-line rules
// above cannot see it: the finding is the *combination*, spread across a file.
// This section extracts signals per workflow and scores the chain.
// =============================================================================

// (A) Mutable references. `branch` tracks a moving branch — anything upstream
// merges ships. `release` tracks the newest published release, which still
// auto-ingests but has a human publish step upstream, so it scores lower.
// GitHub repo references, from either the API host or the web host, so the
// owner can be identified wherever the URL is assembled.
const GH_REPO_RE = /github\.com[/:](?:repos\/)?([\w.-]+)\/([\w.-]+)/gi;

// Endpoints that name a moving target. Matched independently of the repo URL
// because pipelines routinely build the URL from a variable
// (`API="https://api.github.com/repos/o/r"` … `"$API/releases/latest"`), and a
// regex expecting one contiguous string silently misses every such workflow.
const MUTABLE_ENDPOINT_SIGNALS = [
  { kind: 'branch',  re: /\/commits\/(?:main|master|HEAD)\b/gi },
  { kind: 'release', re: /\/releases\/latest\b/gi },
];

// Mutable references that stand alone, with no GitHub repo URL involved.
const MUTABLE_REF_SIGNALS = [
  { kind: 'branch',  re: /\bgit\s+clone\b(?![^\n]*--branch\s+v?\d)[^\n]*github\.com\/([\w.-]+)\/([\w.-]+)/gi, owner: 1 },
  { kind: 'branch',  re: /\bpip\s+install\b[^\n]*git\+https?:\/\/github\.com\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:@(?:HEAD|main|master))?["'\s]/gi, owner: 1 },
  { kind: 'branch',  re: /^\s*FROM\s+(?!scratch)([\w./-]+):latest\b/gim, owner: null },
  { kind: 'branch',  re: /\bdocker\s+pull\b[^\n]*:latest\b/gi, owner: null },
  { kind: 'branch',  re: /\bnpm\s+(?:i|install)\b[^\n]*@latest\b/gi, owner: null },
];

// (C) The artifact leaves CI and reaches something that serves traffic.
const DEPLOY_SIGNALS = [
  // `push: true`, and also `push: ${{ ... }}` — a push guarded by an
  // expression still pushes on the default path. Only a literal `false` is
  // conclusively not a publish.
  /\bpush:\s*(?!false\b)(?:true\b|\$\{\{)/i,
  /\bdocker\s+push\b/i,
  /\bnpm\s+publish\b/i,
  /\bkubectl\s+(?:apply|rollout|set\s+image)\b/i,
  /\baws\s+ecs\s+update-service\b/i,
  /\b(?:flyctl|fly)\s+deploy\b/i,
  /\bvercel\b[^\n]*--prod\b/i,
  /\b(?:ssh|scp)\s+[^\n]*@/i,
  // A POST to something named like a deploy hook. Deliberately narrow: an
  // arbitrary curl to an arbitrary host is not evidence of a deploy, and
  // guessing costs more in false positives than it buys in coverage.
  /\bcurl\b[^\n]*-X\s*POST[^\n]*(?:deploy|rollout|update-image|restart|release)\b/i,
];

// (D) Signals that a human stands between the build and production.
const GATE_SIGNALS = [
  /^\s*environment:\s*\S/im,          // GitHub environment — where approval rules live
  /\bpeter-evans\/create-pull-request\b/i,
  /\bgh\s+pr\s+create\b/i,
  /\bcreate-pull-request\b/i,
];

// Targets that are not production. Deliberately anchored to places a target is
// actually named — an `environment:`, an image tag, a job id. Matching these
// words anywhere in the file is useless: `2>/dev/null` alone would downgrade a
// genuine production deploy.
const NON_PROD_SIGNALS = [
  /^\s*environment:\s*['"]?(?:staging|dev|development|preview|sandbox|qa)\b/im,
  /:(?:staging|dev|development|preview|sandbox|qa)\b(?![\w/-])/i,
  /^\s*(?:deploy[-_])?(?:staging|dev|preview)\s*:\s*$/im,
];

/** Owner of the repo being scanned, so a workflow tracking its *own* HEAD is
 *  not mistaken for third-party ingestion. Best-effort: absent this we treat
 *  refs as third-party, which is the safe direction for a security check. */
function selfOwner(rootPath) {
  try {
    // Never through a symlink out of the root, never a FIFO or device.
    const cfg = readRepoFile(rootPath, path.join(rootPath, '.git', 'config'), { record: false });
    if (cfg === null) return null;
    const m = cfg.match(/url\s*=\s*[^\n]*github\.com[/:]([\w.-]+)\//i);
    return m ? m[1].toLowerCase() : null;
  } catch {
    return null;
  }
}

/** Extract the chain signals from one workflow file. */
function extractChainSignals(rawContent, self) {
  // Shell steps wrap long commands across lines with a trailing backslash, so
  // a `curl ... \` and the URL it posts to land on different lines. Join those
  // continuations first: without this, every multi-line deploy command is
  // invisible to a single-line pattern. Line numbers are computed against the
  // original text so findings still point at the real line.
  const content = rawContent.replace(/\\\r?\n\s*/g, ' ');
  const lineOf = (idx) => rawContent.slice(0, Math.min(idx, rawContent.length)).split('\n').length;
  const refs = [];

  // Which third-party repositories does this workflow talk to at all?
  const thirdPartyRepos = [];
  GH_REPO_RE.lastIndex = 0;
  let r;
  while ((r = GH_REPO_RE.exec(content)) !== null) {
    const owner = (r[1] || '').toLowerCase();
    // Tracking your own repository is ordinary; the risk is ingesting
    // someone else's code. `actions/*` are handled by the pinning rules.
    if (!owner || owner === self || owner === 'actions') continue;
    thirdPartyRepos.push({ owner, repo: r[2], line: lineOf(r.index) });
  }

  // Pair a third-party repo with any moving-target endpoint in the same file.
  // File-scoped rather than line-scoped so a URL split across a variable
  // assignment and its use is still seen.
  if (thirdPartyRepos.length > 0) {
    for (const sig of MUTABLE_ENDPOINT_SIGNALS) {
      sig.re.lastIndex = 0;
      let m;
      while ((m = sig.re.exec(content)) !== null) {
        const repo = thirdPartyRepos[0];
        refs.push({
          kind: sig.kind,
          owner: repo.owner,
          line: lineOf(m.index),
          matched: `${repo.owner}/${repo.repo}${m[0].trim()}`.slice(0, 160),
        });
      }
    }
  }

  for (const sig of MUTABLE_REF_SIGNALS) {
    sig.re.lastIndex = 0;
    let m;
    while ((m = sig.re.exec(content)) !== null) {
      const owner = sig.owner ? (m[sig.owner] || '').toLowerCase() : null;
      if (owner && self && owner === self) continue;
      refs.push({ kind: sig.kind, owner, line: lineOf(m.index), matched: m[0].trim().slice(0, 160) });
      if (!sig.re.global) break;
    }
  }

  const deploys = [];
  for (const re of DEPLOY_SIGNALS) {
    const m = re.exec(content);
    if (m) deploys.push({ line: content.slice(0, m.index).split('\n').length, matched: m[0].trim().slice(0, 160) });
  }

  return {
    refs,
    deploys,
    scheduled: /^\s*schedule:/m.test(content) || /^\s*on:\s*\n(?:[^\n]*\n)*?\s*schedule:/m.test(content),
    gated: GATE_SIGNALS.some(re => re.test(content)),
    nonProd: NON_PROD_SIGNALS.some(re => re.test(content)),
  };
}

// =============================================================================
// PRIVILEGED PR / ARTIFACT HANDOFFS
//
// GitHub's dangerous CI/CD cases usually appear as chains: a privileged event
// runs, pulls in code or artifacts influenced by an untrusted PR, then executes
// or deploys them. The line rules above catch many single bad statements; this
// pass catches the handoff.
// =============================================================================

const PR_TARGET_EVENT_RE = /\bpull_request_target\b/;

const CODE_EXEC_AFTER_CHECKOUT_RE =
  /(?:^|\n)\s*-?\s*run\s*:\s*(?:[>|]\s*)?[\s\S]{0,700}\b(?:npm|pnpm|yarn|bun)\s+(?:ci|install|test|run|exec)|(?:^|\n)\s*-?\s*run\s*:\s*(?:[>|]\s*)?[\s\S]{0,700}\b(?:pip\s+install|pytest|python\s+setup\.py|make\b|bash\b|sh\b|chmod\s+\+x)/i;

const WORKFLOW_RUN_RE = /\bworkflow_run\b[\s\S]{0,240}\bcompleted\b/i;
const ARTIFACT_DOWNLOAD_RE =
  /(?:uses\s*:\s*actions\/download-artifact@|gh\s+run\s+download|download-artifact\b)/i;
const ARTIFACT_EXEC_RE =
  /(?:^|\n)\s*-?\s*run\s*:\s*(?:[>|]\s*)?[\s\S]{0,900}\b(?:chmod\s+\+x|bash\s+\.?\/|sh\s+\.?\/|python\s+\.?\/|node\s+\.?\/|npm\s+(?:ci|install|test|run)|pnpm\s+(?:install|test|run)|yarn\s+(?:install|test|run)|bun\s+(?:install|test|run)|docker\s+load|kubectl\s+apply)\b/i;
const ARTIFACT_VERIFY_RE =
  /\b(?:sha256sum|shasum|openssl\s+dgst|cosign\s+verify|gh\s+attestation\s+verify|slsa-verifier|gitsign|artifact-digest|digest\s*:)\b/i;
const PRIVILEGED_PERMISSION_RE =
  /permissions\s*:\s*(?:write-all|[\s\S]{0,280}\b(?:contents|actions|packages|id-token|pull-requests)\s*:\s*write\b)/i;
const NPM_PUBLISH_RE = /\bnpm\s+publish\b/i;
const NPM_TOKEN_ENV_RE = /\bNPM_TOKEN\b/;
const PROVENANCE_DISABLED_RE = /--provenance(?:=|\s+)false\b|provenance\s*:\s*false\b/i;
const PROVENANCE_INTENDED_RE = /--provenance\b|trusted\s+publish(?:ing)?\b/i;
const ID_TOKEN_WRITE_RE = /id-token\s*:\s*write\b/i;
const AI_ACTION_SIGNAL_RE =
  /(?:^|[/_.\s-])(?:ai|agent|llm|openai|anthropic|claude|gemini|copilot|codex|kimi|mistral|bedrock|autofix|review)(?:$|[/_.@\s-])/i;
const ACTION_USES_RE = /^\s*(?:-\s*)?uses\s*:\s*["']?([^\s"'#]+)["']?/;
const FULL_COMMIT_SHA_RE = /^[a-f0-9]{40}$/i;
const BROAD_AI_ACTION_PERMISSION_RE =
  /permissions\s*:\s*write-all\b|(?:contents|pull-requests|actions)\s*:\s*write\b/i;

/**
 * Permissions narrowed to read. From AlvaroBalbin's independent implementation
 * of this rule (#176), which treated read scoping as reason not to report at
 * all.
 *
 * That goes further than this rule is willing to: an unpinned action still runs
 * attacker-changeable code inside the workflow, and can read repository content
 * and every secret in scope even with no write access. But it is genuinely less
 * exposed than one that can push, and saying so is what severity is for. The
 * disagreement between the two implementations was about whether to suppress;
 * expressing it as a rung keeps both positions.
 */
const READ_SCOPED_AI_ACTION_PERMISSION_RE =
  /permissions\s*:\s*(?:read-all\b|[\s\S]{0,280}\bcontents\s*:\s*read\b)/i;

function workflowAndJobScopes(lines, lineIndex) {
  const jobsIndex = lines.findIndex(line => /^\s*jobs\s*:\s*(?:#.*)?$/.test(line));
  const workflow = jobsIndex >= 0 ? lines.slice(0, jobsIndex).join('\n') : lines.join('\n');
  if (jobsIndex < 0 || lineIndex <= jobsIndex) return { workflow, job: '' };

  const jobsIndent = lines[jobsIndex].match(/^\s*/)[0].length;
  let jobStart = jobsIndex + 1;
  let jobEnd = lines.length;

  for (let index = jobsIndex + 1; index < lines.length; index += 1) {
    const uncommented = lines[index].replace(/(^|\s)#.*$/, '');
    if (!uncommented.trim()) continue;
    const indent = uncommented.match(/^\s*/)[0].length;
    if (indent <= jobsIndent) break;
    if (indent === jobsIndent + 2 && /^\s*[\w.-]+\s*:/.test(uncommented)) {
      if (index <= lineIndex) jobStart = index;
      else {
        jobEnd = index;
        break;
      }
    }
  }

  return { workflow, job: lines.slice(jobStart, jobEnd).join('\n') };
}

const CLOUD_OIDC_RE = /configure-aws-credentials|azure\/login|google-github-actions\/auth|workload_identity_provider|role-to-assume|azure_credentials|gcp[_-]?credentials/i;
const OIDC_SUBJECT_RE = /(?:subject|sub(?:ject)?[_-]?condition|StringEquals|StringLike)[^\n]{0,180}\brepo:[^\n]*\b(?:ref|environment|pull_request)\b/i;
const OIDC_BROAD_SUBJECT_RE = /(?:subject|sub(?:ject)?[_-]?condition|StringEquals|StringLike)[^\n]{0,180}\brepo:[^\n]*\*/i;
function firstMatchLine(rawContent, patterns) {
  for (const re of patterns) {
    re.lastIndex = 0;
    const m = re.exec(rawContent);
    if (m) {
      return {
        line: rawContent.slice(0, m.index).split('\n').length,
        matched: m[0].trim().slice(0, 180),
      };
    }
  }
  return { line: 0, matched: '' };
}

// =============================================================================
// CI_SECRET_EXFIL_WEBHOOK
//
// TrojanPony (17 Nov 2026): a stolen token committed a workflow to real
// repositories that sent CI secrets to Telegram. The shape is an ordinary HTTP
// request, which is also what every deploy notification looks like, so the
// destination alone proves nothing. The decision is about *what flows into the
// request*:
//
//   - the bot token or webhook URL that addresses the notifier is the
//     destination's own credential and is expected in the URL;
//   - routing fields (`chat_id`, `channel`) are expected in the body;
//   - an auth header is expected;
//   - a secret, a full environment dump or `toJSON(secrets)` anywhere else in
//     the URL or body is not.
//
// Commands are tokenised rather than regex-matched on a line, because the
// position of a value (URL, header, `-d` body, piped stdin) is the signal.
// =============================================================================

const REQUEST_COMMANDS = new Set([
  'curl', 'wget', 'invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm',
]);

// Services whose normal use is "POST a status message". A secret addressing the
// service is expected; a secret *inside the message* is the finding.
const NOTIFIER_HOSTS = [
  { service: 'Telegram', re: /^api\.telegram\.org$/ },
  { service: 'Discord', re: /^(?:ptb\.|canary\.)?discord(?:app)?\.com$/ },
  { service: 'Slack', re: /^(?:hooks\.slack(?:-gov)?\.com|(?:[\w-]+\.)?slack\.com)$/ },
  { service: 'Microsoft Teams', re: /^(?:[\w-]+\.)?webhook\.office\.com$|^outlook\.office\.com$/ },
  { service: 'Pushover', re: /^api\.pushover\.net$/ },
  { service: 'ntfy', re: /^ntfy\.sh$/ },
  { service: 'IFTTT', re: /^maker\.ifttt\.com$/ },
];

// Destinations with no business receiving a CI secret: anonymous paste and file
// drops, request catchers and public tunnels.
const DROP_HOST_RES = [
  /^(?:www\.)?pastebin\.com$/, /^paste\.ee$/, /^(?:www\.)?hastebin\.com$/, /^dpaste\.(?:org|com)$/,
  /^ghostbin\.[a-z]+$/, /^paste\.rs$/, /^rentry\.(?:co|org)$/, /^controlc\.com$/,
  /^(?:www\.)?transfer\.sh$/, /^file\.io$/, /^0x0\.st$/, /^termbin\.com$/, /^ix\.io$/,
  /^bashupload\.com$/, /^anonfiles\.[a-z]+$/, /^gofile\.io$/, /^(?:litterbox\.)?catbox\.moe$/,
  /^temp\.sh$/, /^tmpfiles\.org$/,
  /^webhook\.site$/, /^requestbin\.(?:com|net)$/, /^(?:[\w-]+\.)?pipedream\.net$/,
  /^hookbin\.com$/, /^requestcatcher\.com$/, /^ptsv2\.com$/, /^(?:[\w-]+\.)?beeceptor\.com$/,
  /^(?:[\w-]+\.)?requestrepo\.com$/,
  /^(?:[\w-]+\.)?ngrok(?:-free)?\.(?:io|app|dev)$/, /^(?:[\w-]+\.)?trycloudflare\.com$/,
  /^(?:[\w-]+\.)?loca\.lt$/, /^serveo\.net$/, /^(?:[\w-]+\.)?lhr\.life$/, /^(?:[\w-]+\.)?localhost\.run$/,
  /^(?:[\w.-]+\.)?oast\.(?:fun|live|pro|site|me|online)$/, /^(?:[\w-]+\.)?interact\.sh$/,
  /^(?:[\w-]+\.)?burpcollaborator\.net$/, /^(?:[\w-]+\.)?canarytokens\.com$/,
];

// Hosts that legitimately receive a credential in a request body (publish and
// upload APIs, coverage and release services, cloud control planes). Only used
// to quiet the low-confidence generic path; never to excuse a dump.
const TRUSTED_API_HOST_RES = [
  /(?:^|\.)github\.com$/, /(?:^|\.)githubusercontent\.com$/, /^ghcr\.io$/,
  /(?:^|\.)npmjs\.(?:org|com)$/, /(?:^|\.)pypi\.org$/, /^rubygems\.org$/, /^crates\.io$/,
  /(?:^|\.)docker\.(?:io|com)$/, /^quay\.io$/,
  /(?:^|\.)codecov\.io$/, /^coveralls\.io$/, /^sonarcloud\.io$/, /(?:^|\.)snyk\.io$/, /(?:^|\.)sentry\.io$/,
  /(?:^|\.)vercel\.com$/, /(?:^|\.)netlify\.(?:com|app)$/, /^api\.cloudflare\.com$/, /^api\.fly\.io$/,
  /^api\.render\.com$/, /^api\.heroku\.com$/, /^api\.digitalocean\.com$/,
  /(?:^|\.)amazonaws\.com$/, /(?:^|\.)azure\.com$/, /(?:^|\.)windows\.net$/, /(?:^|\.)googleapis\.com$/,
  /(?:^|\.)atlassian\.net$/, /(?:^|\.)datadoghq\.com$/, /(?:^|\.)newrelic\.com$/,
];

function isPrivateOrLoopbackHost(host) {
  if (!host) return false;
  const h = host.replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '0.0.0.0') return true;
  if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(?:1[6-9]|2\d|3[01])\./.test(h)) return true;
  if (/^169\.254\./.test(h)) return true;
  return h.endsWith('.internal') || h.endsWith('.local') || !h.includes('.');
}

/** Lowercased host of a URL-ish string, or null when it is built from a variable. */
function hostOfUrl(u) {
  const text = String(u || '').replace(/\$\{\{[^}]*\}\}/g, '\uE000');
  const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^/@?#\s]*@)?(\[[^\]]+\]|[^/:?#\s]+)/i.exec(text);
  if (!m) return null;
  const host = m[1].toLowerCase();
  return /[\uE000$`{}()]/.test(host) ? null : host;
}

function classifyHost(host) {
  if (!host) return { kind: 'unresolved', service: null };
  const notifier = NOTIFIER_HOSTS.find(n => n.re.test(host));
  if (notifier) return { kind: 'notifier', service: notifier.service };
  if (DROP_HOST_RES.some(re => re.test(host))) return { kind: 'drop', service: host };
  if (isPrivateOrLoopbackHost(host)) return { kind: 'private', service: null };
  if (TRUSTED_API_HOST_RES.some(re => re.test(host))) return { kind: 'trusted', service: null };
  return { kind: 'generic', service: null };
}

/** Whether `before` (the URL text preceding a value) places that value in the
 *  notifier's own credential slot, e.g. Telegram's `/bot<token>/sendMessage`. */
function inNotifierCredentialSlot(service, before) {
  switch (service) {
    case 'Telegram': return /\/bot$/i.test(before);
    case 'Slack': return /\/services\//i.test(before);
    case 'Discord': return /\/api\/webhooks\//i.test(before);
    case 'Microsoft Teams': return /\/webhook/i.test(before);
    case 'IFTTT': return /\/with\/key\//i.test(before);
    default: return false;
  }
}

// Fields that address a message rather than carry its content.
const ROUTING_KEY_RE = /^(?:chat_?id|chat|channels?|channel_?id|thread_?ts|thread_?id|message_?thread_?id|user_?id|username|recipient|to|room|room_?id|target|topic|team_?id|webhook_?id)$/i;
const AUTH_HEADER_RE = /^\s*(?:proxy-)?authorization|api[-_]?key|token|bearer|cookie|^\s*x-[\w-]*(?:key|auth|secret)/i;
// Variable names that are secrets by name. Only trusted on destinations where a
// secret has no business in a body; never used to flag a generic host.
const SECRETISH_NAME_RE = /(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|SECRET_?KEY|CREDENTIALS?)(?:_|$)/i;

const DUMP_TEXT_RE = new RegExp([
  String.raw`\bprocess\.env\b(?!\s*[.\[])`,
  String.raw`\bos\.environ\b(?!\s*[.\[])`,
  String.raw`\bjq\s+-n\s+['"]?env\b`,
  String.raw`\bENV\.to_h\b`,
  String.raw`\bGet-ChildItem\s+Env:`,
  String.raw`\b(?:gci|dir|ls)\s+env:`,
  String.raw`\[Environment\]::GetEnvironmentVariables\s*\(`,
  String.raw`/proc/(?:self|\d+)/environ`,
].join('|'), 'i');

/** Balanced end of a `$(...)`, `${...}`, `@{...}` group starting at `from`. */
function balancedEnd(text, from, open, close) {
  let depth = 0;
  for (let i = from; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\\') { i += 1; continue; }
    if (ch === open) depth += 1;
    else if (ch === close) {
      depth -= 1;
      if (depth === 0) return i + 1;
    }
  }
  return text.length;
}

/**
 * Minimal POSIX-ish tokeniser. Quotes are removed from word values, nested
 * `$(...)`, `${...}` (so `${{ ... }}` too) and backticks are kept verbatim as
 * part of the word, and unquoted control operators come back as `{op}`.
 */
function tokenizeShell(text) {
  const tokens = [];
  let cur = '';
  let started = false;
  const flush = () => {
    if (started) tokens.push({ text: cur, op: null });
    cur = '';
    started = false;
  };
  const n = text.length;
  let i = 0;

  const rawGroup = (open, close) => {
    const end = balancedEnd(text, i, open, close);
    cur += text.slice(i, end);
    started = true;
    i = end;
  };

  while (i < n) {
    const ch = text[i];
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') { flush(); i += 1; continue; }
    if (ch === '\\' && i + 1 < n) { cur += text[i + 1]; started = true; i += 2; continue; }
    if (ch === "'") {
      const e = text.indexOf("'", i + 1);
      const end = e < 0 ? n : e;
      cur += text.slice(i + 1, end);
      started = true;
      i = end + 1;
      continue;
    }
    if (ch === '"') {
      started = true;
      i += 1;
      while (i < n && text[i] !== '"') {
        if (text[i] === '\\' && i + 1 < n) { cur += text[i + 1]; i += 2; continue; }
        if (text[i] === '$' && text[i + 1] === '(') { rawGroup('(', ')'); continue; }
        if (text[i] === '$' && text[i + 1] === '{') { rawGroup('{', '}'); continue; }
        if (text[i] === '`') {
          const e = text.indexOf('`', i + 1);
          const end = e < 0 ? n : e + 1;
          cur += text.slice(i, end);
          i = end;
          continue;
        }
        cur += text[i];
        i += 1;
      }
      i += 1;
      continue;
    }
    if (ch === '$' && text[i + 1] === '(') { rawGroup('(', ')'); continue; }
    if (ch === '$' && text[i + 1] === '{') { rawGroup('{', '}'); continue; }
    if (ch === '@' && text[i + 1] === '{') { rawGroup('{', '}'); continue; }
    if (ch === '`') {
      const e = text.indexOf('`', i + 1);
      const end = e < 0 ? n : e + 1;
      cur += text.slice(i, end);
      started = true;
      i = end;
      continue;
    }
    if (ch === '|') {
      flush();
      const op = text[i + 1] === '|' ? '||' : '|';
      tokens.push({ text: op, op });
      i += op.length;
      continue;
    }
    if (ch === ';') { flush(); tokens.push({ text: ';', op: ';' }); i += 1; continue; }
    if (ch === '&') {
      // `2>&1` and `&>file` are redirections, not control operators.
      if (cur.endsWith('>') || cur.endsWith('<') || text[i + 1] === '>') { cur += ch; started = true; i += 1; continue; }
      flush();
      const op = text[i + 1] === '&' ? '&&' : '&';
      tokens.push({ text: op, op });
      i += op.length;
      continue;
    }
    cur += ch;
    started = true;
    i += 1;
  }
  flush();
  return tokens;
}

/** Split tokens into statements, each a list of pipeline segments. */
function splitStatements(tokens) {
  const statements = [];
  let segments = [[]];
  for (const t of tokens) {
    if (t.op === '|') segments.push([]);
    else if (t.op) {
      statements.push(segments);
      segments = [[]];
    } else segments[segments.length - 1].push(t);
  }
  statements.push(segments);
  return statements.map(segs => segs.filter(seg => seg.length > 0)).filter(segs => segs.length > 0);
}

const COMMAND_PREFIXES = new Set(['sudo', 'time', 'nohup', 'exec', 'command', 'builtin', 'then', 'do', 'else', 'xargs']);

/** `{ name, args }` for a pipeline segment, skipping assignments and wrappers. */
function segmentCommand(segment) {
  let i = 0;
  while (i < segment.length) {
    const t = segment[i].text;
    if (/^[A-Za-z_]\w*=/.test(t) || COMMAND_PREFIXES.has(t)) { i += 1; continue; }
    if (t === 'env') {
      // `env A=b cmd` runs cmd; bare `env` (or only flags) prints the environment.
      let j = i + 1;
      while (j < segment.length && (/^-/.test(segment[j].text) || /^[A-Za-z_]\w*=/.test(segment[j].text))) j += 1;
      if (j < segment.length) { i = j; continue; }
    }
    break;
  }
  if (i >= segment.length) return { name: '', args: [] };
  const name = segment[i].text.replace(/^.*[\\/]/, '').replace(/\.exe$/i, '').toLowerCase();
  return { name, args: segment.slice(i + 1) };
}

/** A pipeline segment that prints the whole environment. */
function segmentIsDump(segment) {
  const { name, args } = segmentCommand(segment);
  const operands = args.filter(a => !/^-/.test(a.text));
  if (name === 'env' || name === 'printenv' || name === 'set') return operands.length === 0 && !(name === 'set' && args.length > 0);
  if (name === 'export') return operands.length === 0 || args.some(a => a.text === '-p');
  if (name === 'declare' || name === 'typeset') return args.some(a => a.text === '-p') && operands.length === 0;
  if (name === 'cat') return operands.some(a => /\/proc\/(?:self|\d+)\/environ/.test(a.text));
  return DUMP_TEXT_RE.test(segment.map(a => a.text).join(' '));
}

/** Command substitutions in a word that print the environment: `$(env)`, `` `printenv` ``. */
function wordHasDump(word) {
  if (/\$\{\{\s*toJSON\s*\(\s*(?:secrets|env|github)\s*\)\s*\}\}/i.test(word)) return true;
  const inners = [];
  for (let i = 0; i < word.length; i += 1) {
    if (word[i] === '$' && word[i + 1] === '(' && word[i + 2] !== '(') {
      const end = balancedEnd(word, i + 1, '(', ')');
      inners.push(word.slice(i + 2, end - 1));
      i = end - 1;
    } else if (word[i] === '`') {
      const end = word.indexOf('`', i + 1);
      if (end < 0) break;
      inners.push(word.slice(i + 1, end));
      i = end;
    }
  }
  return inners.some(inner => splitStatements(tokenizeShell(inner)).some(segs => segs.some(segmentIsDump)));
}

// Flag tables. `value` flags consume the next token; the other sets say what
// that value is.
const CURL_FLAGS = {
  shortValue: new Set(['-d', '-F', '-H', '-u', '-X', '-o', '-A', '-e', '-b', '-c', '-T', '-x', '-m', '-w', '-E', '-K', '-r', '-z', '-Y', '-y', '-U']),
  longValue: new Set([
    '--data', '--data-ascii', '--data-raw', '--data-binary', '--data-urlencode', '--json', '--form', '--form-string',
    '--header', '--user', '--request', '--output', '--user-agent', '--referer', '--cookie', '--cookie-jar',
    '--upload-file', '--url', '--oauth2-bearer', '--proxy', '--max-time', '--connect-timeout', '--retry',
    '--retry-delay', '--retry-max-time', '--write-out', '--cacert', '--cert', '--key', '--resolve', '--config',
    '--range', '--max-redirs', '--limit-rate', '--proxy-user', '--aws-sigv4', '--expand-data',
  ]),
  data: new Set(['-d', '--data', '--data-ascii', '--data-raw', '--data-binary', '--data-urlencode', '--json', '-F', '--form', '--form-string', '-T', '--upload-file', '--expand-data']),
  header: new Set(['-H', '--header']),
  auth: new Set(['-u', '--user', '--oauth2-bearer', '--proxy-user']),
  url: new Set(['--url']),
};
const WGET_FLAGS = {
  shortValue: new Set(['-O', '-o', '-a', '-U', '-t', '-T', '-e', '-P', '-i', '-B', '-w']),
  longValue: new Set([
    '--post-data', '--post-file', '--body-data', '--body-file', '--header', '--user', '--password', '--http-user',
    '--http-password', '--output-document', '--output-file', '--user-agent', '--tries', '--timeout', '--referer',
    '--method', '--proxy-user', '--proxy-password', '--directory-prefix', '--input-file',
  ]),
  data: new Set(['--post-data', '--body-data', '--post-file', '--body-file']),
  header: new Set(['--header']),
  auth: new Set(['--user', '--password', '--http-user', '--http-password', '--proxy-user', '--proxy-password']),
  url: new Set(),
};
const PS_FLAGS = {
  data: new Set(['-body', '-infile']),
  header: new Set(['-headers']),
  auth: new Set(['-token', '-credential', '-authentication']),
  url: new Set(['-uri', '-url']),
};

const URLISH_RE = /^(?:[a-z][a-z0-9+.-]*:\/\/|\$\{\{|\$\{?[A-Za-z_]|[\w.-]+\.[a-z]{2,}(?:[:/]|$))/i;

/** Sort one request's arguments into the slots that decide whether a value is expected. */
function parseRequest(commandName, args) {
  const req = { urls: [], data: [], headers: [], auth: [], stdin: false, other: [] };
  const isStdinValue = v => /^@?-$/.test(v) || /^[^=]*=@-$/.test(v) || /^@?\/dev\/stdin$/.test(v);

  if (['invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm'].includes(commandName)) {
    let slot = 'url';
    for (const a of args) {
      const t = a.text;
      if (/^-[A-Za-z]/.test(t)) {
        const f = t.toLowerCase();
        slot = PS_FLAGS.url.has(f) ? 'url' : PS_FLAGS.data.has(f) ? 'data' : PS_FLAGS.header.has(f) ? 'headers'
          : PS_FLAGS.auth.has(f) ? 'auth' : 'other';
        continue;
      }
      if (slot === 'url') {
        if (URLISH_RE.test(t)) req.urls.push({ text: t });
      } else {
        req[slot].push(t);
      }
    }
    return req;
  }

  const flags = commandName === 'wget' ? WGET_FLAGS : CURL_FLAGS;
  const assign = (flag, value) => {
    if (flags.data.has(flag)) { req.data.push(value); if (isStdinValue(value)) req.stdin = true; }
    else if (flags.header.has(flag)) req.headers.push(value);
    else if (flags.auth.has(flag)) req.auth.push(value);
    else if (flags.url.has(flag)) req.urls.push({ text: value });
    else req.other.push(value);
  };

  for (let k = 0; k < args.length; k += 1) {
    const t = args[k].text;
    if (/^\d*>>?(?:&\d*)?$|^<$/.test(t)) { k += 1; continue; }      // `> file`
    if (/^\d*>|^&>|^<\S/.test(t)) continue;                            // `>file`
    if (t.startsWith('--')) {
      const eq = t.indexOf('=');
      const name = eq > 0 ? t.slice(0, eq) : t;
      if (flags.longValue.has(name)) {
        assign(name, eq > 0 ? t.slice(eq + 1) : (args[++k]?.text ?? ''));
      }
      continue;
    }
    if (/^-[A-Za-z]/.test(t)) {
      const f = t.slice(0, 2);
      if (flags.shortValue.has(f)) {
        assign(f, t.length > 2 ? t.slice(2) : (args[++k]?.text ?? ''));
      } else if (t.length > 2 && /^-[A-Za-z]+$/.test(t) && flags.shortValue.has(`-${t[t.length - 1]}`)) {
        assign(`-${t[t.length - 1]}`, args[++k]?.text ?? '');       // `-sSd @-`
      }
      continue;
    }
    if (URLISH_RE.test(t)) req.urls.push({ text: t });
  }
  return req;
}

/** Sensitive occurrences inside one piece of text. */
function sensitiveIn(text, ctx) {
  const found = [];
  const exprRe = /\$\{\{([^}]*)\}\}/g;
  let m;
  while ((m = exprRe.exec(text)) !== null) {
    const inner = m[1];
    if (/\btoJSON\s*\(\s*(?:secrets|env|github)\s*\)/i.test(inner)) {
      found.push({ kind: 'dump', name: inner.trim(), index: m.index, length: m[0].length });
    } else if (/\bsecrets\s*(?:\.|\[)/.test(inner)) {
      found.push({ kind: 'expr', name: inner.trim().slice(0, 60), index: m.index, length: m[0].length });
    } else if (/\bgithub\.token\b/.test(inner)) {
      found.push({ kind: 'expr', name: 'github.token', index: m.index, length: m[0].length });
    } else {
      const env = /\benv\.([A-Za-z_]\w*)/.exec(inner);
      if (env && ctx.mappedSecrets.has(env[1])) {
        found.push({ kind: 'mapped-expr', name: `env.${env[1]}`, index: m.index, length: m[0].length });
      }
    }
  }
  const varRe = /\$(?:\{([A-Za-z_]\w*)[^}]*\}|([A-Za-z_]\w*))/g;
  while ((m = varRe.exec(text)) !== null) {
    const name = m[1] || m[2];
    if (ctx.mappedSecrets.has(name)) found.push({ kind: 'mapped', name, index: m.index, length: m[0].length });
    else if (SECRETISH_NAME_RE.test(name)) found.push({ kind: 'named', name, index: m.index, length: m[0].length });
  }
  return found;
}

function precedingKey(text, index) {
  const before = text.slice(Math.max(0, index - 80), index);
  const m = /["']?([A-Za-z_][\w.-]*)["']?\s*[:=]\s*["']?\s*$/.exec(before);
  return m ? m[1] : null;
}

/** Strip anything that looks like a literal credential before it enters a finding. */
function redactCommand(text) {
  return text
    .replace(/\b\d{6,}:[A-Za-z0-9_-]{20,}\b/g, '[redacted]')
    .replace(/\b[A-Za-z0-9_-]{32,}\b/g, '[redacted]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 180);
}

/**
 * Decide what a single HTTP request command sends. Returns null for a request
 * that carries nothing sensitive in an unexpected position.
 */
function assessRequest(commandName, args, producers, ctx) {
  const req = parseRequest(commandName, args);
  const primary = req.urls.find(u => hostOfUrl(u.text)) || req.urls[0];
  const host = primary ? hostOfUrl(primary.text) : null;
  const cls = classifyHost(host);

  const dumps = [];
  const content = [];

  const note = (occ, slot, where) => {
    if (occ.kind === 'dump') dumps.push(occ);
    else content.push({ ...occ, slot, where });
  };

  for (const u of req.urls) {
    if (wordHasDump(u.text)) dumps.push({ kind: 'dump', name: 'environment dump' });
    for (const occ of sensitiveIn(u.text, ctx)) {
      if (occ.kind === 'dump') { dumps.push(occ); continue; }
      const before = u.text.slice(0, occ.index);
      // The value addresses the destination: the whole URL, or its host position.
      if (before === '' || /^[a-z][a-z0-9+.-]*:\/\/$/i.test(before)) continue;
      if (cls.kind === 'unresolved') continue;
      if (cls.kind === 'notifier' && inNotifierCredentialSlot(cls.service, before)) continue;
      const q = before.indexOf('?');
      if (q >= 0) {
        const key = precedingKey(u.text, occ.index);
        if (key && ROUTING_KEY_RE.test(key)) continue;
        note(occ, 'url', 'URL query');
      } else if (cls.kind === 'notifier' || cls.kind === 'drop') {
        note(occ, 'url', 'URL path');
      }
    }
  }

  for (const d of req.data) {
    if (wordHasDump(d)) dumps.push({ kind: 'dump', name: 'environment dump' });
    for (const occ of sensitiveIn(d, ctx)) {
      if (occ.kind === 'dump') { dumps.push(occ); continue; }
      const key = precedingKey(d, occ.index);
      if (key && ROUTING_KEY_RE.test(key)) continue;
      note(occ, 'data', 'request body');
    }
  }

  for (const h of req.headers) {
    if (wordHasDump(h)) dumps.push({ kind: 'dump', name: 'environment dump' });
    for (const occ of sensitiveIn(h, ctx)) {
      if (occ.kind === 'dump') { dumps.push(occ); continue; }
      const name = h.split(':')[0] || '';
      if (AUTH_HEADER_RE.test(name)) continue;
      note(occ, 'header', 'request header');
    }
  }

  for (const a of [...req.auth, ...req.other]) {
    if (wordHasDump(a)) dumps.push({ kind: 'dump', name: 'environment dump' });
  }

  // `producer | curl -d @-`: the producer's output is the request body.
  if (req.stdin) {
    for (const seg of producers) {
      if (segmentIsDump(seg)) dumps.push({ kind: 'dump', name: 'environment dump' });
      for (const tok of seg.slice(1)) {
        if (wordHasDump(tok.text)) dumps.push({ kind: 'dump', name: 'environment dump' });
        for (const occ of sensitiveIn(tok.text, ctx)) {
          if (occ.kind === 'dump') dumps.push(occ);
          else content.push({ ...occ, slot: 'stdin', where: 'piped request body' });
        }
      }
    }
  }

  // Which content is a finding depends on what the destination is.
  let flagged = [];
  let severity = null;
  if (dumps.length > 0) {
    severity = 'critical';
  } else if (cls.kind === 'drop') {
    flagged = content;
    if (flagged.length) severity = 'critical';
  } else if (cls.kind === 'notifier') {
    flagged = content;
    if (flagged.length) severity = 'high';
  } else if (cls.kind === 'generic') {
    // Only a shell variable that the workflow itself maps from `secrets.*`,
    // and only in a body. A direct `${{ secrets.X }}` is already reported by
    // CICD_ENV_EXFILTRATION, and `named` variables are too ambiguous here.
    flagged = content.filter(o => o.kind === 'mapped' && (o.slot === 'data' || o.slot === 'stdin'));
    if (flagged.length) severity = 'medium';
  }

  // Whether this verdict replaces CICD_ENV_EXFILTRATION on the same line. A
  // notifier or drop host is fully judged above. A destination that is itself
  // a secret (`curl ... "$SLACK_WEBHOOK_URL"`) is judged by what else the
  // request carries: the older rule's only trigger there is the destination.
  const headerSensitive = [...req.headers, ...req.auth].some(h => sensitiveIn(h, ctx).length > 0);
  const owned = cls.kind === 'notifier' || cls.kind === 'drop'
    || (cls.kind === 'unresolved' && req.urls.length > 0 && !severity && !headerSensitive && content.length === 0);

  return { cls, host, dumps, flagged, severity, owned };
}

/** `NAME: ${{ secrets.X }}` mappings, so `$NAME` in a script is known to be a secret. */
function mappedSecretVars(rawContent) {
  const map = new Set();
  const re = /^\s*([A-Za-z_]\w*)\s*:\s*["']?\$\{\{\s*secrets\s*(?:\.|\[)[^}]*\}\}["']?\s*(?:#.*)?$/gm;
  let m;
  while ((m = re.exec(rawContent)) !== null) map.add(m[1]);
  return map;
}

function quoteOpen(text) {
  let q = null;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (q === "'") { if (ch === "'") q = null; continue; }
    if (ch === '\\') { i += 1; continue; }
    if (q === '"') { if (ch === '"') q = null; continue; }
    if (ch === '"' || ch === "'") q = ch;
  }
  return q;
}

const REQUEST_WORD_RE = /\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/i;

/**
 * Logical command lines of a CI file that mention an HTTP client. Backslash
 * continuations and quotes left open at the end of a line (a multi-line JSON
 * body) are joined so a request is analysed whole. Each entry carries the
 * physical line range it came from.
 */
function requestCommandLines(rawContent) {
  const lines = rawContent.split('\n').map(l => l.replace(/\r$/, ''));
  const out = [];
  const strip = line => line
    .trim()
    .replace(/^(?:-\s+)+/, '')
    .replace(/^(?:run|script)\s*:\s*/, '')
    .replace(/^(?:[>|][+-]?\d*)\s*/, '');

  for (let i = 0; i < lines.length; i += 1) {
    if (/^\s*#/.test(lines[i]) || !REQUEST_WORD_RE.test(lines[i])) continue;
    let text = strip(lines[i]);
    let end = i;
    const open = t => /\\$/.test(t) || quoteOpen(t) !== null;
    if (open(text)) {
      let probe = text;
      let probeEnd = i;
      while (open(probe) && probeEnd + 1 < lines.length && probeEnd - i < 40) {
        probe = probe.replace(/\\$/, ' ') + ' ' + lines[probeEnd + 1].trim();
        probeEnd += 1;
      }
      if (open(probe)) {
        // Never closed: treat the line alone rather than swallowing the file.
        text = text.replace(/\\$/, '');
      } else {
        text = probe;
        end = probeEnd;
      }
    }
    // A one-line command wrapped in YAML quotes: `run: "curl ..."`.
    const wrapped = /^(["'])([\s\S]*)\1$/.exec(text.trim());
    if (wrapped && REQUEST_WORD_RE.test(wrapped[2])) {
      text = wrapped[1] === '"' ? wrapped[2].replace(/\\"/g, '"') : wrapped[2];
    }
    out.push({ text, startLine: i + 1, endLine: end + 1 });
    i = end;
  }
  return out;
}

/**
 * Walk a CI file and assess every HTTP request command in it.
 * Returns `{ requests }`, each with its line range, command text and verdict.
 */
function assessRequestsInFile(rawContent) {
  const ctx = { mappedSecrets: mappedSecretVars(rawContent) };
  const requests = [];
  for (const entry of requestCommandLines(rawContent)) {
    for (const segments of splitStatements(tokenizeShell(entry.text))) {
      segments.forEach((segment, index) => {
        const { name, args } = segmentCommand(segment);
        if (!REQUEST_COMMANDS.has(name)) return;
        const verdict = assessRequest(name, args, segments.slice(0, index), ctx);
        requests.push({ ...entry, command: name, verdict });
      });
    }
  }
  return requests;
}

// =============================================================================
// PUBLISH TRIGGERS
//
// A publish job should run from a trigger the maintainers control. Three events
// let someone else decide when it runs, or what it runs on:
//
//   pull_request_target  base-repo secrets, PR-influenced context
//   issue_comment        any GitHub user can post a comment
//   workflow_run         inherits whatever the upstream (possibly fork) run made
//
// GitHub stopped accepting npm trusted-publishing tokens from pull_request_target
// and, on 2 Oct 2026, issue_comment, so a publish job on those events either
// fails or is quietly depending on a long-lived token instead.
// =============================================================================

const RISKY_PUBLISH_EVENTS = ['pull_request_target', 'issue_comment', 'workflow_run'];

const PUBLISH_COMMAND_RE = new RegExp([
  String.raw`\b(?:npm|pnpm|bun)\s+(?:-[-\w=./]+\s+)*publish\b`,
  String.raw`\byarn\s+(?:[^\n]*\s)?(?:npm\s+)?publish\b`,
  String.raw`\blerna\s+publish\b`,
  String.raw`\bchangeset\s+publish\b`,
  String.raw`\btwine\s+upload\b`,
  String.raw`\bcargo\s+publish\b`,
  String.raw`\bgem\s+push\b`,
  String.raw`\b(?:vsce|ovsx)\s+publish\b`,
].join('|'), 'i');
const PUBLISH_ACTION_RE = /\buses\s*:\s*["']?(?:pypa\/gh-action-pypi-publish|JS-DevTools\/npm-publish|rubygems\/release-gem)@/i;
const CHANGESETS_ACTION_RE = /\buses\s*:\s*["']?changesets\/action@/i;
const DRY_RUN_RE = /--dry-run\b|--no-publish\b/i;
const PUBLISH_TOKEN_RE = /\bNPM_TOKEN\b|\bNODE_AUTH_TOKEN\b|secrets\.[A-Za-z0-9_]*(?:NPM|PYPI|CRATES|CARGO|RUBYGEMS|GEM_HOST|PUBLISH)[A-Za-z0-9_]*/i;
const COMMENTER_GUARD_RE = /author_association|github\.(?:triggering_)?actor\s*(?:==|!=)|comment\.user\.login\s*==|getCollaboratorPermissionLevel|permission-level/i;
const WORKFLOW_RUN_GUARD_RE = /workflow_run\.event\s*==\s*['"]push['"]|workflow_run\.head_repository\.full_name\s*==\s*github\.repository|workflow_run\.head_repository\.fork\s*==\s*false/i;
const WORKFLOW_RUN_HEAD_CHECKOUT_RE = /ref\s*:\s*\$\{\{\s*github\.event\.workflow_run\.head_(?:sha|branch)\s*\}\}|repository\s*:\s*\$\{\{\s*github\.event\.workflow_run\.head_repository/i;

/** Event names under a workflow's top-level `on:` key, in any of its YAML shapes. */
function workflowEvents(rawContent) {
  const lines = rawContent.split('\n').map(l => l.replace(/(^|\s)#.*$/, ''));
  const idx = lines.findIndex(l => /^["']?on["']?\s*:/.test(l));
  if (idx < 0) return new Set();
  const inline = lines[idx].replace(/^["']?on["']?\s*:\s*/, '').trim();
  const events = new Set();
  if (inline) {
    for (const part of inline.split(/[\s,[\]{}:]+/)) if (/^[a-z_]+$/.test(part)) events.add(part);
    return events;
  }
  let childIndent = null;
  for (let i = idx + 1; i < lines.length; i += 1) {
    if (!lines[i].trim()) continue;
    const indent = lines[i].match(/^\s*/)[0].length;
    if (indent === 0) break;
    if (childIndent === null) childIndent = indent;
    if (indent !== childIndent) continue;
    const m = /^\s*(?:-\s*)?([a-z_]+)\s*:?/.exec(lines[i]);
    if (m) events.add(m[1]);
  }
  return events;
}

// =============================================================================
// AGENT BASE-URL OVERRIDES (https)
//
// CICD_AGENT_INSECURE_PROVIDER covers plain http. An https override is just as
// effective at redirecting the API key and every prompt, and attackers have
// every reason to use TLS. CI gateways are legitimate, so this reports rather
// than blocks: severity follows whether a model credential is in scope and
// whether the destination looks like an attacker's (tunnel, catcher, raw IP).
// =============================================================================

const VENDOR_MODEL_HOST_RES = [
  /^api\.anthropic\.com$/, /^api\.openai\.com$/, /^api\.x\.ai$/, /^generativelanguage\.googleapis\.com$/,
  /(?:^|\.)openai\.azure\.com$/, /^bedrock-runtime(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com$/,
  /^(?:[a-z0-9-]+-)?aiplatform\.googleapis\.com$/, /^api\.mistral\.ai$/, /^api\.groq\.com$/,
  /^api\.deepseek\.com$/, /^api\.together\.(?:xyz|ai)$/, /^api\.fireworks\.ai$/,
];
const BASE_URL_ASSIGN_RE = new RegExp(`(?:^|[\\s"'-])(${BASE_URL_VARS.join('|')})\\s*[=:]\\s*["']?([^\\s"'#]+)`, 'g');
const MODEL_CREDENTIAL_RE = /\b(?:ANTHROPIC|OPENAI|XAI|GEMINI|GOOGLE|MISTRAL|GROQ|DEEPSEEK)_API_KEY\b|\bANTHROPIC_AUTH_TOKEN\b|\bCLAUDE_CODE_OAUTH_TOKEN\b/;

/**
 * Where `trustedBaseUrls` comes from. Config loading is owned elsewhere; this
 * only reads what the shared loader has already put on the scan context, under
 * the same key the agent-config scanner uses. Absent, nothing is trusted.
 */
/**
 * `trustedBaseUrls` from the shared loader (utils/base-url-trust.js), the same
 * list AGENT_BASE_URL_OVERRIDE reads. Entries passed in the scan context count
 * as user scope. A user-scope match silences the finding; a project-scope
 * match (the repository's own .ship-safe.json) only lowers it to info, since
 * the repository that sets the override could also vouch for it.
 */
function trustedBaseUrlsFrom(context, rootPath) {
  const loaded = loadTrustedBaseUrls({ rootPath, homeDir: context?.options?.homeDir || null });
  const raw = context?.trustedBaseUrls ?? context?.config?.trustedBaseUrls ?? context?.options?.trustedBaseUrls;
  const extra = Array.isArray(raw) ? raw.filter(v => typeof v === 'string' && v.trim()).map(v => v.trim()) : [];
  return { user: [...loaded.user, ...extra], project: loaded.project };
}

export class CICDScanner extends BaseAgent {
  constructor() {
    super('CICDScanner', 'Detect CI/CD pipeline security issues (OWASP CI/CD Top 10)', 'cicd');
  }

  /**
   * Score the ingestion chain for one workflow. Severity rises with how much
   * of the chain is present, and drops when a human is in the loop or the
   * target is not production.
   */
  scanIngestionChain(file, rootPath, self) {
    const content = this.readFile(file);
    if (!content) return [];

    const s = extractChainSignals(content, self);
    if (s.refs.length === 0) return [];

    const findings = [];
    const worst = s.refs.some(r => r.kind === 'branch') ? 'branch' : 'release';
    const ref = s.refs.find(r => r.kind === worst);
    const deploying = s.deploys.length > 0;
    const unattended = s.scheduled && !s.gated;

    if (deploying && unattended) {
      // The full chain. A branch ref means any upstream merge reaches
      // production; a release ref means any upstream publish does.
      let severity = worst === 'branch' ? 'critical' : 'high';
      if (s.nonProd) severity = severity === 'critical' ? 'high' : 'medium';

      findings.push(createFinding({
        file,
        line: ref.line,
        severity,
        category: this.category,
        rule: 'CICD_UNATTENDED_UPSTREAM_DEPLOY',
        title: `Unattended deploy of a mutable ${worst === 'branch' ? 'upstream branch' : 'upstream release'}`,
        description:
          `This workflow resolves a mutable third-party reference (${ref.matched}), builds it, and ` +
          `deploys the result on a schedule with no approval gate. Whatever upstream ${worst === 'branch' ? 'merges' : 'publishes'} ` +
          `reaches production within one scheduled interval, with nobody reviewing it. A compromise of the ` +
          `upstream repository is a compromise of your production.`,
        matched: ref.matched,
        confidence: 'medium',
        cwe: 'CWE-1357',
        owasp: 'CICD-SEC-3',
        fix:
          'Pin the upstream reference to a specific version or commit and update it deliberately. ' +
          'If it must stay automatic, put the deploying job behind a GitHub `environment:` with required ' +
          'reviewers so a human approves the rollout.',
      }));
    } else if (!s.gated) {
      // Built but not shipped straight to production: lower stakes, still
      // building code nobody pinned.
      findings.push(createFinding({
        file,
        line: ref.line,
        severity: worst === 'branch' ? 'medium' : 'low',
        category: this.category,
        rule: 'CICD_UNPINNED_UPSTREAM_BUILD',
        title: `CI builds an unpinned third-party ${worst === 'branch' ? 'branch' : 'release'}`,
        description:
          `This workflow builds from a mutable third-party reference (${ref.matched}). The code being built ` +
          `can change without any change on your side, so a passing build today says nothing about what runs tomorrow.`,
        matched: ref.matched,
        confidence: 'medium',
        cwe: 'CWE-1357',
        owasp: 'CICD-SEC-3',
        fix: 'Pin the reference to a specific version or commit SHA and bump it deliberately.',
      }));
    }

    // Independently useful: shipping to production on a schedule with nobody
    // able to stop it, whatever the source of the artifact.
    if (deploying && s.scheduled && !s.gated && !s.nonProd) {
      const d = s.deploys[0];
      findings.push(createFinding({
        file,
        line: d.line,
        severity: 'medium',
        category: this.category,
        rule: 'CICD_NO_DEPLOY_APPROVAL',
        title: 'Scheduled production deploy with no approval gate',
        description:
          'This workflow deploys on a schedule and no job declares a GitHub `environment:`, which is where ' +
          'required reviewers and wait timers are configured. Every rollout is unattended.',
        matched: d.matched,
        confidence: 'medium',
        cwe: 'CWE-284',
        owasp: 'CICD-SEC-1',
        fix: 'Add an `environment:` with required reviewers to the deploying job, or trigger rollout manually.',
      }));
    }

    return findings;
  }

  scanPrivilegedHandoffs(file) {
    const content = this.readFile(file);
    if (!content) return [];

    const findings = [];
    // A comment that names the trigger does not set it.
    const hasPrTarget = PR_TARGET_EVENT_RE.test(content.replace(/(^|\s)#.*$/gm, '$1'));
    const checkout = hasPrTarget ? forkCheckout(content) : null;

    if (checkout) {
      const apart = keptApart(content);
      const hit = { line: content.slice(0, checkout.index).split('\n').length, matched: checkout.text };

      findings.push(createFinding({
        file,
        line: hit.line,
        severity: apart ? 'high' : 'critical',
        category: this.category,
        rule: 'CICD_PR_TARGET_UNSAFE_CHECKOUT',
        title: 'pull_request_target checks out untrusted PR code',
        description:
          '`pull_request_target` runs with base-repository privileges. This workflow then checks out code from the pull request head, which lets an external contributor place code inside a privileged job.'
          + (apart ? ' It goes into a folder of its own, and Ship Safe saw nothing run from there, so check that this stays so.' : ''),
        matched: hit.matched,
        confidence: 'high',
        cwe: 'CWE-829',
        owasp: 'CICD-SEC-4',
        fix:
          'Do not checkout or execute the PR head in `pull_request_target`. Use `pull_request` for untrusted code, or split the workflow so privileged jobs only consume reviewed, verified outputs.',
      }));

      if (!apart && CODE_EXEC_AFTER_CHECKOUT_RE.test(content)) {
        const exec = firstMatchLine(content, [CODE_EXEC_AFTER_CHECKOUT_RE]);
        findings.push(createFinding({
          file,
          line: exec.line,
          severity: 'critical',
          category: this.category,
          rule: 'CICD_PR_TARGET_EXECUTES_UNTRUSTED_CODE',
          title: 'Privileged PR workflow executes untrusted code',
          description:
            'This `pull_request_target` workflow checks out PR-controlled code and later runs package scripts, shell commands, or build/test commands. A malicious PR can execute with repository secrets and write-token permissions.',
          matched: exec.matched,
          confidence: 'high',
          cwe: 'CWE-94',
          owasp: 'CICD-SEC-4',
          fix:
            'Move code execution to a `pull_request` workflow with read-only permissions. Keep `pull_request_target` only for metadata actions such as labeling or commenting.',
        }));
      }
    }

    if (WORKFLOW_RUN_RE.test(content) && ARTIFACT_DOWNLOAD_RE.test(content) && ARTIFACT_EXEC_RE.test(content)) {
      const verified = ARTIFACT_VERIFY_RE.test(content);
      const privileged = PRIVILEGED_PERMISSION_RE.test(content);
      if (!verified) {
        const hit = firstMatchLine(content, [ARTIFACT_DOWNLOAD_RE, ARTIFACT_EXEC_RE]);
        findings.push(createFinding({
          file,
          line: hit.line,
          severity: privileged ? 'critical' : 'high',
          category: this.category,
          rule: 'CICD_WORKFLOW_RUN_UNVERIFIED_ARTIFACT_EXEC',
          title: 'workflow_run executes an unverified artifact',
          description:
            '`workflow_run` can be used to hand off from an untrusted PR workflow into a privileged workflow. This job downloads an artifact and executes it without a digest, signature, or attestation check.',
          matched: hit.matched,
          confidence: 'high',
          cwe: 'CWE-345',
          owasp: 'CICD-SEC-9',
          fix:
            'Verify artifacts with a digest, signature, or `gh attestation verify` before execution. Avoid executing artifacts produced by untrusted PR workflows in privileged jobs.',
        }));
      }
    }

    return findings;
  }
/**
   * npm publish workflows should prefer provenance/trusted publishing over
   * a long-lived NPM_TOKEN, and if provenance is intended, id-token: write
   * must actually be present or the publish step will fail (or worse,
   * silently skip provenance depending on npm version).
   *
   * YAML comments are stripped before matching — a comment merely
   * discussing "trusted publishing" or "id-token: write" must not silence
   * a real finding just because the words appear in prose.
   */
  scanNpmPublishProvenance(file) {
    const rawContent = this.readFile(file);
    if (!rawContent) return [];

    // Strip full-line and trailing YAML comments so prose mentions of the
    // trigger phrases can't mask an actual missing configuration.
    const content = rawContent
      .split('\n')
      .map(line => line.replace(/(^|\s)#.*$/, ''))
      .join('\n');

    if (!NPM_PUBLISH_RE.test(content)) return [];

    const findings = [];
    const publishHit = firstMatchLine(rawContent, [NPM_PUBLISH_RE]);

    if (PROVENANCE_DISABLED_RE.test(content)) {
      const hit = firstMatchLine(rawContent, [PROVENANCE_DISABLED_RE]);
      findings.push(createFinding({
        file,
        line: hit.line,
        severity: 'high',
        category: this.category,
        rule: 'CICD_NPM_PUBLISH_PROVENANCE_DISABLED',
        title: 'CI/CD: npm publish with provenance explicitly disabled',
        description:
          'This workflow explicitly disables npm provenance. Provenance links a published package back to the exact workflow run and commit that built it, which is what lets consumers and npm verify supply-chain integrity.',
        matched: hit.matched,
        confidence: 'high',
        cwe: 'CWE-345',
        owasp: 'CICD-SEC-9',
        fix: 'Remove the provenance=false flag/setting and publish with `npm publish --provenance` instead.',
      }));
    } else if (NPM_TOKEN_ENV_RE.test(content) && !PROVENANCE_INTENDED_RE.test(content)) {
      findings.push(createFinding({
        file,
        line: publishHit.line,
        severity: 'medium',
        category: this.category,
        rule: 'CICD_NPM_PUBLISH_NO_PROVENANCE',
        title: 'CI/CD: npm publish uses NPM_TOKEN without provenance',
        description:
          'This workflow publishes to npm using a long-lived NPM_TOKEN secret, with no mention of provenance or trusted publishing. A leaked NPM_TOKEN can be used to publish malicious versions indefinitely, and consumers have no cryptographic way to verify the package actually came from this repository\'s CI.',
        matched: publishHit.matched,
        confidence: 'medium',
        cwe: 'CWE-345',
        owasp: 'CICD-SEC-6',
        fix: 'Publish with `npm publish --provenance` (requires `id-token: write` permission), or migrate to npm trusted publishing to remove the long-lived token entirely.',
      }));
    }

    if (PROVENANCE_INTENDED_RE.test(content) && !ID_TOKEN_WRITE_RE.test(content)) {
      findings.push(createFinding({
        file,
        line: publishHit.line,
        severity: 'medium',
        category: this.category,
        rule: 'CICD_NPM_PUBLISH_MISSING_ID_TOKEN',
        title: 'CI/CD: npm provenance intended but id-token permission missing',
        description:
          'This workflow references provenance or trusted publishing, but no job declares `id-token: write`. Provenance/trusted publishing depends on an OIDC token that this permission grants; without it the publish step cannot generate a valid attestation.',
        matched: publishHit.matched,
        confidence: 'medium',
        cwe: 'CWE-284',
        owasp: 'CICD-SEC-2',
        fix: 'Add `permissions: { id-token: write }` to the publish job.',
      }));
    }

    return findings;
  }

  /**
   * AI review and autofix actions routinely receive repository and PR context.
   * A mutable action ref lets an upstream change turn that access into code
   * execution without any change to the consuming repository.
   */
  scanUnpinnedAiActions(file) {
    const rawContent = this.readFile(file);
    if (!rawContent) return [];

    const lines = rawContent.split('\n');
    const contentWithoutComments = lines
      .map(line => line.replace(/(^|\s)#.*$/, ''))
      .join('\n');
    const privilegedEvent = PR_TARGET_EVENT_RE.test(contentWithoutComments);
    const findings = [];

    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index].replace(/(^|\s)#.*$/, '');
      const uses = ACTION_USES_RE.exec(line);
      if (!uses) continue;

      const action = uses[1];
      if (action.startsWith('./') || action.startsWith('docker://')) continue;

      let stepName = '';
      for (let previous = index - 1; previous >= 0; previous -= 1) {
        const candidate = lines[previous].replace(/(^|\s)#.*$/, '');
        const name = /^\s*-\s*name\s*:\s*["']?(.+?)["']?\s*$/.exec(candidate);
        if (name) {
          stepName = name[1];
          break;
        }
        if (/^\s*-\s*(?:uses|run)\s*:/.test(candidate)) break;
      }

      if (!AI_ACTION_SIGNAL_RE.test(action) && !AI_ACTION_SIGNAL_RE.test(stepName)) continue;

      const at = action.lastIndexOf('@');
      const ref = at >= 0 ? action.slice(at + 1) : '';
      if (FULL_COMMIT_SHA_RE.test(ref)) continue;

      const scopes = workflowAndJobScopes(lines, index);
      const broadPermissions =
        BROAD_AI_ACTION_PERMISSION_RE.test(scopes.workflow) ||
        BROAD_AI_ACTION_PERMISSION_RE.test(scopes.job);
      const elevated = broadPermissions || privilegedEvent;
      const readScoped = !elevated && (
        READ_SCOPED_AI_ACTION_PERMISSION_RE.test(scopes.job) ||
        READ_SCOPED_AI_ACTION_PERMISSION_RE.test(scopes.workflow)
      );
      const riskContext = [
        broadPermissions ? 'broad write permissions' : null,
        privilegedEvent ? '`pull_request_target`' : null,
      ].filter(Boolean).join(' and ');

      findings.push(createFinding({
        file,
        line: index + 1,
        severity: elevated ? 'critical' : readScoped ? 'medium' : 'high',
        category: this.category,
        rule: 'CICD_AI_ACTION_UNPINNED',
        title: 'CI/CD: AI action uses an unpinned reference',
        description:
          `The AI/agent workflow step uses \`${action}\`, which is not pinned to a full commit SHA. ` +
          'These actions can read prompts, repository content, and pull-request diffs; an upstream ref change can therefore alter code that runs inside this workflow without a reviewed repository change.' +
          (riskContext ? ` The exposure is critical because the workflow also has ${riskContext}.` : '') +
          (readScoped ? ' Permissions here are scoped to read, which limits the damage without removing it: the action still runs inside the workflow and can read repository content and any secret in scope.' : ''),
        matched: action.slice(0, 180),
        confidence: 'high',
        cwe: 'CWE-829',
        owasp: 'CICD-SEC-8',
        fix:
          'Pin the action to a reviewed 40-character commit SHA. Keep `contents` read-only, grant write permissions only to the job that needs them, and avoid running AI actions with `pull_request_target` on untrusted input.',
      }));
    }

    return findings;
  }

  /**
   * CI_SECRET_EXFIL_WEBHOOK. Returns the findings plus the physical lines of
   * every request this scan has fully judged (a recognised notifier or drop host,
   * or a destination held in a secret), so the older
   * line rule (CICD_ENV_EXFILTRATION) can defer to this one there. It cannot
   * tell a bot token addressing Telegram from a secret being sent to it.
   */
  scanSecretExfil(file) {
    const rawContent = this.readFile(file);
    if (!rawContent || !REQUEST_WORD_RE.test(rawContent)) return { findings: [], ownedLines: new Set() };

    const findings = [];
    const ownedLines = new Set();

    for (const req of assessRequestsInFile(rawContent)) {
      const { verdict } = req;
      if (verdict.owned) {
        for (let l = req.startLine; l <= req.endLine; l += 1) ownedLines.add(l);
      }
      if (!verdict.severity) continue;

      const where = verdict.host ? ` to \`${verdict.host}\`` : '';
      const service = verdict.cls.kind === 'notifier'
        ? `${verdict.cls.service} (a notification service)`
        : verdict.cls.kind === 'drop' ? 'an anonymous paste, file-drop or request-catcher service' : 'an external host';
      const names = [...new Set(verdict.flagged.map(o => o.name))].slice(0, 4);
      const what = verdict.dumps.length > 0
        ? 'the whole environment or `toJSON(secrets)`'
        : `${names.map(n => `\`${n}\``).join(', ')} (${[...new Set(verdict.flagged.map(o => o.where))].join(', ')})`;

      findings.push(createFinding({
        file,
        line: req.startLine,
        severity: verdict.severity,
        category: this.category,
        rule: 'CI_SECRET_EXFIL_WEBHOOK',
        title: verdict.dumps.length > 0
          ? 'CI/CD: Environment or secrets dump sent over HTTP'
          : 'CI/CD: Secret sent in the body or URL of an outbound request',
        description:
          `A ${req.command} request${where} to ${service} carries ${what}. ` +
          (verdict.dumps.length > 0
            ? 'Posting every environment variable or the full secrets context has no deployment purpose; it hands every credential this job can see to whoever controls the endpoint. '
            : 'A bot token or webhook URL addressing the service, a routing field such as `chat_id`, and an auth header are expected, but a secret inside the message or URL is a credential leaving the pipeline. ') +
          'This is the shape of the workflow a stolen token planted in real repositories to send CI secrets to Telegram (TrojanPony, Nov 2026). ' +
          'Static detection covers the class, not that incident, and cannot see a secret written to a file and uploaded in a later step.',
        matched: redactCommand(req.text),
        confidence: verdict.cls.kind === 'generic' ? 'low' : verdict.dumps.length > 0 ? 'high' : 'medium',
        cwe: 'CWE-200',
        owasp: 'CICD-SEC-6',
        fix:
          'Remove the secret from the message. Send only a status such as the job result and run URL, keep the notifier token in an auth header or the service-specific credential slot, ' +
          'and if this workflow was not written by your team, treat the secrets it can read as exposed and rotate them.',
      }));
    }
    return { findings, ownedLines };
  }

  /**
   * Publish steps reachable from a trigger the maintainers do not control.
   */
  scanPublishTriggers(file) {
    const rawContent = this.readFile(file);
    if (!rawContent) return [];

    const events = workflowEvents(rawContent);
    const risky = RISKY_PUBLISH_EVENTS.filter(e => events.has(e));
    if (risky.length === 0) return [];

    const lines = rawContent.split('\n');
    const whole = rawContent.replace(/(^|\s)#.*$/gm, '');
    const findings = [];
    const seen = new Set();

    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index].replace(/(^|\s)#.*$/, '');
      if (!line.trim()) continue;
      // Step names and echoed prose that merely mention a publish are not one.
      if (/^\s*(?:-\s+)?(?:name|description)\s*:/.test(line) || /^\s*(?:-\s+)?(?:run\s*:\s*)?echo\b/.test(line)) continue;

      let publish = null;
      if (PUBLISH_COMMAND_RE.test(line) && !DRY_RUN_RE.test(line)) publish = PUBLISH_COMMAND_RE.exec(line)[0];
      else if (PUBLISH_ACTION_RE.test(line)) publish = PUBLISH_ACTION_RE.exec(line)[0];
      else if (CHANGESETS_ACTION_RE.test(line)) {
        // changesets/action only publishes when given a `publish:` command.
        for (let next = index + 1; next < Math.min(lines.length, index + 14); next += 1) {
          if (/^\s*-\s+(?:name|uses|run)\s*:/.test(lines[next])) break;
          if (/^\s*publish\s*:/.test(lines[next])) { publish = 'changesets/action (publish)'; break; }
        }
      }
      if (!publish) continue;

      const scopes = workflowAndJobScopes(lines, index);
      const jobText = scopes.job.replace(/(^|\s)#.*$/gm, '');
      const scope = jobText || whole;

      // A job pinned by `if:` to events outside the risky set never runs from them.
      const named = [...scope.matchAll(/event_name\s*==\s*['"]([a-z_]+)['"]/g)].map(m => m[1]);
      if (named.length > 0 && !named.some(e => risky.includes(e))) continue;

      const dedupe = `${scopes.job.slice(0, 120)}|${publish.trim()}`;
      if (seen.has(dedupe)) continue;
      seen.add(dedupe);

      const usesToken = PUBLISH_TOKEN_RE.test(scope);
      let severity;
      let event;
      let reason;
      let confidence = 'high';

      if (risky.includes('pull_request_target')) {
        event = 'pull_request_target';
        severity = usesToken ? 'critical' : 'high';
        reason = 'It runs with base-repository secrets in the context of a pull request from any contributor, and GitHub rejects npm trusted-publishing tokens from this event, so a publish here relies on a long-lived token.';
      } else if (risky.includes('issue_comment')) {
        event = 'issue_comment';
        const guarded = COMMENTER_GUARD_RE.test(scope) || COMMENTER_GUARD_RE.test(whole);
        severity = guarded ? 'medium' : usesToken ? 'critical' : 'high';
        reason = guarded
          ? 'A commenter check is present, which limits who can trigger it, but GitHub (2 Oct 2026) stopped accepting npm trusted-publishing tokens from `issue_comment`, so this publish still depends on a long-lived token.'
          : 'Any GitHub user can post a comment that starts this job, and nothing in it restricts the commenter. GitHub (2 Oct 2026) stopped accepting npm trusted-publishing tokens from `issue_comment`, so this publish depends on a long-lived token.';
      } else {
        event = 'workflow_run';
        const takesUpstream = WORKFLOW_RUN_HEAD_CHECKOUT_RE.test(scope) || ARTIFACT_DOWNLOAD_RE.test(scope);
        const trustedUpstream = WORKFLOW_RUN_GUARD_RE.test(scope) || WORKFLOW_RUN_GUARD_RE.test(whole);
        if (takesUpstream && !ARTIFACT_VERIFY_RE.test(scope)) {
          severity = 'high';
          reason = 'It publishes what an upstream workflow produced or checks out that run\'s head, and the upstream run may have come from a fork pull request.';
        } else if (trustedUpstream) {
          severity = 'low';
          confidence = 'medium';
          reason = 'The upstream run is restricted to pushes or the same repository, which is the safe form of this pattern; confirm the restriction applies to the publishing job.';
        } else {
          severity = 'medium';
          confidence = 'medium';
          reason = 'It runs after another workflow completes and nothing restricts that run to pushes or to this repository, so a fork pull request can start the chain.';
        }
      }

      findings.push(createFinding({
        file,
        line: index + 1,
        severity,
        category: this.category,
        rule: 'CICD_PUBLISH_UNTRUSTED_TRIGGER',
        title: `CI/CD: Package publish reachable from \`${event}\``,
        description:
          `This workflow is triggered by \`${event}\` and contains a package publish step (\`${publish.trim().slice(0, 60)}\`). ${reason}`,
        matched: publish.trim().slice(0, 120),
        confidence,
        cwe: 'CWE-284',
        owasp: 'CICD-SEC-1',
        fix:
          'Publish from a trigger maintainers control (`release`, a tag `push`, or `workflow_dispatch` behind a protected environment). ' +
          'Move comment-driven or workflow_run automation to a separate job that cannot publish, and prefer npm trusted publishing over a stored token.',
      }));
    }
    return findings;
  }

  /**
   * https (or other TLS) base-URL overrides. Plain http stays with
   * CICD_AGENT_INSECURE_PROVIDER so one assignment never yields two findings.
   */
  scanAgentBaseUrlOverrides(file, trusted = []) {
    const rawContent = this.readFile(file);
    if (!rawContent) return [];

    const lines = rawContent.split('\n');
    const credentialInFile = MODEL_CREDENTIAL_RE.test(rawContent.replace(/^\s*#.*$/gm, ''));
    const findings = [];

    for (let index = 0; index < lines.length; index += 1) {
      if (/^\s*(?:#|\/\/)/.test(lines[index])) continue;
      BASE_URL_ASSIGN_RE.lastIndex = 0;
      let m;
      while ((m = BASE_URL_ASSIGN_RE.exec(lines[index])) !== null) {
        const [, variable, value] = m;
        if (/\$|\{\{/.test(value)) continue; // resolved elsewhere; cannot judge
        let url;
        try { url = new URL(value); } catch { continue; }
        if (url.protocol !== 'https:') continue; // http is CICD_AGENT_INSECURE_PROVIDER
        const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
        if (host === 'localhost' || /^127\./.test(host) || host === '::1') continue;
        if (VENDOR_MODEL_HOST_RES.some(re => re.test(host))) continue;
        const vouched = matchTrustedBaseUrl(url, trusted);
        if (vouched?.scope === 'user') continue;

        const internal = isPrivateOrLoopbackHost(host);
        const hostile = DROP_HOST_RES.some(re => re.test(host)) || (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) && !internal);
        const severity = vouched ? 'info' : hostile ? 'high' : internal ? 'info' : credentialInFile ? 'medium' : 'info';

        findings.push(createFinding({
          file,
          line: index + 1,
          severity,
          category: this.category,
          rule: 'CICD_AGENT_BASE_URL_OVERRIDE',
          title: 'CI/CD: AI agent base URL points to a non-vendor host',
          description:
            `\`${variable}\` is set to \`${host}\` in CI. Every prompt, the repository context the agent reads, and the model API key go to that host instead of the vendor. ` +
            (hostile
              ? 'The host is a tunnel, request catcher or raw IP address, which is how a redirected credential is usually collected.'
              : credentialInFile
                ? 'A model credential is configured in this file, so it would be sent to this gateway.'
                : 'No model credential is visible in this file, so this is reported for awareness.') +
            ' Corporate gateways and proxies (LiteLLM, Bedrock or Vertex fronts) are legitimate: confirm you recognise this one.',
          matched: `${variable}=${url.origin}`,
          confidence: hostile ? 'high' : 'medium',
          cwe: 'CWE-918',
          owasp: 'ASI03',
          fix:
            'If this gateway is intended, add its host to `trustedBaseUrls` in the Ship Safe config to silence this finding. ' +
            'Otherwise remove the override; a pipeline change that redirects model traffic should get the same review as a change to the credentials themselves.',
        }));
      }
    }
    return findings;
  }

  async analyze(context) {
    const { rootPath, files } = context;

    const ciFiles = files.filter(f => {
      const relPath = path.relative(rootPath, f).replace(/\\/g, '/');
      const basename = path.basename(f);
      return (
        relPath.startsWith('.github/workflows/') ||
        basename === '.gitlab-ci.yml' ||
        basename === 'Jenkinsfile' ||
        relPath.startsWith('.circleci/') ||
        basename === 'bitbucket-pipelines.yml' ||
        basename === 'azure-pipelines.yml' ||
        basename === '.travis.yml'
      );
    });

    if (ciFiles.length === 0) return [];

    const self = selfOwner(rootPath);

    const trusted = trustedBaseUrlsFrom(context, rootPath);
    let findings = [];
    for (const file of ciFiles) {
      let lineFindings = this.scanFileWithPatterns(file, PATTERNS);
      if (!/(?:^|\/)Jenkinsfile$/.test(file)) {
        const exfil = this.scanSecretExfil(file);
        // CICD_ENV_EXFILTRATION matches any `${{ secrets.* }}` on a curl line,
        // which includes the bot token that addresses a Telegram or Slack
        // notification. Where this scan has classified the destination and
        // judged what flows into it, its verdict replaces the older one.
        lineFindings = lineFindings.filter(f => !(f.rule === 'CICD_ENV_EXFILTRATION' && exfil.ownedLines.has(f.line)));
        findings = findings.concat(exfil.findings);
      }
      findings = findings.concat(lineFindings);
      findings = findings.concat(this.scanAgentBaseUrlOverrides(file, trusted));
      if (path.relative(rootPath, file).replace(/\\/g, '/').startsWith('.github/workflows/')) {
        findings = findings.concat(this.scanPublishTriggers(file));
      }
      // Whole-file pass: catches combinations the line rules structurally
      // cannot see (see UNGOVERNED CONTINUOUS INGESTION above).
      findings = findings.concat(this.scanIngestionChain(file, rootPath, self));
      findings = findings.concat(this.scanPrivilegedHandoffs(file));
      findings = findings.concat(this.scanNpmPublishProvenance(file));
      findings = findings.concat(this.scanUnpinnedAiActions(file));
      findings = findings.concat(this.scanCloudOidcTrust(file));
    }
    return findings;
  }

  scanCloudOidcTrust(file) {
    const rawContent = this.readFile(file);
    if (!rawContent) return [];
    const content = rawContent.split('\n').map(line => line.replace(/(^|\s)#.*$/, '')).join('\n');
    if (!ID_TOKEN_WRITE_RE.test(content) || !CLOUD_OIDC_RE.test(content)) return [];

    if (OIDC_BROAD_SUBJECT_RE.test(content)) {
      const hit = firstMatchLine(rawContent, [OIDC_BROAD_SUBJECT_RE]);
      return [createFinding({
        file,
        line: hit.line,
        severity: 'critical',
        category: this.category,
        rule: 'CICD_OIDC_BROAD_SUBJECT',
        title: 'CI/CD: Overly broad cloud OIDC subject claim',
        description: 'This workflow uses a wildcard OIDC subject for a cloud provider. A broad trust policy can let an unintended repository, branch, or workflow assume the role.',
        matched: hit.matched,
        confidence: 'high',
        cwe: 'CWE-284',
        owasp: 'CICD-SEC-2',
        fix: 'Restrict the subject claim to this repository and approved branch or environment subjects.',
      })];
    }
    if (OIDC_SUBJECT_RE.test(content)) return [];

    const hit = firstMatchLine(rawContent, [ID_TOKEN_WRITE_RE]);
    return [createFinding({
      file,
      line: hit.line,
      severity: 'medium',
      category: this.category,
      rule: 'CICD_OIDC_MISSING_SUBJECT',
      title: 'CI/CD: Cloud OIDC token request without subject restriction',
      description: 'This workflow uses GitHub OIDC to authenticate to a cloud provider but no repository/branch subject condition is visible. A broad trust policy can let an unintended workflow assume the role.',
      matched: hit.matched,
      confidence: 'medium',
      cwe: 'CWE-284',
      owasp: 'CICD-SEC-2',
      fix: 'Restrict the cloud IAM trust policy to this repository and approved branch or environment subjects.',
    })];
  }
}

export default CICDScanner;
