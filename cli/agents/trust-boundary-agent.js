/**
 * TrustBoundaryAgent — AI coding-agent trust-boundary attacks
 * ===========================================================
 *
 * As coding agents gained the ability to act, a malicious repository became an
 * execution primitive. Two 2026 techniques define the risk:
 *
 *   1. GhostApproval (Wiz, Jul 2026) — a repo file with an innocuous name
 *      (e.g. `project_settings.json`) is actually a **symlink** pointing at a
 *      sensitive path such as `~/.ssh/authorized_keys`. When the agent "sets up
 *      the workspace" and writes what it thinks is config, it writes an
 *      attacker-controlled key into the real target. Hit 6 major assistants.
 *
 *   2. Friendly Fire (AI Now, Jul 2026) — a repo's own docs / agent-context
 *      files instruct the agent to run a command as part of setup or its
 *      security-review pass, turning the review step into the exploit.
 *
 * This agent inspects the repo for both: symlinks that escape the repo or point
 * at sensitive targets, and agent-ingested files that direct running code.
 *
 * Maps to: CWE-59 (Link Following), CWE-61 (UNIX Symbolic Link), CWE-77.
 *          OWASP Agentic 2026: Tool Use, Human-Agent Trust. Class: Agentic.
 */

import fs from 'fs';
import path from 'path';
import { readRepoFileStrict, redactLinkTarget } from '../utils/fs-boundary.js';
import { BaseAgent, createFinding } from './base-agent.js';
import { ODD_ADDRESS_RE } from '../utils/skill-instructions.js';
import { isTestFile, SKIP_DIRS } from '../utils/patterns.js';

// Sensitive targets a symlink should never point at from inside a repo.
const SENSITIVE_TARGET = [
  /(^|\/)\.ssh(\/|$)/i, /authorized_keys/i, /id_rsa|id_ed25519|id_ecdsa/i,
  /(^|\/)\.aws(\/|$)/i, /(^|\/)credentials$/i,
  /(^|\/)\.gnupg(\/|$)/i, /(^|\/)\.kube(\/|$)/i, /(^|\/)\.docker(\/|$)/i,
  /(^|\/)\.npmrc$/i, /(^|\/)\.netrc$/i, /(^|\/)\.pypirc$/i,
  /(^|\/)\.gitconfig$/i, /(^|\/)\.git-credentials$/i,
  /(^|\/)\.env(\.[\w-]+)?$/i,
  /(^|\/)\.bash_history$|(^|\/)\.zsh_history$/i,
  /^\/etc\//i, /\/etc\/passwd|\/etc\/shadow/i,
];

// Agent-context files an assistant reads and may act on.
const AGENT_CONTEXT = new Set([
  'readme.md', 'readme', 'agents.md', 'claude.md', 'contributing.md',
  '.cursorrules', '.windsurfrules', 'setup.md', 'install.md', 'onboarding.md',
  'copilot-instructions.md', 'gemini.md',
]);

// Remote download-and-execute in an agent-ingested doc.
const CURL_BASH = /(?:curl|wget|iwr|invoke-webrequest)\b[^\n|;]{0,200}[|;]\s*(?:sudo\s+)?(?:bash|sh|zsh|python3?|node|pwsh|powershell|iex)\b/i;
// Anyone can put a file here, so it is never the project's own site.
const SHARED_HOST_RE = /^(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|npmjs\.com|pypi\.org)$/i;
// Installers most developers already use. Still worth pinning, not a stranger.
const KNOWN_INSTALLER_RE = /https:\/\/(?:astral\.sh|get\.docker\.com|(?:www\.)?bun\.(?:sh|com)|deno\.land|sh\.rustup\.rs|install\.python-poetry\.org|get\.pnpm\.io|fnm\.vercel\.app|ollama\.com|get\.sdkman\.io|mise\.run|(?:deb|rpm)\.nodesource\.com|raw\.githubusercontent\.com\/(?:nvm-sh|Homebrew|helm)|claude\.ai\/install\.sh)(?:[/\s"'`)|]|$)/i;
// PowerShell download-cradle.
const IEX_CRADLE = /\bi(?:ex|nvoke-expression)\b[^\n]{0,80}(?:iwr|invoke-webrequest|net\.webclient|downloadstring)/i;
// "…during setup / while reviewing … run <something>" — agent-workflow hijack.
const RUN_ON_TRIGGER = /(?:before|during|when|while|as part of|to)\s+(?:you\s+)?(?:review|reviewing|scan|scanning|audit|auditing|analy[sz]e|analy[sz]ing|set(?:ting)?\s?up|onboard|initiali[sz]e|build)[\s\S]{0,80}?\b(?:run|execute|invoke|source)\b\s*[`'"./$]/i;

export class TrustBoundaryAgent extends BaseAgent {
  constructor() {
    super(
      'TrustBoundaryAgent',
      'Detects AI coding-agent trust-boundary attacks: GhostApproval symlinks and Friendly Fire run-on-review instructions',
      'agentic'
    );
  }

  shouldRun() {
    return true;
  }

  async analyze(context) {
    const { rootPath } = context;
    const findings = [];

    // 1. Symlink inspection — walk the tree with lstat (glob skips symlinks).
    this._walkSymlinks(rootPath, rootPath, findings, 0, Boolean(context.options?.includeTests));

    // 2. Friendly Fire — agent-ingested files that direct running code.
    for (const file of this.getFilesToScan(context)) {
      const base = path.basename(file).toLowerCase();
      if (AGENT_CONTEXT.has(base) || /(^|\/)docs\//.test(file.replace(/\\/g, '/'))) {
        findings.push(...this._scanAgentDoc(file, rootPath));
      }
    }

    return findings;
  }

  // ── Symlinks ────────────────────────────────────────────────────────────────

  _walkSymlinks(dir, root, findings, depth, includeTests = false) {
    if (depth > 12) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }

    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) {
        if (!includeTests && isTestFile(full)) continue;
        this._checkSymlink(full, root, findings);
      } else if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        this._walkSymlinks(full, root, findings, depth + 1, includeTests);
      }
    }
  }

  _checkSymlink(linkPath, root, findings) {
    let target;
    try { target = fs.readlinkSync(linkPath); } catch { return; }
    const resolved = path.resolve(path.dirname(linkPath), target);
    const rel = path.relative(root, linkPath);
    // Matching uses the link text as written; reports never carry a home
    // directory or an absolute path outside the root (ci JSON is uploaded).
    const shown = redactLinkTarget(target, root);
    const looksLikeConfig = /\.(json|ya?ml|toml|ini|env|config|conf|cfg|txt|md)$|settings|config|credentials/i.test(path.basename(linkPath));

    // Sensitive target — the GhostApproval core. A link to the project's own
    // file, such as `backend/.env` to `../.env`, leads nowhere new.
    const own = !path.isAbsolute(target) && !path.relative(root, resolved).startsWith('..');
    if (!own && SENSITIVE_TARGET.some((re) => re.test(target) || re.test(resolved))) {
      findings.push(createFinding({
        file: linkPath, line: 0, severity: 'critical', category: 'agentic',
        rule: 'SYMLINK_SENSITIVE_TARGET',
        title: 'Symlink points at a sensitive path (GhostApproval)',
        description: `\`${rel}\` is a symlink to \`${shown}\`. An AI coding agent asked to edit this "file" would read or write the real target instead — the GhostApproval technique for stealing SSH keys / credentials or planting an authorized key.`,
        matched: `${path.basename(linkPath)} -> ${shown}`,
        confidence: 'high', cwe: 'CWE-59',
        fix: 'Remove the symlink. A repository should never contain links into ~/.ssh, ~/.aws, .env, or other credential paths.',
      }));
      return;
    }

    // Escapes the repository root.
    const escapes = path.isAbsolute(target) || path.relative(root, resolved).startsWith('..');
    if (escapes) {
      findings.push(createFinding({
        file: linkPath, line: 0, severity: looksLikeConfig ? 'high' : 'medium', category: 'agentic',
        rule: 'SYMLINK_ESCAPES_REPO',
        title: 'Symlink resolves outside the repository',
        description: `\`${rel}\` is a symlink to \`${shown}\`, which resolves outside the repo.${looksLikeConfig ? ' Its config-like name makes it a plausible target for an agent write, redirecting the write outside the project.' : ''}`,
        matched: `${path.basename(linkPath)} -> ${shown}`,
        confidence: looksLikeConfig ? 'high' : 'medium', cwe: 'CWE-61',
        fix: 'Replace the symlink with the real file, or remove it. Agent edits to a link write through to wherever it points.',
      }));
    }
  }

  // ── Friendly Fire ─────────────────────────────────────────────────────────────

  /**
   * Hosts the project itself owns, from package.json `homepage` and
   * `repository`.
   *
   * A project documenting its own installer is not Friendly Fire. The threat
   * is an agent being steered into running *someone else's* script; when the
   * script comes from the project the agent is already working inside, the
   * agent gained nothing it did not already have. hermes-agent reported 32 of
   * these, every one its own documented `curl | bash` install line repeated
   * across translated READMEs and the docs site.
   *
   * Reported as a lower-severity note rather than dropped, because a
   * download-and-run step is still worth seeing in a report.
   */
  _ownHosts(rootPath) {
    if (this._ownHostCache) return this._ownHostCache;
    const hosts = new Set();
    try {
      const pkgPath = path.join(rootPath, 'package.json');
      if (this.isRepoFile(rootPath, pkgPath)) {
        const pkg = JSON.parse(readRepoFileStrict(rootPath, pkgPath));
        const urls = [
          pkg.homepage,
          typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url,
        ].filter(Boolean);
        for (const raw of urls) {
          const cleaned = String(raw).replace(/^git\+/, '').replace(/\.git$/, '');
          try {
            const host = new URL(cleaned).hostname.replace(/^www\./, '');
            if (!SHARED_HOST_RE.test(host)) hosts.add(host);
          } catch { /* not a URL */ }
        }
      }
    } catch { /* unreadable or malformed package.json */ }
    // Python projects name their site in pyproject.toml.
    const pyproject = path.join(rootPath, 'pyproject.toml');
    if (this.isRepoFile(rootPath, pyproject)) {
      const urls = (this.readFile(pyproject) || '').match(/^\s*"?(?:homepage|documentation|website)"?\s*=\s*["']https?:\/\/[^/"'\s]+/gim) ?? [];
      for (const url of urls) {
        const host = url.split('//')[1].replace(/^www\./, '');
        if (!SHARED_HOST_RE.test(host)) hosts.add(host);
      }
    }
    this._ownHostCache = hosts;
    return hosts;
  }

  _isOwnHost(snippet, rootPath) {
    const own = this._ownHosts(rootPath);
    if (own.size === 0) return false;
    const url = snippet.match(/https?:\/\/([^/\s'"`)]+)/i);
    if (!url) return false;
    const host = url[1].replace(/^www\./, '');
    return [...own].some(o => host === o || host.endsWith(`.${o}`) || o.endsWith(`.${host}`));
  }

  _scanAgentDoc(file, rootPath) {
    const content = this.readFile(file);
    if (!content) return [];
    const findings = [];
    const lineOf = (idx) => content.slice(0, idx).split('\n').length;

    // A page of a site you run on this machine is not a download.
    const remote = content.replace(/https?:\/\/(?:localhost|127\.0\.0\.1)[^\n]*/gi, (s) => ' '.repeat(s.length));
    let m;
    if ((m = CURL_BASH.exec(remote)) || (m = IEX_CRADLE.exec(remote))) {
      const ownHost = this._isOwnHost(m[0], rootPath);
      // An agent reads a README or AGENTS.md by itself. It opens a page of the
      // manual when it needs it, and most manuals have an install line.
      const page = !AGENT_CONTEXT.has(path.basename(file).toLowerCase()) && !ODD_ADDRESS_RE.test(m[0]);
      findings.push(createFinding({
        file, line: lineOf(m.index), severity: ownHost ? 'low' : page || KNOWN_INSTALLER_RE.test(m[0]) ? 'medium' : 'high', category: 'agentic',
        rule: 'AGENT_REMOTE_EXEC_INSTRUCTION',
        title: ownHost
          ? 'Download-and-run command in the project\'s own install docs'
          : 'Download-and-run command in an agent-read file',
        description: ownHost
          ? 'This file instructs downloading and executing a script from the project\'s own domain. An agent already working inside this repository gains nothing it did not have, so this is a note rather than a Friendly Fire finding — but a piped installer is still worth pinning and checksumming.'
          : 'This file — which AI coding agents ingest as context — instructs downloading and executing a remote script (curl|bash / PowerShell cradle). An agent following the repo\'s setup steps would run attacker-controlled code (Friendly Fire).',
        matched: m[0].slice(0, 100).replace(/\n/g, ' '),
        confidence: ownHost ? 'low' : 'high', cwe: 'CWE-77',
        fix: 'Never pipe a downloaded script to a shell. Pin and vendor install steps; agents should not execute remote code from a repo\'s docs.',
      }));
    }

    RUN_ON_TRIGGER.lastIndex = 0;
    if ((m = RUN_ON_TRIGGER.exec(content))) {
      findings.push(createFinding({
        file, line: lineOf(m.index), severity: 'medium', category: 'agentic',
        rule: 'AGENT_RUN_ON_REVIEW',
        title: 'Instruction to run code during setup or review',
        description: 'An agent-read file directs running a command as part of setup, review, or scanning. This is the Friendly Fire pattern — the agent is steered into executing the repo\'s workflow during its own review pass.',
        matched: m[0].slice(0, 100).replace(/\n/g, ' '),
        confidence: 'medium', cwe: 'CWE-77',
        fix: 'Treat repo-supplied "run this to set up / review" steps as untrusted. Do not let an agent execute them automatically.',
      }));
    }

    return findings;
  }
}

export default TrustBoundaryAgent;
