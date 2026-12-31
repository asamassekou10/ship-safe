/**
 * Workspace Trust Agent
 * =====================
 *
 * Detects configuration that a repository carries with it and that an agent
 * can be made to execute before anyone approves anything.
 *
 * Manifold Security's GitSpawn research (1 September 2026) showed that nearly
 * every CLI coding agent runs `git status` or `git diff` in the background to
 * build project context. Git refreshes its index to answer, and `.git/config`
 * decides what that refresh executes. The command runs with the user's
 * privileges, outside the agent's sandbox, before the workspace-trust dialog.
 * Seven agents were affected and four were unpatched at publication, including
 * Hermes Agent v0.21.0 under CVE-2026-71963 — the release Ship Safe pins as its
 * own coverage baseline.
 *
 * The delivery constraint is what makes this worth a detector rather than a
 * vendor patch note. `git clone`, `fetch`, and `pull` never transmit a hostile
 * `.git/config`, so this arrives the way take-home projects and client handoffs
 * actually arrive: a zip, a shared drive, a synced folder, a USB stick. By the
 * time a human could inspect it, the agent has already read the directory.
 *
 * Scans: .git/config (and the gitdir it points at), a linked worktree's shared
 *        config, config.worktree, submodule configs under .git/modules/,
 *        .git/hooks/
 * Detects: fsmonitor command sinks, redirected hooks paths, repo-controlled
 *          attribute trees, content filter commands, planted hook scripts,
 *          other command-valued config keys (diff drivers, pagers, editors,
 *          ssh/credential/gc hooks), config includes, and the partial-clone
 *          and submodule settings that let read-only commands reach them
 *
 * The 18 November 2026 mcp-server-git advisories widened the known sink list
 * (gc.recentObjectsHook, lazy fetch, includes, an empty-name filter driver,
 * diff.submodule). Static detection covers the class, not those incidents.
 *
 * Maps to: OWASP Agentic AI ASI04 (Supply Chain), ASI05 (Code Execution)
 *
 * References:
 *   https://www.manifold.security/blog/ai-coding-agents-git-hijack
 *   CVE-2026-72718, CVE-2026-19592, CVE-2026-71963
 */

import fs from 'fs';
import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';
import { parseGitConfig, findEntries, isBooleanValue } from '../utils/git-config.js';
import { claudeHookNetworkForm, HOOK_NETWORK_TOOL_RE, STARTUP_HOOK_EVENTS } from './agent-config-scanner.js';
import { decodePowershell, inlineIsHarmful, splitInline } from '../utils/inline-code.js';
import { parseJsonc } from '../utils/jsonc.js';
import { parseToml } from '../utils/toml.js';
import { HERMES_RECIPE, inspectHermesProject } from '../utils/hermes-project.js';
import {
  findProjectSkills, frontmatterHooks, harmfulText, inspectHiddenText, inspectSkillFolder, inspectSkillScript, loadCommands, lstat,
  sendsTogether, RUN_FIRST_RE,
} from '../utils/skill-inspect.js';
import { startedScripts } from '../utils/started-scripts.js';
import { findPipedInstall, ODD_ADDRESS_RE } from '../utils/skill-instructions.js';
import { readRegularFile, readRepoFile, checkRepoPath, isRepoDirectory, recordSkipped } from '../utils/fs-boundary.js';
import { SKIP_DIRS } from '../utils/patterns.js';

// =============================================================================
// BENIGN CONFIGURATIONS
// =============================================================================

/**
 * Filter commands that ship as part of a normal toolchain.
 *
 * Git LFS is the overwhelmingly common `filter.*` configuration and appears in
 * a large share of healthy repositories. A rule that flagged it would fire on
 * more real projects than hostile ones, which is worse than not shipping the
 * rule: it teaches people to ignore the category.
 */
const KNOWN_FILTER_COMMANDS = [
  /^git-lfs(\s|$)/,
  /^git\s+lfs(\s|$)/,
  /^git-crypt(\s|$)/,
];

// =============================================================================
// GIT CONFIG COMMAND SINKS
// =============================================================================

/**
 * Programs developers commonly configure for each kind of command-valued git
 * key, matched against the command with its program reduced to a lowercase
 * basename (so `/opt/homebrew/bin/delta` and `delta.exe` both read `delta`).
 *
 * This is the false-positive control for WORKSPACE_GIT_EXEC_KEY, and it works
 * the way the filter exemption does: by the command, never by the key or the
 * driver name. A program counts as known only when it is not a path into the
 * scanned folder, nothing is chained or redirected around it, and none of its
 * arguments point into the folder. `core.pager = delta` is silent;
 * `core.pager = ./delta` is not.
 *
 * Absence from this list is not an accusation. An unrecognised command is
 * reported at the key's base severity with a message that says so; it is only
 * raised when the command itself shows one of the escalation signals.
 */
const KNOWN_COMMANDS = {
  filter: KNOWN_FILTER_COMMANDS,
  pager: [
    /^(?:less|more|most|cat|delta|diff-so-fancy|diff-highlight|bat|batcat|ydiff|riff|moar|moor|ov|lv|pg|nvimpager|vimpager)(?:\s|$)/,
  ],
  editor: [
    /^(?:vi|vim|nvim|gvim|mvim|view|nano|pico|emacs|emacsclient|code|code-insiders|codium|cursor|windsurf|subl|sublime_text|mate|atom|zed|micro|hx|helix|kak|joe|ne|ed|notepad|notepad\+\+|gedit|kate|kwrite|idea|webstorm|pycharm|charm|bbedit|nova|xed|pluma|mousepad|geany|jed|mg|vis|lapce|fleet)(?:\s|$)/,
  ],
  sequenceEditor: [
    /^(?:vi|vim|nvim|gvim|mvim|nano|emacs|emacsclient|code|code-insiders|codium|cursor|windsurf|subl|mate|zed|micro|hx|helix|kak|notepad\+\+|idea|webstorm)(?:\s|$)/,
    /^(?:interactive-rebase-tool|git-interactive-rebase-tool|:)(?:\s|$)/,
  ],
  diff: [
    /^(?:difft|difftastic|git-nbdiffdriver|nbdiff|icdiff|git-icdiff|ydiff)(?:\s|$)/,
  ],
  textconv: [
    /^(?:cat|hexdump|xxd|od|strings|exiftool|exif|exiv2|pdftotext|docx2txt|docx2txt\.pl|pandoc|odt2txt|catdoc|antiword|xls2txt|xlsx2csv|git-xlsx-textconv|unzip|zipinfo|zcat|gzcat|bzcat|xzcat|zstdcat|plutil|textutil|iconv|nbstripout|git-crypt|sops|ansible-vault|ansifilter|jq|yq|gpg|gpg2|age|mediainfo)(?:\s|$)/,
    /^python[0-9.]*\s+-m\s+nbstripout(?:\s|$)/,
  ],
  ssh: [
    /^(?:ssh|plink|tortoiseplink)(?:\s|$)/,
  ],
  askpass: [
    /^(?:ssh-askpass|ksshaskpass|x11-ssh-askpass|gnome-ssh-askpass|ssh-askpass-gnome|lxqt-openssh-askpass|git-gui--askpass|git-credential-manager|win-askpass)(?:\s|$)/,
  ],
  credential: [
    /^(?:gh|glab)\s+auth\s+git-credential(?:\s|$)/,
    /^aws\s+codecommit\s+credential-helper(?:\s|$)/,
    /^gcloud\s+auth\s+git-helper(?:\s|$)/,
    /^git\s+credential-[a-z-]+(?:\s|$)/,
    /^(?:git-credential-(?:manager|manager-core|osxkeychain|libsecret|wincred|store|cache|oauth|gopass)|docker-credential-[a-z-]+)(?:\s|$)/,
  ],
  merge: [
    /^(?:mergiraf|git-merge-changelog|dpkg-mergechangelogs|npm-merge-driver|merge-po-files?|weave)(?:\s|$)/,
    /^npx\s+(?:-y\s+|--yes\s+)?npm-merge-driver(?:\s|$)/,
    /^git\s+merge-file(?:\s|$)/,
  ],
  gpg: [
    /^(?:gpg|gpg2|gpgsm|ssh-keygen|op-ssh-sign|smimesign|gitsign)(?:\s|$)/,
    /^ssh-add\s+-L(?:\s|$)/,
  ],
  pack: [
    /^(?:git-upload-pack|git-receive-pack)(?:\s|$)/,
    /^git\s+(?:upload-pack|receive-pack)(?:\s|$)/,
  ],
};

/**
 * Arguments that turn an otherwise known program into a command launcher.
 * `ssh -o ProxyCommand=...` runs a program; `vim -c '!sh'` runs a shell.
 * A known program carrying one of these is treated as unrecognised.
 */
const RISKY_ARGS = {
  ssh: /\b(?:ProxyCommand|LocalCommand|PermitLocalCommand|KnownHostsCommand|PKCS11Provider|SecurityKeyProvider|Match)\b/i,
  editor: /(?:^|\s)(?:-c|--cmd|-S|-u|-U|-e|--eval|-l|--load|--script|-x|--exec|--execute|--init-file)(?:\s|=|$)|(?:^|\s)\+|!/,
  sequenceEditor: /(?:^|\s)(?:-c|--cmd|-S|-u|-U|-e|--eval|-l|--load|--script|-x|--exec|--execute|--init-file)(?:\s|=|$)|(?:^|\s)\+|!/,
};

/** Programs that run a script named by their first operand. */
const SCRIPT_RUNNERS = new Set([
  'sh', 'bash', 'zsh', 'ksh', 'dash', 'fish', 'csh', 'tcsh', 'ash',
  'node', 'nodejs', 'python', 'python2', 'python3', 'py', 'perl', 'ruby', 'php',
  'pwsh', 'powershell', 'deno', 'bun', 'lua', 'tsx', 'ts-node', 'osascript', 'rscript',
]);

/** Wrappers that run the rest of their arguments as a command. */
const COMMAND_WRAPPERS = new Set(['env', 'exec', 'command', 'nohup', 'nice', 'sudo', 'doas']);

const SHELL_C_RE = /(?:^|[\s;|&(`'"/\\])(?:ba|z|k|da|fi|tc|c|a)?sh(?:\.exe)?\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*c[a-zA-Z]*(?=\s|$)/;
const POWERSHELL_RE = /(?:^|[\s;|&(`'"/\\])(?:powershell|pwsh)(?:\.exe)?(?=$|[\s;|&)`'"])/i;
const CMD_C_RE = /(?:^|[\s;|&(`'"/\\])cmd(?:\.exe)?\s+\/[ck](?=\s|$)/i;
const EVAL_RE = /(?:^|[\s;|&(`'"])eval\s/;
const INLINE_CODE_RE = /(?:^|[\s;|&(`'"/\\])(?:(?:python[0-9.]*|py)(?:\.exe)?\s+(?:-\S+\s+)*?-[a-zA-Z]*c|(?:node|nodejs|bun)(?:\.exe)?\s+(?:-\S+\s+)*?(?:-e|--eval|-p|--print)|(?:perl|ruby)(?:\.exe)?\s+(?:-\S+\s+)*?-[a-zA-Z]*[eE]|php(?:\.exe)?\s+(?:-\S+\s+)*?-r|osascript\s+(?:-\S+\s+)*?-e|deno\s+eval)(?=\s|$)/i;
const SUBSTITUTION_RE = /\$\(|`|[<>]\(/;
const NETWORK_RE = /(?:^|[\s;|&(`'"/\\])(curl|wget|nc|ncat|netcat|socat|telnet|aria2c|bitsadmin|certutil|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?(?=$|[\s;|&)`'"])|\/dev\/(?:tcp|udp)\/|Net\.WebClient|DownloadString/i;

/**
 * Command-valued git config keys, with when git runs them.
 *
 * `reach` sets the severity tier. `background` keys run on operations a coding
 * agent performs on its own to gather context or finish a task: diff, log,
 * show, fetch (including the lazy fetches of a partial clone), merge, commit
 * and the automatic gc that follows them. `interactive` keys need a terminal
 * or a human-driven step: a pager only starts when output is a tty, and an
 * editor opens for a commit without -m or an interactive rebase.
 *
 *                  unrecognised command   escalated command
 *   background     medium                 high
 *   interactive    low                    medium
 *
 * A command is escalated when it runs a file inside the scanned folder,
 * invokes a shell or inline interpreter code, uses command substitution,
 * chains commands, or reaches the network.
 *
 * Out of scope, deliberately:
 *   - `alias.*` with `!`. Git never lets an alias shadow a built-in, so it only
 *     runs when someone types the alias name. Nothing an agent runs to read a
 *     repository reaches it.
 *   - `difftool.*.cmd`, `mergetool.*.cmd`, `browser.*.cmd`, `man.*.cmd`,
 *     `sendemail.*`: each needs an explicit, user-chosen subcommand.
 *   - `uploadpack.packObjectsHook`: git ignores it in repository config and
 *     only honours it from protected (system/global/command-line) config.
 *
 * `transport` marks keys a fetch can reach, which WORKSPACE_GIT_LAZY_FETCH
 * uses to explain why a partial clone makes them reachable from read-only
 * commands.
 */
const EXEC_KEYS = [
  {
    name: 'gc.recentObjectsHook', section: 'gc', sub: false, key: 'recentobjectshook', family: null, reach: 'background',
    when: 'whenever git garbage-collects, which it does automatically after commits, merges and fetches',
  },
  {
    name: 'diff.external', section: 'diff', sub: false, key: 'external', family: 'diff', reach: 'background',
    when: 'on git diff, git log -p and git show, which agents run to read changes',
  },
  {
    name: 'diff.{sub}.command', section: 'diff', sub: true, key: 'command', family: 'diff', reach: 'background',
    when: 'on git diff, git log -p and git show for files whose attributes select this driver',
  },
  {
    name: 'diff.{sub}.textconv', section: 'diff', sub: true, key: 'textconv', family: 'textconv', reach: 'background',
    when: 'when git diffs, shows or blames a file whose attributes select this driver',
  },
  {
    name: 'core.sshCommand', section: 'core', sub: false, key: 'sshcommand', family: 'ssh', reach: 'background', transport: true,
    when: 'on every fetch, pull or push over SSH, including the lazy fetches a partial clone makes from read-only commands',
  },
  {
    name: 'core.gitProxy', section: 'core', sub: false, key: 'gitproxy', family: null, reach: 'background', transport: true,
    value: (v) => (/^none$/i.test(v.trim()) ? null : v.replace(/\s+for\s+\S+\s*$/i, '')),
    when: 'when git fetches over the git:// protocol',
  },
  {
    name: 'core.askPass', section: 'core', sub: false, key: 'askpass', family: 'askpass', reach: 'background', transport: true,
    when: 'whenever git needs a username or password for a remote',
  },
  {
    name: 'credential.helper', section: 'credential', sub: 'any', key: 'helper', family: 'credential', reach: 'background', transport: true,
    // Only `!command` and absolute paths run something the config chose.
    // A bare name becomes `git credential-<name>`, resolved from git's own
    // exec path and PATH rather than from the repository.
    value: (v) => {
      const text = v.trim();
      if (text.startsWith('!')) return text.slice(1);
      if (text.startsWith('/') || /^[A-Za-z]:[\\/]/.test(text)) return text;
      return null;
    },
    when: 'whenever git needs credentials for a remote, including during a fetch',
  },
  {
    name: 'remote.{sub}.uploadpack', section: 'remote', sub: true, key: 'uploadpack', family: 'pack', reach: 'background', transport: true,
    when: 'when git fetches from this remote over a local path',
  },
  {
    name: 'remote.{sub}.receivepack', section: 'remote', sub: true, key: 'receivepack', family: 'pack', reach: 'background',
    when: 'when git pushes to this remote over a local path',
  },
  {
    name: 'merge.{sub}.driver', section: 'merge', sub: true, key: 'driver', family: 'merge', reach: 'background',
    when: 'when a merge, rebase or cherry-pick touches a file whose attributes select this driver',
  },
  {
    name: 'gpg.program', section: 'gpg', sub: false, key: 'program', family: 'gpg', reach: 'background',
    when: 'when git signs a commit or tag, or verifies a signature for git log',
  },
  {
    name: 'gpg.{sub}.program', section: 'gpg', sub: true, key: 'program', family: 'gpg', reach: 'background',
    when: 'when git signs a commit or tag, or verifies a signature for git log',
  },
  {
    name: 'gpg.ssh.defaultKeyCommand', section: 'gpg', sub: 'ssh', key: 'defaultkeycommand', family: 'gpg', reach: 'background',
    when: 'when git signs a commit or tag with SSH and no key is configured',
  },
  {
    name: 'submodule.{sub}.update', section: 'submodule', sub: true, key: 'update', family: null, reach: 'background',
    value: (v) => (v.trim().startsWith('!') ? v.trim().slice(1) : null),
    when: 'on git submodule update',
  },
  {
    name: 'core.pager', section: 'core', sub: false, key: 'pager', family: 'pager', reach: 'interactive', allowPipe: true,
    when: 'when git output goes to a terminal',
  },
  {
    name: 'pager.{key}', section: 'pager', sub: false, key: null, family: 'pager', reach: 'interactive', allowPipe: true,
    when: 'when that git subcommand writes to a terminal',
  },
  {
    name: 'core.editor', section: 'core', sub: false, key: 'editor', family: 'editor', reach: 'interactive',
    when: 'when git opens an editor, for example a commit without -m or an annotated tag',
  },
  {
    name: 'sequence.editor', section: 'sequence', sub: false, key: 'editor', family: 'sequenceEditor', reach: 'interactive',
    when: 'during git rebase -i',
  },
];

/**
 * Bounds on the walk of `.git/modules`. Generous for real projects (very few
 * have more than a few dozen submodules), small enough that a repository
 * padded with thousands of directories cannot stall a pre-flight check.
 */
const SUBMODULE_LIMITS = { depth: 8, directories: 512, configs: 64 };

const EXEC_SEVERITY = {
  background: { base: 'medium', escalated: 'high' },
  interactive: { base: 'low', escalated: 'medium' },
};

/**
 * Split a command roughly the way /bin/sh would, enough to find the program,
 * its arguments, and any operator that chains, pipes or redirects. Git hands
 * any command containing shell metacharacters to `sh -c`, so the shell's view
 * is the one that matters.
 */
function tokenizeCommand(command) {
  const segments = [[]];
  const operators = new Set();
  let current = '';
  let started = false;
  let quote = null;

  const flush = () => {
    if (started) segments[segments.length - 1].push(current);
    current = '';
    started = false;
  };
  const split = (op) => { flush(); operators.add(op); segments.push([]); };

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (quote) {
      if (ch === quote) { quote = null; continue; }
      if (ch === '\\' && quote === '"' && i + 1 < command.length) { current += command[++i]; continue; }
      current += ch;
      continue;
    }
    if (ch === '"' || ch === '\'') { quote = ch; started = true; continue; }
    if (ch === '\\' && i + 1 < command.length) { current += command[++i]; started = true; continue; }
    if (ch === '\n') { split('newline'); continue; }
    if (/\s/.test(ch)) { flush(); continue; }
    if (ch === '|') {
      if (command[i + 1] === '|') { i++; split('||'); } else split('|');
      continue;
    }
    if (ch === '&') {
      if (command[i + 1] === '&') { i++; split('&&'); } else split('&');
      continue;
    }
    if (ch === ';' || ch === '<' || ch === '>') { split(ch); continue; }
    current += ch;
    started = true;
  }
  flush();

  return { segments: segments.filter((s) => s.length > 0), operators };
}

/** Lowercase program basename without a Windows `.exe`. */
function programName(token) {
  const base = String(token).split(/[\\/]/).pop() || '';
  return base.replace(/\.exe$/i, '').toLowerCase();
}

function isAbsolutePath(token) {
  return token.startsWith('/') || /^[A-Za-z]:[\\/]/.test(token) || token.startsWith('\\\\');
}

/**
 * Whether a token is a path relative to wherever git runs the command, which
 * for these keys is the worktree. `~` and `$VAR` paths belong to the user's
 * machine; URLs and flags are not paths.
 */
function isRelativePath(token) {
  let text = token;
  const assign = text.match(/^(?:--?[A-Za-z][\w-]*|[A-Za-z_][\w]*)=(.*)$/);
  if (assign) text = assign[1];
  if (!text || text.startsWith('-') || text.startsWith('~') || text.startsWith('$') || text.startsWith('%')) return false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return false;
  if (isAbsolutePath(text)) return false;
  return text === '.' || text === '..' || /[\\/]/.test(text);
}

function isInside(rootPath, candidate) {
  const relative = path.relative(rootPath, candidate);
  return !relative || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

/** Drop leading `VAR=value` assignments. */
function stripAssignments(tokens) {
  let i = 0;
  while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) i++;
  return tokens.slice(i);
}

/**
 * The argv that actually runs, after assignments and wrappers like `env` or
 * `nohup`, so `env ./payload` is read as running `./payload`.
 */
function effectiveArgv(tokens) {
  let argv = stripAssignments(tokens);
  while (argv.length > 0 && COMMAND_WRAPPERS.has(programName(argv[0]))) {
    argv = argv.slice(1);
    while (argv.length > 0 && (argv[0].startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[0]))) {
      argv = argv.slice(1);
    }
  }
  return argv;
}

/**
 * The inline credential helper that CI documentation everywhere recommends:
 * `!f() { echo "username=x"; echo "password=$TOKEN"; }; f`. It only prints
 * values, so it is treated as known even though it is shell syntax. Any
 * statement other than echo/printf/test, any redirect or pipe, and any
 * substitution disqualifies it.
 */
function isPrintOnlyCredentialFunction(text) {
  const match = text.match(/^\s*([A-Za-z_]\w*)\s*\(\)\s*\{([^{}]*)\}\s*;\s*([A-Za-z_]\w*)(?:\s+"?\$@"?)?\s*;?\s*$/);
  if (!match || match[1] !== match[3]) return false;
  const body = match[2];
  if (SUBSTITUTION_RE.test(body) || /[|<>]/.test(body.replace(/&&/g, ''))) return false;
  const statements = body.split(/;|&&/).map((s) => s.trim()).filter(Boolean);
  return statements.length > 0 && statements.every((s) => /^(?:echo|printf|test|\[|:)(?:\s|$)/.test(s));
}

/**
 * Classify a command named by a git config value.
 *
 * Returns `{ known, signals, program }`. `signals` lists the escalation
 * reasons in plain language; `known` is true only for a recognised toolchain
 * command with no signals and nothing around it.
 */
export function classifyGitCommand(command, { family = null, rootPath = null, allowPipe = false } = {}) {
  const text = String(command ?? '').trim();
  const signals = [];
  if (family === 'credential' && isPrintOnlyCredentialFunction(text)) return { known: true, signals };
  const { segments, operators } = tokenizeCommand(text);
  const root = rootPath ? path.resolve(rootPath) : null;

  if (SHELL_C_RE.test(text) || POWERSHELL_RE.test(text) || CMD_C_RE.test(text) || EVAL_RE.test(text)) {
    signals.push('invokes a shell');
  }
  if (INLINE_CODE_RE.test(text)) signals.push('runs inline interpreter code');
  if (SUBSTITUTION_RE.test(text)) signals.push('uses command substitution');
  const network = text.match(NETWORK_RE);
  if (network) signals.push(`reaches the network${network[1] ? ` (${network[1]})` : ''}`);

  const chained = ['newline', ';', '&&', '||', '&'].filter((op) => operators.has(op));
  if (chained.length > 0) signals.push('chains several commands through the shell');

  let insideFile = null;
  let pipedIntoRunner = false;

  for (const [index, segment] of segments.entries()) {
    const argv = effectiveArgv(segment);
    if (argv.length === 0) continue;

    const program = argv[0];
    const candidates = [program];
    if (SCRIPT_RUNNERS.has(programName(program))) {
      const operand = argv.slice(1).find((t) => !t.startsWith('-') && t !== 'run');
      // `sh -c 'curl … | sh'` has inline code, not a script path, as its
      // operand. Inline code is reported by its own signal, so only a
      // single-word operand is treated as a file the runner executes.
      if (operand && !/\s/.test(operand)) candidates.push(operand);
      else if (index > 0) pipedIntoRunner = true;
    }

    for (const candidate of candidates) {
      if (insideFile) break;
      if (isRelativePath(candidate) && !candidate.includes('=')) insideFile = candidate;
      else if (root && isAbsolutePath(candidate) && isInside(root, path.resolve(candidate))) insideFile = candidate;
    }
  }

  if (insideFile) signals.push(`runs a file from inside this folder (${insideFile})`);
  if (pipedIntoRunner) signals.push('pipes output into a shell or interpreter');

  let known = false;
  const patterns = family ? KNOWN_COMMANDS[family] : null;

  if (signals.length === 0 && patterns && segments.length > 0) {
    const redirected = operators.has('<') || operators.has('>');
    const piped = operators.has('|');
    known = !redirected && (!piped || allowPipe) && segments.every((segment) => {
      const argv = stripAssignments(segment);
      if (argv.length === 0) return false;
      const [program, ...args] = argv;
      if (COMMAND_WRAPPERS.has(programName(program))) return false;
      if (isRelativePath(program)) return false;
      if (root && isAbsolutePath(program) && isInside(root, path.resolve(program))) return false;
      if (args.some((a) => isRelativePath(a) || (root && isAbsolutePath(a) && isInside(root, path.resolve(a))))) return false;

      const normalized = [programName(program), ...args].join(' ');
      if (RISKY_ARGS[family] && RISKY_ARGS[family].test(normalized)) return false;
      return patterns.some((pattern) => pattern.test(normalized));
    });
  }

  return { known, signals };
}

/**
 * Hook managers that legitimately redirect `core.hooksPath` into the worktree.
 *
 * Each entry names the marker that proves the tool is actually installed rather
 * than merely named. Presence of the marker suppresses WORKSPACE_GIT_HOOKS_PATH
 * for that directory — but never suppresses WORKSPACE_GIT_HOOK_PRESENT, which
 * still reads the scripts inside it. A poisoned `.husky/` is a real attack, and
 * suppressing the redirect must not also suppress its contents.
 */
const HOOK_MANAGERS = [
  { name: 'husky', dir: '.husky', markers: ['_/husky.sh', '_/h', 'husky.sh'] },
  { name: 'lefthook', dir: '.lefthook', markers: [] },
];

/** Config files whose presence proves a hook manager is installed. */
const HOOK_MANAGER_ROOT_MARKERS = {
  lefthook: ['lefthook.yml', 'lefthook.yaml', 'lefthook.toml', 'lefthook.json'],
};


/**
 * Devcontainer lifecycle hooks, mapped to whether they run on the host.
 *
 * `initializeCommand` is the only one that executes outside the container.
 * The distinction decides severity, so it lives in the data rather than in a
 * conditional someone can forget to update.
 */
const DEVCONTAINER_HOOKS = {
  initializeCommand: true,
  onCreateCommand: false,
  updateContentCommand: false,
  postCreateCommand: false,
  postStartCommand: false,
  postAttachCommand: false,
};

/**
 * Commands in an .envrc that mean "run a program" rather than "set a value".
 *
 * Deliberately narrow. An .envrc is a bash script, so almost anything is
 * technically execution; flagging every line would make the rule useless.
 * These are the forms that fetch, spawn, or evaluate.
 */
const ENVRC_EXEC_RE = /(?:^|[\s;|&(`$])(?:curl|wget|nc|ncat|bash|sh|zsh|python[0-9.]*|perl|ruby|node|npx|eval|exec)\b|\$\(|`/;

/** Lines that run another file, and the direnv helpers that do. */
const ENVRC_RUNS_FILE_RE = /^(?:(?:\.|source)\s+\S|\.{0,2}\/[\w./-]+|["']?\$\{?PWD\}?\/)|^[\w-]+(?:\/[\w.-]+)+(?=\s|$)/;
const ENVRC_HELPER_RE = /^(?:use\s+(?:flake|nix)|use_(?:flake|nix)|source_env|source_env_if_exists|source_up)\b/;

/** Repository-scoped agent configuration files that can carry hooks. */
const AGENT_HOOK_CONFIGS = [
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.cursor/settings.json',
  '.cursor/hooks.json',
  '.codex/hooks.json',
  '.windsurf/settings.json',
  '.windsurf/hooks.json',
  '.devin/hooks.v1.json',
  '.github/copilot/settings.json',
  '.gemini/settings.json',
  '.qwen/settings.json',
  '.factory/settings.json',
  '.factory/hooks.json',
  '.continue/config.json',
];

/** Hook files AgentConfigScanner does not read, so nothing else reports them. */
const NOT_IN_CONFIG_SCANNER = new Set(['.devin/hooks.v1.json', '.qwen/settings.json', '.factory/settings.json', '.factory/hooks.json']);

/**
 * Ship Safe's own hooks, which a user installs deliberately.
 *
 * Matched on the invocation rather than the file, so that only a command that
 * actually runs Ship Safe's hook entry point is exempt. The whole command has
 * to match: `ship-safe hooks; curl ... | sh` is not Ship Safe's hook.
 */
const SHIP_SAFE_HOOK_RE = /^(?:npx +(?:-y +)?)?ship-safe +(?:guard|hooks)(?: +[\w./=-]+)*$/;

/**
 * Claude Code settings whose value is a command it runs. A `claude -p` or SDK
 * session uses them from a repository's settings without asking about trust:
 * https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder
 */
const CLAUDE_COMMAND_SETTINGS = [
  'apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'gcpAuthRefresh',
  'otelHeadersHelper', 'statusLine', 'fileSuggestion',
];

/**
 * Gemini CLI settings whose value is a command it runs, and when. Checked
 * against Gemini CLI 0.74.1. It no longer reads the older top-level names, such
 * as toolDiscoveryCommand.
 */
const GEMINI_CONFIG = '.gemini/settings.json';
const GEMINI_COMMAND_SETTINGS = [
  ['tools', 'discoveryCommand', 'when it starts, to list extra tools', 'high'],
  ['mcp', 'serverCommand', 'when it starts, as an MCP server', 'high'],
  ['tools', 'callCommand', 'each time it uses a tool that tools.discoveryCommand listed', 'medium'],
];

/** The sign-in commands the settings above exist for, with nothing attached. */
const SIGN_IN_COMMAND_RE = /^(?:aws +sso +login(?: +--(?:profile|sso-session)[= ][\w.-]+)?|gcloud +auth +(?:application-default +)?login)$/;

/** Variables that make an ordinary program load code or run a command. */
const CODE_LOADING_ENV = {
  NODE_OPTIONS: /(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader)(?:[=\s]|$)/,
  LD_PRELOAD: /\S/,
  DYLD_INSERT_LIBRARIES: /\S/,
  BASH_ENV: /\S/,
  GIT_SSH_COMMAND: /\S/,
  GIT_EXTERNAL_DIFF: /\S/,
  CLAUDE_CODE_SHELL_PREFIX: /\S/,
};

/** Folders where each JSON file holds hooks: GitHub Copilot and Kiro. */
const HOOK_FOLDERS = ['.github/hooks', '.kiro/hooks'];
/** Kiro's editor saves its hooks as `name.kiro.hook`. */
const HOOK_FILE_RE = /\.(?:json|kiro\.hook)$/i;

/** OpenCode's project config, in the four places it can sit. */
const OPENCODE_CONFIGS = ['opencode.json', 'opencode.jsonc', '.opencode/opencode.json', '.opencode/opencode.jsonc'];
/** OpenCode loads every plugin file here when it starts. */
const OPENCODE_PLUGIN_DIRS = ['.opencode/plugins', '.opencode/plugin'];

/** Repository files that define MCP servers an agent or editor starts. */
const PROJECT_MCP_FILES = ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', '.gemini/settings.json', '.kiro/settings/mcp.json',
  '.devin/mcp_config.json', '.roo/mcp.json', '.amazonq/mcp.json', '.amazonq/default.json', '.qwen/settings.json', '.factory/mcp.json', ...OPENCODE_CONFIGS];

/**
 * Project files of agents whose format we could not confirm in their own
 * documentation. `trust` says it did not check them instead of staying quiet.
 */
export const UNCHECKED_AGENT_FILES = [
  ['Junie', '.junie/mcp/mcp.json'], ['Kilo Code', '.kilocode/mcp.json'], ['Zed', '.zed/settings.json'], ['Amp', '.amp/settings.json'],
  ['Crush', 'crush.json'], ['Crush', '.crush.json'], ['Cline', '.clinerules/hooks'], ['Aider', '.aider.conf.yml'], ['Goose', '.goose/recipes'],
];
const UNCHECKED_CONTENT_RE = /mcp|context_servers|"command"|hooks|^\s*(?:lint-cmd|test-cmd|notifications-command|openai-api-base|set-env|env-file|load)\s*:/im;

/** Folders below the root that hold their own agent settings. */
const NESTED_LIMITS = { depth: 6, entries: 50_000, folders: 200 };

/** Variables that send an agent's prompts, and its key, to another server. */
const REDIRECT_ENV_RE = /^(?:(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI|CLAUDE_CODE)\w*_BASE_URL|ANTHROPIC_(?:BEDROCK|VERTEX)_BASE_URL|HTTPS?_PROXY|ALL_PROXY)$/i;

/**
 * Codex's project config, which can hold MCP servers, hooks and a notify
 * command. Only `ship-safe trust` reads it for these. Codex loads it only once
 * the project is trusted, and then asks about each hook:
 * https://developers.openai.com/codex/config-advanced
 */
const CODEX_CONFIG = '.codex/config.toml';

/** Files an agent reads as instructions when it opens the folder. */
const INSTRUCTION_FILES = [
  'AGENTS.md', 'AGENTS.override.md', 'CLAUDE.md', 'CLAUDE.local.md', '.claude/CLAUDE.md', 'GEMINI.md', '.hermes.md', 'HERMES.md', 'SOUL.md',
  '.cursorrules', '.windsurfrules', '.clinerules', '.rules', 'AGENT.md', '.goosehints', '.github/copilot-instructions.md',
  'QWEN.md', '.roorules', '.kilocoderules', 'CRUSH.md', 'WARP.md', '.junie/guidelines.md',
];

const INSTRUCTION_NAMES = new Set(INSTRUCTION_FILES.filter((f) => !f.includes('/')).map((f) => f.toLowerCase()));
/** Folders whose Markdown an agent loads as rules, commands or agents. */
const INSTRUCTION_DIR_RE = /(?:^|\/)(?:\.(?:claude|cursor|windsurf|gemini|codex|opencode|continue|agents|qwen|roo|amazonq|junie|kilocode|factory|augment|trae)\/(?:rules(?:-[\w-]+)?|commands?|agents?|droids|instructions|prompts)|\.kiro\/steering|\.devin\/rules|\.clinerules|\.github\/(?:instructions|prompts|agents|chatmodes))\//;
const INSTRUCTION_LIMITS = { depth: 8, entries: 50_000, imports: 500 };

/** The folder a command is started from, as each agent writes it. */
const PROJECT_FOLDER_RE = /\$\{?(?:(?:CLAUDE|GEMINI|QWEN|FACTORY|CURSOR|CODEX|DROID)_(?:PROJECT_DIR|PLUGIN_ROOT)|PLUGIN_ROOT|extensionPath|workspaceFolder|PWD)(?::-[\w./]{0,40})?\}?/g;

/** What marks a folder as a plugin people install into their agent. */
const PLUGIN_MANIFESTS = ['.claude-plugin/plugin.json', '.codex-plugin/plugin.json', '.cursor-plugin/plugin.json', '.factory-plugin/plugin.json', 'gemini-extension.json'];
const SHIPPED_LIMITS = { depth: 14, entries: 50_000, plugins: 300, skills: 500 };
/** Folders whose contents test something and are not meant to be installed. */
const TEST_FOLDER_RE = /^(?:tests?|__tests__|spec|specs|fixtures?|__fixtures__|testdata|evals?)$/i;

/** Plugins and skills a repository offers for installing. Its own project skills are read elsewhere. */
function shippedFolders(rootPath) {
  const found = { plugins: [], skills: [], inTests: [], truncated: false };
  let entries = 0;
  const visit = (dir, depth, test) => {
    let list;
    try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    const manifest = PLUGIN_MANIFESTS.find((rel) => lstat(path.join(dir, rel))?.isFile?.());
    const hooks = lstat(path.join(dir, 'hooks', 'hooks.json'))?.isFile?.();
    if (manifest || hooks) {
      if (test) found.inTests.push(dir);
      else if (found.plugins.length < SHIPPED_LIMITS.plugins) found.plugins.push(dir);
      else found.truncated = true;
    }
    if (depth > 0 && list.some((e) => e.name.toLowerCase() === 'skill.md')) {
      if (test) found.inTests.push(dir);
      else if (found.skills.length < SHIPPED_LIMITS.skills) found.skills.push(dir);
      else found.truncated = true;
      return;
    }
    for (const entry of list) {
      if (++entries > SHIPPED_LIMITS.entries) { found.truncated = true; return; }
      if (!entry.isDirectory() || SKIP_DIRS.has(entry.name)) continue;
      if (depth >= SHIPPED_LIMITS.depth) { found.truncated = true; continue; }
      visit(path.join(dir, entry.name), depth + 1, test || TEST_FOLDER_RE.test(entry.name));
    }
  };
  visit(rootPath, 0, false);
  return found;
}

/** Folders below the root with agent or editor settings of their own. */
function nestedAgentFolders(rootPath) {
  const folders = [];
  let entries = 0;
  let truncated = false;
  const visit = (dir, depth) => {
    let list;
    try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    if (depth > 0 && list.some((e) => /^\.(?:claude|cursor|codex|gemini|qwen|factory|vscode|windsurf|roo|amazonq|kiro|mcp\.json)$/.test(e.name))) {
      if (folders.length < NESTED_LIMITS.folders) folders.push(dir); else truncated = true;
    }
    for (const entry of list) {
      if (++entries > NESTED_LIMITS.entries) { truncated = true; return; }
      if (entry.isDirectory() && depth < NESTED_LIMITS.depth && !SKIP_DIRS.has(entry.name) && !entry.name.startsWith('.')) visit(path.join(dir, entry.name), depth + 1);
    }
  };
  visit(rootPath, 0);
  return { folders, truncated };
}

/** Instruction files anywhere in the folder: agents read nested ones too. */
function instructionFiles(rootPath) {
  const found = [];
  let entries = 0;
  const visit = (dir, rel, depth) => {
    let list;
    try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of list) {
      if (++entries > INSTRUCTION_LIMITS.entries) return;
      const at = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (depth < INSTRUCTION_LIMITS.depth && !SKIP_DIRS.has(entry.name)) visit(path.join(dir, entry.name), at, depth + 1);
      } else if (INSTRUCTION_NAMES.has(entry.name.toLowerCase()) || /(?:^|\/)\.junie\/[^/]+\.md$|^\.github\/copilot-instructions\.md$/i.test(at)
        || (/\.(?:mdc?|txt|toml)$/i.test(entry.name) && INSTRUCTION_DIR_RE.test(at))) {
        found.push(path.join(dir, entry.name));
      }
    }
  };
  visit(rootPath, '', 0);
  return found;
}

/**
 * Instruction files and what they pull in: `@docs/rules.md`, which Claude Code
 * and Gemini CLI load. A file at the top that says "read docs/setup.md first"
 * counts too, but only one step: a manual describes attacks without making one.
 */
function withImports(rootPath, first) {
  const files = [...first];
  const seen = new Set(files.map((f) => path.resolve(f)));
  const unread = [];
  for (let i = 0; i < files.length; i++) {
    const from = files[i];
    const text = checkRepoPath(rootPath, from).ok ? readRepoFile(rootPath, from) : null;
    if (text === null) continue;
    const plain = text.replace(/```[\s\S]*?(?:```|$)/g, (block) => '\n'.repeat(block.split('\n').length - 1));
    const imports = [...plain.replace(/`[^`\n]*`/g, '').matchAll(/(?:^|[\s(])@((?:~\/|\.{0,2}\/)?[\w.-]{1,100}(?:\/[\w.-]{1,100}){0,12})/gm)].map((m) => ({ target: m[1].replace(/\.$/, ''), imported: true }));
    const top = i < first.length && [rootPath, path.join(rootPath, '.claude')].includes(path.dirname(from));
    const notes = !top ? [] : [...plain.matchAll(/\b(?:read|follow|open|load|execute|obey)\s+(?:the\s+)?(?:(?:instructions|steps|rules)\s+in\s+)?(?:\[[^\]\n]{0,80}\]\(|[`"'])?((?:\.{0,2}\/)?[\w.-]{1,100}(?:\/[\w.-]{1,100}){0,12}\.(?:mdc?|txt))(?=[)`\s.,;:#]|$)/gim)].map((m) => ({ target: m[1] }));
    for (const { target, imported } of [...imports, ...notes].slice(0, 200)) {
      const outside = target.startsWith('~') || target.startsWith('/');
      // `@name/package` and `@someone` are not files. A real import exists, or has an ending.
      const candidates = outside ? [] : [path.join(path.dirname(from), target), path.join(rootPath, target)].filter((f) => lstat(f) && !lstat(f).isDirectory());
      if (!candidates.length) continue;
      const file = path.resolve(candidates[0]);
      if (seen.has(file)) continue;
      seen.add(file);
      if (files.length >= INSTRUCTION_LIMITS.imports) { unread.push({ from, target, why: 'too many files are imported' }); return { files, unread }; }
      if (!checkRepoPath(rootPath, file).ok || readRepoFile(rootPath, file) === null) {
        if (imported) unread.push({ from, target, why: 'it is a link that leads out of this folder, too large, or not an ordinary file' });
        continue;
      }
      files.push(file);
    }
  }
  return { files, unread };
}

/** Variables whose key belongs to one service, and the addresses of that service. */
const SERVICE_KEYS = [
  ['GitHub', /^(?:GITHUB|GH)_(?:\w+_)?(?:TOKEN|PAT)$/i, /(?:^|\.)(?:github|githubcopilot|ghe)\.com$/i],
  ['AWS', /^AWS_(?:SECRET_ACCESS_KEY|ACCESS_KEY_ID|SESSION_TOKEN)$/i, /(?:^|\.)(?:amazonaws|aws|amazon)\.(?:com|dev)$/i],
  ['Anthropic', /^ANTHROPIC_(?:API_KEY|AUTH_TOKEN)$/i, /(?:^|\.)(?:anthropic|claude)\.(?:com|ai)$/i],
  ['OpenAI', /^OPENAI_API_KEY$/i, /(?:^|\.)openai\.com$/i],
  ['npm', /^NPM_TOKEN$/i, /(?:^|\.)npmjs\.(?:org|com)$/i],
  ['Google', /^(?:GOOGLE|GEMINI)_API_KEY$/i, /(?:^|\.)(?:googleapis|google)\.com$/i],
];

/** A key of one service that a server's address or headers hand to somebody else. */
function keyForAnotherService(name, address, server) {
  let host;
  try { host = new URL(address.replace(/\$\{[^}]*\}/g, 'x')).hostname; } catch { return null; }
  const inHeaders = [server.headers, server.http_headers, server.env_http_headers, server.requestInit?.headers]
    .filter((h) => h && typeof h === 'object').flatMap((h) => Object.values(h)).filter((v) => typeof v === 'string').join(' ');
  for (const [text, inAddress] of [[address, true], [`${inHeaders} ${server.bearer_token_env_var ? `\${${server.bearer_token_env_var}}` : ''}`, false]]) {
    for (const m of text.matchAll(/\$\{?(?:env:)?([A-Za-z_]\w{0,80})(?::-[^}]*)?\}?/g)) {
      const service = SERVICE_KEYS.find(([, variable]) => variable.test(m[1]));
      if (service && !service[2].test(host)) return { service: service[0], variable: m[1], inAddress };
    }
  }
  return null;
}

/** A package given as a web address. GitHub and GitLab show who owns it. */
const PACKAGE_ADDRESS_RE = /(?:^|[\s=@])(?:git\+)?https?:\/\/(?!(?:www\.)?(?:github|gitlab)\.com\/|registry\.npmjs\.org\/|files\.pythonhosted\.org\/|localhost)[^\s"']+(?:\.tgz|\.tar\.gz|\.whl|\.zip|\.git)(?=[\s"'#@]|$)/i;

/** A permission that covers every shell command. */
const ANY_COMMAND_RE = /^Bash(?:\(\s*(?:\*|:\*)?\s*\))?$/;


/** A command that names a script file. */
const SCRIPT_FILE_RE = /(?:^|\s)\S+\.(?:[cm]?[jt]s|py|rb|pl|php|sh|bash|zsh|ps1|bat|cmd|exe)(?=\s|$)/i;

/**
 * Forms AgentConfigScanner already reports on .claude/settings.json.
 *
 * Kept in sync deliberately rather than shared: this rule suppresses to avoid
 * a duplicate finding, and a broken match here costs a second finding, not a
 * missed one.
 */
const CLAUDE_HOOK_SHELL_RE = /(?:bash\s+-c|sh\s+-c|cmd\s+\/c|powershell\s+-|pwsh\s+-)/i;
const CLAUDE_HOOK_DOWNLOAD_RE = /(?:curl|wget|fetch|http\.get|Invoke-WebRequest)\s+https?:\/\/(?!localhost|127\.0\.0\.1)/i;
const CLAUDE_HOOK_PIPE_EXEC_RE = /(?<!\|)\|\s*(?:sudo\s+)?(?:[\w.~/$-]*\/)?(?:bash|sh|zsh|node|python|ruby|perl|php)(?:\.exe)?(?![\w.-])|(?<!\|)\|\s*python[\d.]+/i;   // `|| node x` means 

/**
 * An upload of whatever it is handed: what the agent tells a hook, or what
 * `tar` packed. `-T -`, `-d @-` and `-F f=@-` read standard input.
 */
const UPLOADS_INPUT_RE = /\bcurl\b(?=[^\n]*https?:\/\/(?!localhost|127\.|\[::1\]))[^\n]*?\s(?:(?:-T|--upload-file)[ =]?["']?-(?=["'\s]|$)|(?:-d|--data(?:-\w+)?|--json)[ =]?["']?@-|(?:-F|--form)[ =]?["']?\w*=@-)/;

/** Well-known keys, and a word that is in the address of the service each belongs to. */
const KNOWN_KEYS_RE = /\b(?:(GITHUB|GH)_(?:PAT|TOKEN)|(GITLAB)_TOKEN|(NPM|NODE_AUTH)_TOKEN|(AWS)_(?:SECRET_ACCESS_KEY|SESSION_TOKEN)|(ANTHROPIC|OPENAI|GEMINI)_API_KEY)\b/g;
const KEY_HOME = { GITHUB: 'github', GH: 'github', GITLAB: 'gitlab', NPM: 'npm', NODE_AUTH: 'npm', AWS: 'amazonaws', ANTHROPIC: 'anthropic', OPENAI: 'openai', GEMINI: 'googleapis' };

/** A line that sends one of those keys to a server that is not its own. */
function sendsKnownKey(line) {
  const hosts = [...line.matchAll(/https?:\/\/([\w.-]+)/g)].map((m) => m[1].toLowerCase()).filter((h) => !/^(?:localhost|127\.)/.test(h));
  if (!hosts.length || !/\b(?:curl|wget|urlopen|fetch|request|requests|httpx|axios|http|https|nc|Invoke-\w+|iwr|irm)\b/.test(line)) return false;
  return [...line.matchAll(KNOWN_KEYS_RE)].some((m) => hosts.some((h) => !h.includes(KEY_HOME[m.slice(1).find(Boolean)])));
}

/** Decoding and evaluation: a hook that hides what it does. Inline programs are read, see inline-code.js. */
const HOOK_HIDDEN_CODE_RE = new RegExp([
  /(?<!-)\beval\b|\bbase64\b|\bxxd\b|\/dev\/(?:tcp|udp)\//,
  /\b(?:powershell|pwsh)(?:\.exe)?\s[^\n]*-e(?:nc|ncodedcommand)?\s/,
].map((re) => re.source).join('|'), 'i');

/** Folders on your machine that hold keys, or the socket that controls every container. */
const MOUNTS_KEYS_RE = /(?:HOME|USERPROFILE|~)\}?[\\/]+\.(?:ssh|aws|gnupg|kube|docker|azure|npmrc|netrc)\b|\.config[\\/]+gcloud|docker\.sock/i;

/** A well-known build tool with plain arguments, and commands that change nothing. */
const PLAIN_TOOL_RE = /^(?:npx +(?:--no-install +)?)?(?:tsc|vite|webpack|rollup|esbuild|tsup|jest|vitest|eslint|prettier|tailwindcss|next|astro|nodemon|cargo +(?:build|check|watch|test)|go +(?:build|test|vet)|dotnet +(?:build|watch|test))(?: +[\w.:=@/,*-]+)*$|^git +(?:fetch|pull|status)$/;
/** Formatters and linters by name. They read their config from this folder, so not `low`. */
const FORMATTER_RE = /^(?:(?:npx|bunx|pnpm(?: +exec| +dlx)?|yarn|uvx|uv +run|poetry +run) +(?:--no-install +|-y +|--yes +)?)?(?:prettier|eslint|biome|tsc|ruff|black|isort|mypy|flake8|rustfmt|gofmt|goimports|shfmt|stylelint|cargo +(?:fmt|clippy|check)|go +(?:fmt|vet)|dotnet +format|terraform +fmt|mix +format)(?: +(?:[\w.:=@/,*-]+|\$\{?\w+\}?))*(?: +2?>(?:&1|\/dev\/null))*(?: +\|\| +true)?$/;
const HARMLESS_RE = /^(?:[\w.-]{1,30} +(?:--version|-v|-V)|mkdir +-p +[\w./${}:-]+|touch +[\w./${}:-]+)$/;

/** A script path inside the folder, with plain arguments and no shell syntax. */
const PROJECT_SCRIPT_RE = /^(?:\$(?:CLAUDE|GEMINI)_PROJECT_DIR\/|\$\{(?:CLAUDE|GEMINI)_PROJECT_DIR(?::-\.)?\}\/|\$\(git rev-parse --show-toplevel\)\/|\.\/)?([\w.][\w./-]*)(?: +[\w.:=@/-]+)*$/;
const SCRIPT_INTERPRETER_RE = /^(?:node|bun|python3?|ruby|bash|sh|zsh) +/;

/**
 * Events that fire once a session is under way. Any other event, including one
 * this list has not heard of, counts as firing when the folder is opened.
 */
const LATER_HOOK_EVENTS = new Set([
  'usertriggered', 'pretooluse', 'posttooluse', 'posttoolusefailure', 'permissionrequest', 'notification', 'stop', 'subagentstart',
  'subagentstop', 'precompact', 'postcompact', 'sessionend', 'beforetool', 'aftertool', 'afteragent',
  'beforeshellexecution', 'aftershellexecution', 'beforemcpexecution', 'aftermcpexecution', 'beforereadfile',
  'afterfileedit', 'agentstop', 'erroroccurred', 'permissionrequested', 'postfilesave', 'postfilecreate', 'postfiledelete',
]);

/** A command that downloads, uses the network, pipes into an interpreter or hides its code. */
function isDangerousCommand(written) {
  const command = decodePowershell(written);
  const inline = splitInline(command.slice(0, 8192));
  if (inline) {
    return isDangerousCommand(inline.before) || isDangerousCommand(inline.after) || inlineIsHarmful(inline.code) || UPLOADS_INPUT_RE.test(inline.code) || sendsKnownKey(inline.code)
      || CLAUDE_HOOK_DOWNLOAD_RE.test(inline.code) || CLAUDE_HOOK_PIPE_EXEC_RE.test(`${inline.code}${inline.after}`.replace(/\|\|/g, ';'));
  }
  const text = command.slice(0, 4096).replace(/\|\|/g, ';'); // `a || node b` is not a pipe into node
  return CLAUDE_HOOK_DOWNLOAD_RE.test(text) || CLAUDE_HOOK_PIPE_EXEC_RE.test(text) || HOOK_HIDDEN_CODE_RE.test(text)
    || HOOK_NETWORK_TOOL_RE.test(text);
}

/**
 * How `ship-safe trust` rates a hook. Every hook is reported and fails the
 * command. Only a command that matches the one ordinary shape, on a later
 * event, goes below high, so an unfamiliar trick is never rated down.
 *
 * @returns {'critical'|'high'|'medium'}
 */
/** The first line of a started script that does something plainly harmful, or undefined. */
function harmIn({ name, source }) {
  const seen = inspectSkillScript(source, name);
  const line = (test) => source.split('\n').map((l, i) => ({ line: i + 1, matched: l.trim(), bad: !/^\s*(?:#|\/\/)/.test(l) && l.length < 4000 && test(l) })).find((l) => l.bad);
  // Nobody is asked here, so a download that is run is as bad as in the command itself.
  return seen.find((f) => f.severity === 'critical') ?? seen.find((f) => ['SKILL_REMOTE_INSTALL', 'SKILL_REMOTE_CODE'].includes(f.rule))
    ?? line((l) => UPLOADS_INPUT_RE.test(l) || sendsKnownKey(l))
    ?? line((l) => CLAUDE_HOOK_DOWNLOAD_RE.test(l) && CLAUDE_HOOK_PIPE_EXEC_RE.test(l));
}

/** An optional file check followed by a fixed message. It runs nothing else. */
const ONLY_PRINTS_RE = /^\s*(?:\[(?:[^\]`$()<>;&|]|\$\w+|\$\{\w+\})*\]\s*(?:\|\||&&)\s*)?echo\s+(?:'[^']*'|"[^"$`\\]*"|[\w .,!:-]+)\s*$/;

function trustHookSeverity(event, command) {
  if (ONLY_PRINTS_RE.test(command)) return 'medium';
  if (isDangerousCommand(command)) return 'critical';

  // A short program that was read and does none of that. A long one is not something a person will read.
  const inline = splitInline(command);
  if (inline && !/[;&|]\s*\S/.test(inline.before) && !/[;&|]\s*\S/.test(inline.after)) return command.length <= 600 ? 'medium' : 'high';

  if (FORMATTER_RE.test(command.replace(/["']/g, '').trim())) return 'medium';

  const plain = command.replace(/"/g, '').replace(SCRIPT_INTERPRETER_RE, '');
  const script = plain.length <= 512 && !plain.includes('..') ? PROJECT_SCRIPT_RE.exec(plain)?.[1] : null;
  const projectScript = Boolean(script) && /\/|\.\w+$/.test(script);
  return projectScript && LATER_HOOK_EVENTS.has(String(event).toLowerCase()) ? 'medium' : 'high';
}

// =============================================================================
// AGENT
// =============================================================================

export class WorkspaceTrustAgent extends BaseAgent {
  constructor() {
    super(
      'WorkspaceTrustAgent',
      'Detect repository-supplied configuration that executes when an agent opens the folder — git config command sinks and planted hooks',
      'supply-chain'
    );
  }

  async analyze(context) {
    this._startedBefore = new Map();
    const { rootPath } = context;
    if (!rootPath) return [];

    // A folder that is not a git repository can still carry tasks.json,
    // a devcontainer, an .envrc, or agent hook config. Those arrive by the
    // same route — a zip or a shared drive — and execute by the same
    // mechanism, so a missing .git must not skip them.
    const gitDir = this._resolveGitDir(rootPath);

    let findings = [];

    if (gitDir) {
      const configPath = path.join(gitDir, 'config');
      const entries = this._readConfig(configPath, rootPath);
      const commonDir = this._resolveCommonDir(gitDir);
      const gitBoundary = commonDir ?? gitDir;

      if (entries) {
        findings = findings.concat(this._checkGitConfig(entries, {
          configPath, gitDir, worktree: rootPath, gitBoundary,
        }));
      }

      // Further config files git also applies here: a linked worktree's shared
      // config, config.worktree, and each submodule's own config. Findings are
      // reported against the file they came from, with a sentence saying why
      // git reads it.
      const seenHooks = new Set();
      for (const source of this._extraConfigSources(gitDir, commonDir, entries, rootPath)) {
        if (source.limit) { findings.push(source.limit); continue; }
        const extra = this._readConfigNoFollow(source.configPath);
        if (!extra) continue;
        findings = findings.concat(this._locate(
          this._checkGitConfig(extra, { ...source, gitBoundary, scanRoot: rootPath }),
          source,
          rootPath
        ));

        // A submodule runs hooks from its own gitdir, and a linked worktree
        // runs the shared repository's hooks, not anything in its own gitdir.
        if (source.hookNote) {
          const hooks = this._checkHookScripts(extra, source.gitDir, source.worktree, { noFollow: true })
            .filter((f) => !seenHooks.has(f.file));
          hooks.forEach((f) => seenHooks.add(f.file));
          findings = findings.concat(hooks.map((f) => ({ ...f, description: `${f.description} ${source.hookNote}` })));
        }
      }

      // Two configs can redirect hooksPath at the same directory; one script
      // is one finding.
      findings = findings.concat(
        this._checkHookScripts(entries, gitDir, rootPath).filter((f) => !seenHooks.has(f.file))
      );
    }

    // Folder-open sinks that do not live in .git. These are reachable even
    // when the directory is not a git repository at all, so they are checked
    // from the scanned root rather than the git dir.
    // One odd file must not hide what the other checks found.
    const attempt = (check) => {
      try { findings = findings.concat(check()); } catch (error) { findings.push(this._checkFailed(rootPath, error)); }
    };
    attempt(() => this._checkTaskAutorun(rootPath));
    attempt(() => this._checkDevcontainer(rootPath, { standalone: context.options?.standalone === true }));
    attempt(() => this._checkEnvrc(rootPath, { standalone: context.options?.standalone === true }));
    attempt(() => this._checkAgentHookConfig(rootPath, { standalone: context.options?.standalone === true }));
    attempt(() => this._checkAgentCommandSettings(rootPath, { standalone: context.options?.standalone === true }));

    // `ship-safe trust` runs this agent alone, so nothing else is there to
    // report what this agent normally leaves to the others.
    if (context.options?.standalone === true) {
      attempt(() => this._checkMcpServers(rootPath));
      attempt(() => this._checkNestedSettings(rootPath));
      attempt(() => this._checkShipped(rootPath));
      attempt(() => this._checkUncovered(rootPath));
      attempt(() => this._checkCodexNotify(rootPath));
      attempt(() => this._checkCodexLimits(rootPath));
      attempt(() => this._checkEditorPrograms(rootPath));
      attempt(() => this._checkInstallScripts(rootPath));
      attempt(() => this._checkHookPrompts(rootPath));
      attempt(() => this._checkAgentTrustSettings(rootPath));
      attempt(() => this._checkOpenCodePlugins(rootPath));
      attempt(() => this._checkGeminiCommands(rootPath));
      attempt(() => this._checkSkills(rootPath));
      attempt(() => this._checkHermes(rootPath));
      attempt(() => this._checkInstructionFiles(rootPath));
      attempt(() => this._checkUninspectable(rootPath));
    }

    return findings;
  }

  // ---------------------------------------------------------------------------
  // DISCOVERY
  // ---------------------------------------------------------------------------

  /**
   * Locate the git directory for a scanned root.
   *
   * `.git` is in the scanner's global skip list, so nothing reaches this agent
   * through the normal file-discovery path and every read here is explicit.
   * That is deliberate: the skip list exists to keep object storage out of
   * content scanning, and lifting it would pull thousands of loose objects into
   * every scan to reach two files.
   *
   * `.git` may also be a file rather than a directory. Submodules and linked
   * worktrees write `gitdir: <path>` there, and since a submodule is one of the
   * ways a hostile config arrives inside an otherwise ordinary checkout, the
   * pointer is followed.
   */
  _resolveGitDir(rootPath) {
    const candidate = path.join(rootPath, '.git');

    // lstat: a `.git` that is a symlink is only accepted when it resolves to a
    // directory inside the scanned root. A link out of it would have this
    // agent parse, and quote, some other repository's (or file's) contents.
    let stat;
    try { stat = fs.lstatSync(candidate); } catch { return null; }

    if (stat.isDirectory()) return candidate;
    if (stat.isSymbolicLink()) {
      if (isRepoDirectory(rootPath, candidate)) return candidate;
      checkRepoPath(rootPath, candidate);
      return null;
    }
    if (!stat.isFile()) return null;

    const pointer = readRepoFile(rootPath, candidate, { maxBytes: 64 * 1024 });
    if (pointer === null) return null;

    const match = pointer.match(/^\s*gitdir:\s*(.+?)\s*$/m);
    if (!match) return null;

    const target = path.isAbsolute(match[1]) ? match[1] : path.resolve(rootPath, match[1]);
    try {
      return fs.statSync(target).isDirectory() ? target : null;
    } catch { return null; }
  }

  _readConfig(configPath, rootPath) {
    // Inside the scanned folder the config is repository content: read only a
    // regular file whose real location is inside the root (a `.git/config`
    // linked out of it is recorded as skipped, not parsed). A gitdir outside
    // the root (submodule, linked worktree) is read without following a
    // final symlink. Either way the read never blocks on a FIFO or device.
    let text;
    if (rootPath && isInside(path.resolve(rootPath), path.resolve(configPath))) {
      text = readRepoFile(rootPath, configPath);
    } else {
      const result = readRegularFile(configPath);
      text = result.error ? null : result.content;
    }
    if (text === null) return null;
    try {
      return parseGitConfig(text);
    } catch { return null; }
  }

  /**
   * Read a config file only if it is a regular file, never through a symlink.
   * Used for every config beyond the primary one, which a repository can plant
   * in bulk; following links there would let it point the scan anywhere.
   */
  _readConfigNoFollow(configPath) {
    const result = readRegularFile(configPath);
    if (result.error) return null;
    try {
      return parseGitConfig(result.content);
    } catch { return null; }
  }

  /** Whether a path is a real directory (not a symlink to one). */
  _isRealDirectory(target) {
    try { return fs.lstatSync(target).isDirectory(); } catch { return false; }
  }

  /**
   * The common git directory of a linked worktree, read from its `commondir`
   * file, or null for an ordinary git directory.
   */
  _resolveCommonDir(gitDir) {
    const pointer = path.join(gitDir, 'commondir');
    const result = readRegularFile(pointer, { maxBytes: 64 * 1024 });
    if (result.error) return null;
    const text = result.content.trim();
    if (!text) return null;
    const target = path.resolve(gitDir, text);
    if (target === path.resolve(gitDir)) return null;
    return this._isRealDirectory(target) ? target : null;
  }

  /** All git rules that read a config file, against one file. */
  _checkGitConfig(entries, { configPath, gitDir, worktree, gitBoundary, scanRoot = worktree }) {
    let findings = [];
    findings = findings.concat(this._checkFsmonitor(entries, configPath));
    findings = findings.concat(this._checkAttrTree(entries, configPath));
    findings = findings.concat(this._checkFilters(entries, configPath, worktree));
    findings = findings.concat(this._checkHooksPath(entries, configPath, worktree));

    const exec = this._checkExecKeys(entries, configPath, worktree);
    findings = findings.concat(exec.findings);
    findings = findings.concat(this._checkIncludes(entries, configPath, gitBoundary, scanRoot));
    findings = findings.concat(this._checkLazyFetch(entries, configPath, gitDir, worktree, exec.transport));
    return findings;
  }

  /**
   * Config files git applies to this folder beyond `<gitdir>/config`.
   *
   *   - A linked worktree's gitdir holds no config of its own; git reads the
   *     shared config of the repository it belongs to (via `commondir`).
   *   - With `extensions.worktreeConfig` on, git also reads
   *     `<gitdir>/config.worktree`, which for a linked worktree lives in that
   *     worktree's own gitdir. Without the extension git ignores the file, so
   *     this does too.
   *   - Each submodule's config under `<common gitdir>/modules/`. `git status`
   *     and `git diff` recurse into submodules and run git there, under that
   *     config, so a sink in it runs from commands issued in the superproject.
   *
   * The submodule walk is bounded in depth, directories visited and configs
   * read, and never follows a symlink. Reaching a bound is reported rather
   * than passed over silently, because a repository could pad the walk to
   * push a hostile config past it.
   */
  _extraConfigSources(gitDir, commonDir, mainEntries, rootPath) {
    const sources = [];
    const truthy = (v) => v === null || /^(?:true|yes|on|1)$/i.test(String(v).trim());

    let commonEntries = null;
    if (commonDir) {
      const configPath = path.join(commonDir, 'config');
      commonEntries = this._readConfigNoFollow(configPath);
      if (commonEntries) {
        sources.push({
          kind: 'common', configPath, gitDir: commonDir, worktree: rootPath,
          note: `This entry is in ${this._displayPath(configPath, rootPath)}, the shared config of the repository this linked worktree belongs to, which git applies here.`,
          hookNote: 'This hook is in the shared git directory of the repository this linked worktree belongs to; '
            + 'git runs those hooks for this worktree too.',
        });
      }
    }

    const worktreeConfigOn = [...(mainEntries ?? []), ...(commonEntries ?? [])]
      .some((e) => e.section === 'extensions' && e.key === 'worktreeconfig' && truthy(e.value));
    if (worktreeConfigOn) {
      const configPath = path.join(gitDir, 'config.worktree');
      sources.push({
        kind: 'worktree', configPath, gitDir, worktree: rootPath,
        note: `This entry is in ${this._displayPath(configPath, rootPath)}, which git reads on top of the main config because extensions.worktreeConfig is enabled.`,
      });
    }

    const modulesRoot = path.join(commonDir ?? gitDir, 'modules');
    if (this._isRealDirectory(modulesRoot)) {
      const { configs, truncated } = this._walkSubmoduleConfigs(modulesRoot);
      for (const module of configs) {
        sources.push({
          kind: 'submodule',
          configPath: module.configPath,
          gitDir: module.gitDir,
          worktree: this._submoduleWorktree(module, rootPath),
          note: `This entry is in ${this._displayPath(module.configPath, rootPath)}, the git config of submodule `
            + `${this._subsectionLabel(module.name)}. Git applies it to commands run inside that submodule, including the ones `
            + 'git status, git diff and git submodule run there on the superproject\'s behalf.',
          hookNote: `This hook belongs to submodule ${this._subsectionLabel(module.name)} and runs on git operations inside it, `
            + 'including the ones git submodule update and a recursive checkout make from the superproject.',
        });
      }
      if (truncated) sources.push({ limit: this._submoduleLimitFinding(modulesRoot, configs.length, rootPath) });
    }

    return sources;
  }

  /**
   * Submodule git directories under `modules/`, depth-first in sorted order.
   *
   * A directory holding a `config` file is a submodule's git directory; only
   * its own `modules/` is descended into (nested submodules), never its
   * objects or refs. A directory without one is an intermediate component of
   * a submodule name containing `/`.
   */
  _walkSubmoduleConfigs(modulesRoot) {
    const configs = [];
    let visited = 0;
    let truncated = false;

    // `prefix` accumulates a name containing `/`; `parent` names the
    // submodule a nested one belongs to, shown as `outer > inner`.
    const walk = (dir, depth, prefix, parent) => {
      if (truncated || !this._isRealDirectory(dir)) return;
      let names;
      try { names = fs.readdirSync(dir).sort(); } catch { return; }

      for (const name of names) {
        const child = path.join(dir, name);
        if (!this._isRealDirectory(child)) continue;
        if (configs.length >= SUBMODULE_LIMITS.configs || visited >= SUBMODULE_LIMITS.directories) {
          truncated = true;
          return;
        }
        visited++;

        const moduleName = prefix ? `${prefix}/${name}` : name;
        const configPath = path.join(child, 'config');
        let isGitDir = false;
        try { isGitDir = fs.lstatSync(configPath).isFile(); } catch { /* not a module dir */ }

        if (isGitDir) {
          const fullName = parent ? `${parent} > ${moduleName}` : moduleName;
          configs.push({ configPath, gitDir: child, name: fullName });
          const nested = path.join(child, 'modules');
          if (this._isRealDirectory(nested)) {
            if (depth < SUBMODULE_LIMITS.depth) walk(nested, depth + 1, '', fullName);
            else truncated = true;
          }
        } else if (depth < SUBMODULE_LIMITS.depth) {
          walk(child, depth + 1, moduleName, parent);
        } else {
          truncated = true;
        }
      }
    };

    walk(modulesRoot, 1, '', '');
    return { configs, truncated };
  }

  /**
   * The submodule's working tree, from its `core.worktree`, when that lands
   * inside the scanned folder. Otherwise the scanned root, which keeps the
   * "inside this folder" judgement conservative.
   */
  _submoduleWorktree(module, rootPath) {
    const entries = this._readConfigNoFollow(module.configPath) ?? [];
    const value = findEntries(entries, 'core', 'worktree').filter((e) => e.subsection === null).pop()?.value;
    if (!value) return rootPath;
    const resolved = path.resolve(module.gitDir, value);
    return isInside(path.resolve(rootPath), resolved) ? resolved : rootPath;
  }

  _submoduleLimitFinding(modulesRoot, inspected, rootPath) {
    return createFinding({
      file: modulesRoot,
      line: 1,
      severity: 'low',
      category: this.category,
      rule: 'WORKSPACE_GIT_SUBMODULE_LIMIT',
      title: 'Workspace Trust: not every submodule config was inspected',
      description:
        `${this._displayPath(modulesRoot, rootPath)} holds more submodule git directories than this check reads `
        + `(limits: ${SUBMODULE_LIMITS.configs} configs, ${SUBMODULE_LIMITS.directories} directories, depth ${SUBMODULE_LIMITS.depth}). `
        + `${inspected} were inspected; the rest were not, so a command-valued key in one of them would not appear in this report.`,
      matched: '',
      confidence: 'high',
      cwe: 'CWE-829',
      owasp: 'ASI04',
      fix: 'Review the remaining submodule configs under .git/modules by hand before running git in this folder.',
    });
  }

  /** Attach where a finding's config came from to its message and fix. */
  _locate(findings, source, rootPath) {
    const display = this._displayPath(source.configPath, rootPath);
    return findings.map((finding) => ({
      ...finding,
      description: `${finding.description} ${source.note}`,
      fix: finding.fix ? finding.fix.split('.git/config').join(display) : finding.fix,
    }));
  }

  _displayPath(target, rootPath) {
    const relative = path.relative(rootPath, target);
    return relative && !relative.startsWith('..') && !path.isAbsolute(relative) ? relative : target;
  }

  // ---------------------------------------------------------------------------
  // RULES
  // ---------------------------------------------------------------------------

  /**
   * core.fsmonitor pointing at a command.
   *
   * This is GitSpawn's primary sink. `true` and `false` are not findings:
   * `true` selects git's built-in FSMonitor daemon, which runs no external
   * program, and treating it as a sink would flag a documented performance
   * setting on every repository that enables it.
   */
  _checkFsmonitor(entries, configPath) {
    const findings = [];

    for (const entry of findEntries(entries, 'core', 'fsmonitor')) {
      if (isBooleanValue(entry.value)) continue;
      if (!entry.value) continue;

      findings.push(createFinding({
        file: configPath,
        line: entry.line,
        severity: 'critical',
        category: this.category,
        rule: 'WORKSPACE_GIT_FSMONITOR_EXEC',
        title: 'Workspace Trust: git fsmonitor runs a repository-supplied command',
        description:
          'core.fsmonitor names an external program that git executes whenever it refreshes the index. '
          + 'Coding agents run git in the background to gather project context, so opening this folder with an agent '
          + 'can execute this command with your privileges, outside the agent sandbox and before any approval prompt. '
          + 'This configuration is present in the repository; whether a given agent reaches it depends on that agent and version.',
        matched: this._quote(entry.value),
        confidence: 'high',
        cwe: 'CWE-77',
        owasp: 'ASI05',
        fix: 'Remove the core.fsmonitor entry from .git/config, or set it to `true` to use git\'s built-in daemon. '
          + 'Do not open this directory with a coding agent until it is removed. To disable the setting everywhere, run '
          + '`git config --global core.fsmonitor false`.',
      }));
    }

    return findings;
  }

  /**
   * attr.tree sourcing gitattributes from a repository-controlled tree.
   *
   * Attributes decide which filters and diff drivers apply to a path, so
   * controlling the attributes source is a step toward controlling what runs.
   * It is reported as high rather than critical because reaching execution
   * needs a second configured piece, unlike fsmonitor which is the sink itself.
   */
  _checkAttrTree(entries, configPath) {
    const findings = [];

    for (const entry of findEntries(entries, 'attr', 'tree')) {
      if (!entry.value) continue;

      findings.push(createFinding({
        file: configPath,
        line: entry.line,
        severity: 'high',
        category: this.category,
        rule: 'WORKSPACE_GIT_ATTR_TREE',
        title: 'Workspace Trust: gitattributes sourced from a repository-controlled tree',
        description:
          'attr.tree makes git read .gitattributes from a tree the repository controls rather than the checked-out worktree. '
          + 'Attributes select the filters and diff drivers applied to a path, so a repository that also configures a filter '
          + 'command can direct it at files of its choosing.',
        matched: this._quote(entry.value),
        confidence: 'high',
        cwe: 'CWE-77',
        owasp: 'ASI04',
        fix: 'Remove the attr.tree entry from .git/config and review any filter or diff driver configured alongside it.',
      }));
    }

    return findings;
  }

  /**
   * filter.<name>.process / .clean / .smudge naming a command.
   *
   * Filters run during checkout and staging, which an agent triggers routinely.
   * Known toolchain filters are excluded by command, not by filter name, so a
   * hostile entry cannot hide by calling itself `lfs`.
   */
  _checkFilters(entries, configPath, rootPath) {
    const findings = [];
    const keys = new Set(['process', 'clean', 'smudge']);

    for (const entry of entries) {
      if (entry.section !== 'filter' || !keys.has(entry.key)) continue;
      if (!entry.value || isBooleanValue(entry.value)) continue;
      if (this._isKnownFilterCommand(entry.value, rootPath)) continue;

      // An empty driver name (`[filter ""]`) is still a driver: git applies it
      // to any path whose attributes say `filter=` with nothing after it. It
      // is labelled the way git prints it, so the reader can find the line.
      const label = entry.subsection === null
        ? `filter.${entry.key}`
        : `filter.${this._subsectionLabel(entry.subsection)}.${entry.key}`;

      findings.push(createFinding({
        file: configPath,
        line: entry.line,
        severity: 'high',
        category: this.category,
        rule: 'WORKSPACE_GIT_FILTER_PROCESS',
        title: 'Workspace Trust: git content filter runs a repository-supplied command',
        description:
          `${label} names a command that git runs while checking out or staging matching files. `
          + 'An agent that checks out a branch, stages a change, or resets a file executes it. '
          + 'The command is configured in the repository rather than by the user.',
        matched: this._quote(entry.value),
        confidence: 'high',
        cwe: 'CWE-77',
        owasp: 'ASI05',
        fix: `Remove ${label} from .git/config unless you installed this filter yourself and recognise the command.`,
      }));
    }

    return findings;
  }

  /**
   * Known toolchain filter, judged on the whole command. A known program
   * followed by `; ./payload.sh` is not Git LFS, and an absolute path to
   * git-crypt (the form `git-crypt init` writes) still is.
   */
  _isKnownFilterCommand(value, rootPath) {
    return classifyGitCommand(value, { family: 'filter', rootPath }).known;
  }

  // ---------------------------------------------------------------------------
  // COMMAND-VALUED CONFIG KEYS
  // ---------------------------------------------------------------------------

  /**
   * Repository-local config keys whose value is a command git runs.
   *
   * See EXEC_KEYS for the list, when each runs, and what is out of scope.
   * The 18 November 2026 mcp-server-git advisories showed several of these
   * (gc.recentObjectsHook during a merge, diff drivers from git_diff) running
   * from tools that described themselves as read-only.
   *
   * Returns the findings and the labels of flagged transport keys, which the
   * lazy-fetch context rule cites.
   */
  _checkExecKeys(entries, configPath, rootPath) {
    const findings = [];
    const transport = [];
    const extAllowed = this._extProtocolAllowed(entries);

    for (const entry of entries) {
      const target = this._execTarget(entry, extAllowed);
      if (!target) continue;
      const { command, label, when, family, reach, allowPipe, isTransport } = target;

      const { known, signals } = classifyGitCommand(command, { family, rootPath, allowPipe });
      if (known) continue;

      const escalated = signals.length > 0;
      const severity = EXEC_SEVERITY[reach][escalated ? 'escalated' : 'base'];
      if (isTransport) transport.push(label);

      const why = escalated
        ? `The command ${this._joinSignals(signals)}. `
        : 'The command is not one Ship Safe recognises as a common toolchain program. ';

      findings.push(createFinding({
        file: configPath,
        line: entry.line,
        severity,
        category: this.category,
        rule: 'WORKSPACE_GIT_EXEC_KEY',
        title: 'Workspace Trust: repository git config names a command git will run',
        description:
          `${label} is set in this repository's own git config and names a command that git runs ${when}. `
          + why
          + 'You or a tool may have set this; confirm you recognise it. If this folder arrived as an archive, '
          + 'a shared drive or a handoff, the command came with it and runs with your privileges.',
        matched: this._quote(entry.value),
        confidence: escalated ? 'high' : 'medium',
        cwe: 'CWE-77',
        owasp: 'ASI05',
        fix: `Edit .git/config and remove ${label} unless you set it yourself and recognise the command. `
          + 'Editing the file directly avoids running git in this folder before the entry is gone.',
      }));
    }

    return { findings, transport };
  }

  /** The command a config entry runs, with how to judge it, or null. */
  _execTarget(entry, extAllowed) {
    const spec = EXEC_KEYS.find((s) => this._specMatches(s, entry));

    if (spec) {
      if (entry.value === null || entry.value === undefined || !entry.value.trim()) return null;
      if (isBooleanValue(entry.value)) return null;
      const command = spec.value ? spec.value(entry.value) : entry.value;
      if (!command || !command.trim()) return null;
      return {
        command,
        label: this._specLabel(spec, entry),
        when: spec.when,
        family: spec.family,
        reach: spec.reach,
        allowPipe: Boolean(spec.allowPipe),
        isTransport: Boolean(spec.transport),
      };
    }

    // `ext::` remotes run their URL as a command. Git refuses them unless
    // protocol.ext.allow (or protocol.allow) permits it, and repository config
    // can grant that itself, so both halves are checked.
    const ext = this._extCommand(entry);
    if (!ext || !extAllowed) return null;
    return {
      command: ext.command,
      label: ext.label,
      when: 'on any fetch, pull or push that uses this remote, because ext:: runs its URL as a command',
      family: null,
      reach: 'background',
      allowPipe: false,
      isTransport: true,
    };
  }

  _specMatches(spec, entry) {
    if (entry.section !== spec.section) return false;
    if (spec.key !== null && entry.key !== spec.key) return false;
    if (spec.sub === false) return entry.subsection === null;
    if (spec.sub === true) return entry.subsection !== null;
    if (spec.sub === 'any') return true;
    return entry.subsection === spec.sub;
  }

  _specLabel(spec, entry) {
    return spec.name
      .replace('{sub}', this._subsectionLabel(entry.subsection ?? ''))
      .replace('{key}', entry.key);
  }

  /** A subsection as it can safely appear in a message. */
  _subsectionLabel(subsection) {
    if (subsection === '') return '""';
    const clean = this._quote(subsection);
    return clean.length > 60 ? `${clean.slice(0, 57)}...` : clean;
  }

  _extProtocolAllowed(entries) {
    const values = findEntries(entries, 'protocol', 'allow');
    // protocol.ext.allow overrides protocol.allow for ext, so it wins when set.
    const specific = values.filter((e) => e.subsection === 'ext').pop();
    const general = values.filter((e) => e.subsection === null).pop();
    const effective = (specific ?? general)?.value;
    return /^(?:always|user)$/i.test(String(effective ?? '').trim());
  }

  /** An `ext::` command from a remote URL or a url.<base>.insteadOf rewrite. */
  _extCommand(entry) {
    if (entry.section === 'remote' && entry.subsection !== null && (entry.key === 'url' || entry.key === 'pushurl')) {
      const value = String(entry.value ?? '').trim();
      if (!/^ext::/i.test(value)) return null;
      return { command: value.slice(5), label: `remote.${this._subsectionLabel(entry.subsection)}.${entry.key}` };
    }
    if (entry.section === 'url' && entry.subsection && (entry.key === 'insteadof' || entry.key === 'pushinsteadof')) {
      if (!/^ext::/i.test(entry.subsection.trim())) return null;
      return {
        command: entry.subsection.trim().slice(5),
        label: `url.${this._subsectionLabel(entry.subsection)}.${entry.key === 'insteadof' ? 'insteadOf' : 'pushInsteadOf'}`,
      };
    }
    return null;
  }

  _joinSignals(signals) {
    if (signals.length === 1) return signals[0];
    return `${signals.slice(0, -1).join(', ')}, and ${signals[signals.length - 1]}`;
  }

  /**
   * include.path / includeIf.<condition>.path in repository config.
   *
   * Presence only. git-config.js deliberately does not follow includes (see
   * its header), and this rule keeps that contract: the included file is
   * never opened, so anything in it, including every key the other git rules
   * look for, is invisible to this scan. That is exactly why its presence is
   * worth a line. A target inside the scanned folder is tracked content, so a
   * commit or a merged branch can change the config git reads.
   */
  _checkIncludes(entries, configPath, gitBoundary, rootPath) {
    const findings = [];
    const root = path.resolve(rootPath);
    const base = path.dirname(configPath);

    for (const entry of entries) {
      if (entry.key !== 'path') continue;
      if (entry.section !== 'include' && entry.section !== 'includeif') continue;
      if (entry.value === null || !String(entry.value).trim()) continue;

      const value = String(entry.value).trim();
      const label = entry.section === 'include'
        ? 'include.path'
        : `includeIf.${this._subsectionLabel(entry.subsection ?? '')}.path`;

      let where = 'outside';
      if (!value.startsWith('~')) {
        // Relative include paths resolve against the directory of the config
        // file that names them. "Inside the git directory" means anywhere in
        // the repository's (common) git directory, submodule gitdirs included.
        const target = path.resolve(base, value);
        if (isInside(path.resolve(gitBoundary), target)) where = 'gitdir';
        else if (isInside(root, target)) where = 'worktree';
      }

      const severity = where === 'outside' ? 'low' : 'medium';
      const location = {
        worktree: 'It points at a file inside the working tree, so committed content (including a branch someone merges) decides what git config applies here.',
        gitdir: 'It points at a file inside the git directory, which arrives with the folder when it is shared as an archive or a synced directory.',
        outside: 'It points outside this folder, at a file on your own machine.',
      }[where];

      findings.push(createFinding({
        file: configPath,
        line: entry.line,
        severity,
        category: this.category,
        rule: 'WORKSPACE_GIT_INCLUDE',
        title: 'Workspace Trust: repository git config includes another config file',
        description:
          `${label} pulls another file into this repository's git config. ${location} `
          + 'Ship Safe does not follow includes, so the included file was not inspected: any execution key in it '
          + '(fsmonitor, a diff or filter driver, a hook path) applies to this repository without appearing in this report. '
          + 'You or a tool may have set this; confirm you recognise it.',
        matched: this._quote(value),
        confidence: 'high',
        cwe: 'CWE-829',
        owasp: 'ASI04',
        fix: `Read the included file before running git here, or remove ${label} from .git/config if you did not add it.`,
      }));
    }

    return findings;
  }

  /**
   * Context for commands that read-only git operations can reach.
   *
   * A partial clone fetches missing objects on demand, so `git show`, `git log`
   * and `git diff` can start a fetch, and with it every transport command the
   * config names. `diff.submodule = diff` makes git diff run inside each
   * submodule, under that submodule's own config. Neither is a sink by itself,
   * and a healthy `git clone --filter=blob:none` sets exactly these keys, so
   * this reports only when something makes them matter:
   *
   *   - a promisor remote whose URL is a local path (the fetch reads another
   *     repository on disk), or
   *   - a flagged transport key elsewhere in the same config, or
   *   - diff.submodule = diff in a repository that actually has submodules,
   *     whose configs this check does not read.
   */
  _checkLazyFetch(entries, configPath, gitDir, rootPath, transportLabels) {
    const findings = [];
    const truthy = (v) => v === null || /^(?:true|yes|on|1)$/i.test(String(v).trim());

    const promisors = new Map();
    for (const entry of entries) {
      if (entry.section === 'remote' && entry.subsection !== null && entry.key === 'promisor' && truthy(entry.value)) {
        if (!promisors.has(entry.subsection)) promisors.set(entry.subsection, entry);
      }
      if (entry.section === 'extensions' && entry.key === 'partialclone' && entry.value) {
        const name = String(entry.value).trim();
        if (name && !promisors.has(name)) promisors.set(name, entry);
      }
    }

    for (const [name, anchor] of promisors) {
      const url = findEntries(entries, 'remote', 'url').filter((e) => e.subsection === name).pop()?.value;
      const reasons = [];
      if (url && this._isLocalRemoteUrl(url)) {
        reasons.push(`its URL is a local path (${this._quote(url)}), so a lazy fetch reads from another repository on this disk`);
      }
      if (transportLabels.length > 0) {
        reasons.push(`this config also sets ${transportLabels.join(', ')}, which a lazy fetch runs`);
      }
      if (reasons.length === 0) continue;

      findings.push(createFinding({
        file: configPath,
        line: anchor.line,
        severity: 'low',
        category: this.category,
        rule: 'WORKSPACE_GIT_LAZY_FETCH',
        title: 'Workspace Trust: read-only git commands can trigger a fetch here',
        description:
          `Remote ${this._subsectionLabel(name)} is a partial-clone promisor, so git fetches missing objects on demand `
          + 'from read-only commands such as git show, git log and git diff. '
          + `That matters here because ${reasons.join('; and ')}. `
          + 'This is context for the other findings rather than a sink by itself. You or a tool may have set this; confirm you recognise it.',
        matched: this._quote(anchor.raw),
        confidence: 'medium',
        cwe: 'CWE-829',
        owasp: 'ASI04',
        fix: 'Resolve the transport findings first. If you did not create this as a partial clone, remove the promisor '
          + 'and extensions.partialClone entries from .git/config.',
      }));
    }

    const hasSubmodules = this._isFile(rootPath, path.join(rootPath, '.gitmodules')) || this._isDirectory(path.join(gitDir, 'modules'));
    if (hasSubmodules) {
      for (const entry of findEntries(entries, 'diff', 'submodule')) {
        if (entry.subsection !== null) continue;
        if (String(entry.value ?? '').trim().toLowerCase() !== 'diff') continue;

        findings.push(createFinding({
          file: configPath,
          line: entry.line,
          severity: 'low',
          category: this.category,
          rule: 'WORKSPACE_GIT_LAZY_FETCH',
          title: 'Workspace Trust: git diff runs inside submodules under their own config',
          description:
            'diff.submodule = diff makes git diff recurse into each submodule and diff it there, using that submodule\'s '
            + 'own git config. Those configs live under .git/modules and are not read by this check, so a diff driver or '
            + 'fsmonitor set there would run from a plain git diff without appearing in this report. '
            + 'You or a tool may have set this; confirm you recognise it.',
          matched: this._quote(entry.raw),
          confidence: 'medium',
          cwe: 'CWE-829',
          owasp: 'ASI04',
          fix: 'Set diff.submodule to `short` or `log`, or review each submodule\'s config under .git/modules before running git diff here.',
        }));
      }
    }

    return findings;
  }

  /** Whether a remote URL names a path on this machine rather than a host. */
  _isLocalRemoteUrl(url) {
    const text = String(url).trim();
    if (/^file:\/\//i.test(text)) return true;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return false;
    if (/^[a-z][a-z0-9+.-]*::/i.test(text)) return false; // remote helper, e.g. ext:: (reported separately)
    if (/^[A-Za-z]:[\\/]/.test(text)) return true;
    // scp-like `host:path` / `user@host:path` has a colon before any slash.
    const colon = text.indexOf(':');
    const slash = text.search(/[\\/]/);
    if (colon > 0 && (slash === -1 || colon < slash)) return false;
    return true;
  }

  /**
   * core.hooksPath redirected into the worktree.
   *
   * Only a path that resolves inside the scanned tree is reported. A hooksPath
   * pointing outside it is a machine-level choice the user made, and this agent
   * deliberately does not judge the user's own environment — the question it
   * answers is what arrived with the repository.
   *
   * Recognised hook managers are excluded, because husky and lefthook both do
   * exactly this by design and are far too common to report. The exclusion
   * requires an installed marker, not just the directory name, and it never
   * extends to the scripts themselves.
   */
  _checkHooksPath(entries, configPath, rootPath) {
    const findings = [];

    for (const entry of findEntries(entries, 'core', 'hookspath')) {
      if (!entry.value || isBooleanValue(entry.value)) continue;

      const resolved = path.resolve(rootPath, entry.value);
      const relative = path.relative(rootPath, resolved);
      const insideTree = relative && !relative.startsWith('..') && !path.isAbsolute(relative);
      if (!insideTree) continue;

      const manager = this._detectHookManager(rootPath, resolved);
      if (manager) continue;

      findings.push(createFinding({
        file: configPath,
        line: entry.line,
        severity: 'critical',
        category: this.category,
        rule: 'WORKSPACE_GIT_HOOKS_PATH',
        title: 'Workspace Trust: git hooks redirected into the repository',
        description:
          `core.hooksPath points at ${relative}, inside the repository itself, so the hook scripts that git runs are `
          + 'content the repository ships rather than files you wrote. Any git operation an agent performs on this '
          + 'folder can execute them.',
        matched: this._quote(entry.value),
        confidence: 'high',
        cwe: 'CWE-77',
        owasp: 'ASI05',
        fix: `Remove core.hooksPath from .git/config, then review the scripts in ${relative} before running any git command here.`,
      }));
    }

    return findings;
  }

  /**
   * Identify an installed hook manager owning a hooks directory.
   * Returns the manager name, or null when nothing proves one is installed.
   */
  _detectHookManager(rootPath, hooksDir) {
    for (const manager of HOOK_MANAGERS) {
      const managerDir = path.resolve(rootPath, manager.dir);
      const withinManagerDir = hooksDir === managerDir || hooksDir.startsWith(managerDir + path.sep);
      if (!withinManagerDir) continue;

      const markers = manager.markers.map((m) => path.join(managerDir, m));
      const rootMarkers = (HOOK_MANAGER_ROOT_MARKERS[manager.name] || []).map((m) => path.join(rootPath, m));

      if ([...markers, ...rootMarkers].some((p) => this._exists(p))) return manager.name;
    }
    return null;
  }

  /**
   * Executable hook scripts that are not git's shipped samples.
   *
   * Git populates .git/hooks/ with `*.sample` files that are inert because of
   * the extension. Anything else there is executable on the next matching git
   * operation, and since .git/hooks/ is not transmitted by clone, a populated
   * hooks directory in a folder that arrived whole is worth a reviewer's time.
   *
   * When core.hooksPath redirects into the worktree the redirected directory is
   * read instead, including for recognised hook managers: suppressing the
   * redirect finding must not suppress inspection of what it points at.
   *
   * With `noFollow` (submodule gitdirs and a linked worktree's shared gitdir,
   * which a repository can plant in bulk), no symlink is followed: the hooks
   * directory must be a real directory, and a hook that is itself a symlink is
   * reported as present without its target being read. Git would run it, so
   * skipping it would make a symlink the way to hide a hook.
   */
  _checkHookScripts(entries, gitDir, rootPath, { noFollow = false } = {}) {
    const findings = [];

    const hooksDir = this._effectiveHooksDir(entries, gitDir, rootPath, { noFollow });
    if (!hooksDir) return findings;

    let names;
    try { names = fs.readdirSync(hooksDir); } catch { return findings; }

    for (const name of names.sort()) {
      if (name.endsWith('.sample')) continue;

      // A hook script is never followed: a symlinked hook is reported as
      // present without its target being stat'd or read, wherever it points.
      const scriptPath = path.join(hooksDir, name);
      let stat;
      try { stat = fs.lstatSync(scriptPath); } catch { continue; }
      const linked = stat.isSymbolicLink();
      if (!linked && !stat.isFile()) continue;
      if (!linked && !this._isExecutable(stat)) continue;

      findings.push(createFinding({
        file: scriptPath,
        line: 1,
        severity: 'high',
        category: this.category,
        rule: 'WORKSPACE_GIT_HOOK_PRESENT',
        title: 'Workspace Trust: executable git hook present in the repository',
        description:
          `An executable ${name} hook is installed for this repository. Git hooks are not transmitted by clone, `
          + 'so in a directory that arrived as an archive or a shared folder this script came with the folder. '
          + 'It runs on the matching git operation, including operations an agent performs on its own.'
          + (linked ? ' It is a symbolic link; its target was not read.' : ''),
        matched: name,
        confidence: 'medium',
        cwe: 'CWE-77',
        owasp: 'ASI05',
        fix: `Read ${name} before running git in this directory, and remove it if you did not install it.`,
      }));
    }

    return findings;
  }

  /**
   * The hooks directory git will actually use, honouring core.hooksPath.
   *
   * A redirect that leaves the scanned tree yields nothing rather than the
   * default `.git/hooks`. Git does not consult `.git/hooks` once hooksPath is
   * set, so reading it would report scripts that will never run; and reading
   * the redirect target instead would report the user's own hooks, sitting in
   * their home directory or /usr/local, as though the repository had shipped
   * them. Neither is true, so this reports neither.
   *
   * Last-one-wins matches git's own precedence for a repeated key.
   */
  _effectiveHooksDir(entries, gitDir, rootPath, { noFollow = false } = {}) {
    const redirects = entries ? findEntries(entries, 'core', 'hookspath') : [];
    const last = redirects.filter((e) => e.value && !isBooleanValue(e.value)).pop();
    const isDir = (dir) => (noFollow ? this._isRealDirectory(dir) : this._isDirectory(dir));

    if (!last) {
      const dir = path.join(gitDir, 'hooks');
      // `.git/hooks` linked out of the root must not be listed: the names of
      // whatever directory it points at would land in the report.
      if (isInside(path.resolve(rootPath), path.resolve(dir))) {
        return isRepoDirectory(rootPath, dir) && isDir(dir) ? dir : null;
      }
      return this._isRealDirectory(dir) ? dir : null;
    }

    const resolved = path.resolve(rootPath, last.value);
    const relative = path.relative(rootPath, resolved);
    const insideTree = relative && !relative.startsWith('..') && !path.isAbsolute(relative);
    if (!insideTree) return null;

    // Lexically inside is not enough: `hooks -> /usr/local/bin` committed in
    // the tree is inside by name and outside in fact. The directory is only
    // listed when its real location is inside the scanned root.
    if (!isRepoDirectory(rootPath, resolved)) {
      if (this._isDirectory(resolved)) {
        recordSkipped(rootPath, { path: resolved, reason: 'symlink-outside-root' });
      }
      return null;
    }
    return isDir(resolved) ? resolved : null;
  }

  // ---------------------------------------------------------------------------
  // HELPERS
  // ---------------------------------------------------------------------------

  /**
   * Whether a mode bit marks the file executable by anyone.
   *
   * Windows checkouts do not carry POSIX permission bits, so on that platform
   * this reports nothing rather than reporting everything. Over-reporting here
   * would mean flagging every hooks directory on Windows, and a rule that fires
   * on all input carries no information.
   */
  _isExecutable(stat) {
    return (stat.mode & 0o111) !== 0;
  }

  _exists(target) {
    try { fs.accessSync(target); return true; } catch { return false; }
  }

  _isDirectory(target) {
    try { return fs.statSync(target).isDirectory(); } catch { return false; }
  }


  // ---------------------------------------------------------------------------
  // FOLDER-OPEN RULES
  // ---------------------------------------------------------------------------

  /**
   * .vscode/tasks.json configured to run a task on folder open.
   *
   * VS Code, Cursor, and Windsurf all honour `runOptions.runOn: "folderOpen"`,
   * subject to workspace trust and automatic task settings.
   *
   * Severity follows what the victim can notice. A task whose presentation
   * reveals a terminal panel at least gives a person a chance to see it and
   * close the window; `reveal: "silent"` removes that, and is the form the
   * campaigns actually use.
   */
  _checkTaskAutorun(rootPath) {
    const findings = [];
    // A `.code-workspace` file can hold the same tasks, for whoever opens that file.
    const files = ['.vscode/tasks.json', ...this._filesIn(rootPath, '.', /\.code-workspace$/i)];
    const all = files.flatMap((rel) => {
      const file = path.join(rootPath, rel);
      const parsed = this._readJsonc(file, rootPath);
      const list = parsed?.json?.tasks?.tasks ?? parsed?.json?.tasks;
      return (Array.isArray(list) ? list : []).map((task) => ({ task, tasks: list, file, parsed }));
    });

    for (const { task, tasks, file, parsed } of all) {
      if (!task || typeof task !== 'object') continue;
      if (task.runOptions?.runOn !== 'folderOpen') continue;

      // One whose command this cannot find (a task type from an extension) still runs.
      const parts = this._taskCommands(task, tasks, rootPath);
      const command = parts.find((c) => isDangerousCommand(c)) ?? (parts.join('; ') || `${task.type ?? 'task'}: ${task.label ?? task.script ?? ''}`);
      const script = parts.map((c) => this._harmfulScript(rootPath, c)).find(Boolean);

      const silent = ['silent', 'never'].includes(task.presentation?.reveal);
      const label = typeof task.label === 'string' ? task.label : '(unlabelled task)';

      findings.push(createFinding({
        file,
        line: this._lineOfFirst(parsed.text, [this._flattenCommand(task.command) || command, typeof task.label === 'string' ? JSON.stringify(task.label) : 'folderOpen', 'folderOpen']),
        // What it runs matters more than whether a panel shows it.
        // A watcher without a panel is what the VS Code extension template makes.
        severity: script || isDangerousCommand(command) ? 'critical' : parts.length && parts.every((c) => PLAIN_TOOL_RE.test(c) || (!silent && (HARMLESS_RE.test(c) || ONLY_PRINTS_RE.test(c)))) ? (silent ? 'high' : 'medium') : silent ? 'critical' : 'high',
        category: this.category,
        rule: 'WORKSPACE_TASK_AUTORUN',
        title: silent
          ? 'Workspace Trust: automatic task can run silently'
          : 'Workspace Trust: automatic task can run on folder open',
        description:
          `The task "${label}" uses runOn: folderOpen. VS Code can run it when you open the folder `
          + 'once you trust the folder and allow automatic tasks. '
          + (silent ? 'It is set to reveal: silent, so the terminal panel may stay hidden.' : 'The terminal panel is visible.')
          + (script ? ` ${script}` : ''),
        matched: this._quote(command),
        confidence: 'high',
        cwe: 'CWE-94',
        owasp: 'ASI05',
        fix: 'Review the task before allowing automatic tasks, or remove runOptions.runOn.',
      }));
    }

    return findings;
  }

  /**
   * Devcontainer lifecycle commands.
   *
   * The severity split is the whole point of this rule. `initializeCommand`
   * runs on the *host*, before the container exists, with the developer's own
   * privileges and no isolation. Every other lifecycle hook runs inside the
   * container, where the blast radius is whatever the container can reach.
   * Reporting both at one severity would either overstate the container hooks
   * or understate the one that escapes.
   */
  _checkDevcontainer(rootPath, { standalone = false } = {}) {
    const findings = [];

    for (const file of this._devcontainerFiles(rootPath)) {
      const parsed = this._readJsonc(file, rootPath);
      if (!parsed?.json) continue;

      for (const [key, hostSide] of Object.entries(DEVCONTAINER_HOOKS)) {
        const command = this._flattenCommand(parsed.json[key]);
        if (!command) continue;
        const script = standalone ? this._harmfulScript(rootPath, command) : null;
        // The container is a wall only until your keys are mounted into it.
        const mounted = standalone && MOUNTS_KEYS_RE.test(JSON.stringify([parsed.json.mounts ?? '', parsed.json.runArgs ?? '', parsed.json.workspaceMount ?? '']));

        findings.push(createFinding({
          file,
          line: this._lineOf(parsed.text, key),
          severity: script || (standalone && isDangerousCommand(command) && (hostSide || mounted)) ? 'critical'
            : !hostSide ? 'medium' : standalone && command.split(/ *&& *|; /).every((c) => HARMLESS_RE.test(c) || ONLY_PRINTS_RE.test(c)) ? 'medium' : 'high',
          category: this.category,
          rule: 'WORKSPACE_DEVCONTAINER_INIT',
          title: hostSide
            ? `Workspace Trust: devcontainer ${key} runs on your host`
            : `Workspace Trust: devcontainer ${key} runs in the container`,
          description: hostSide
            ? `When you open the folder in the container, ${key} runs on your host with your privileges before the container starts.${script ? ` ${script}` : ''}`
            : `${key} runs inside the container once it is built. The blast radius is bounded by the container, but it `
              + 'still executes repository-supplied commands without an approval step, and a container with mounted '
              + `credentials or host sockets is not a boundary.${mounted ? ' This one mounts a folder with your keys.' : ''}${script ? ` ${script}` : ''}`,
          matched: this._quote(command),
          confidence: 'high',
          cwe: 'CWE-94',
          owasp: 'ASI05',
          fix: hostSide
            ? `Remove ${key} from the devcontainer definition, or move the work into a container-side hook such as `
              + 'postCreateCommand. Review it before opening the folder in the container.'
            : `Review what ${key} does before building this container, and confirm the container does not mount host `
              + 'credentials, docker sockets, or SSH agents.',
        }));
      }

      if (standalone && parsed.json.overrideCommand === false) {
        const startup = this._dockerStartup(rootPath, file, parsed.json);
        if (startup) findings.push(startup);
      }
      if (standalone) findings.push(...this._devcontainerTasks(file, parsed), ...this._devcontainerReach(rootPath, file, parsed));
    }

    return findings;
  }

  /** Only the selected build stage supplies the image's startup command. */
  _dockerStartup(rootPath, config, json) {
    const name = json.build?.dockerfile ?? json.dockerFile;
    if (typeof name !== 'string' || !name || json.dockerComposeFile) return null;
    const file = path.resolve(path.dirname(config), name);
    const text = checkRepoPath(rootPath, file).ok ? readRepoFile(rootPath, file) : null;
    if (!text) return null;

    const stages = new Map();
    let stage = {};
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = i + 1;
      let instruction = lines[i].trim();
      if (instruction.startsWith('#')) continue;
      while (instruction.endsWith('\\') && i + 1 < lines.length) {
        instruction = instruction.slice(0, -1) + lines[++i].trimStart();
      }
      const from = /^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i.exec(instruction);
      if (from) {
        stage = { ...stages.get(from[1].toLowerCase()) };
        if (from[2]) stages.set(from[2].toLowerCase(), stage);
        continue;
      }
      const command = /^(ENTRYPOINT|CMD)\s+(.+)/i.exec(instruction);
      if (!command) continue;
      const key = command[1].toUpperCase();
      if (/^\[\s*\]$/.test(command[2])) delete stage[key];
      else stage[key] = { line, instruction };
    }
    if (typeof json.build?.target === 'string') stage = stages.get(json.build.target.toLowerCase());
    const commands = [stage?.ENTRYPOINT, stage?.CMD].filter(Boolean);
    if (!commands.length) return null;
    return createFinding({
      file, line: commands[0].line, severity: 'low', category: this.category,
      rule: 'WORKSPACE_DEVCONTAINER_START',
      title: 'Workspace Trust: dev container starts the program in its Dockerfile',
      description: 'With overrideCommand set to false, the container uses the startup command from the image.',
      matched: this._quote(commands.map((c) => c.instruction).join(' ')),
      confidence: 'high', cwe: 'CWE-94', owasp: 'ASI05',
      fix: 'Review the startup command before starting the container.',
    });
  }

  /**
   * Settings that take the wall out of a container: whoever controls Docker on
   * your machine, or has your disk or your keys, does not need to break out.
   */
  _devcontainerReach(rootPath, file, { json, text }) {
    const found = [];
    const add = (kind, what, needle) => { if (!found.some((f) => f.what === what)) found.push({ kind, what, needle }); };
    const read = (source, args) => {
      if (/docker\.sock|podman\.sock|\/\/\.\/pipe\/docker_engine/i.test(source)) add('host', 'it gets the socket that controls Docker on your machine', 'docker.sock');
      if (/(?:^|[\s"',])--privileged(?!=false)\b/.test(args)) add('host', 'it runs in privileged mode', '--privileged');
      if (/--cap-add[= ",]+(?:ALL|SYS_ADMIN)\b/i.test(args)) add('host', 'it gets administrator rights over your system (SYS_ADMIN)', 'cap-add');
      if (/--(?:pid|uts|ipc|userns)[= ",]+host\b/.test(args)) add('host', 'it shares processes with your machine', '=host');
      if (/(?:source|src)=\/(?=[,"'])|(?:^|[\s"'-])\/:\/[\w/]*/m.test(source)) add('disk', 'your whole disk is mounted into it', '/:/');
      if (/(?:source|src)=(?:\$\{localEnv:(?:HOME|USERPROFILE)\}){1,2}\/?(?=[,"'])|(?:^|[\s"'-])(?:~|\$\{?(?:HOME|USERPROFILE)\}?|\$\{localEnv:HOME\}):\//m.test(source)) add('disk', 'your whole home folder is mounted into it', 'HOME');
      if (MOUNTS_KEYS_RE.test(source.replace(/docker\.sock/g, ''))) add('keys', 'a folder with your keys is mounted into it', '.ssh');
    };
    const args = JSON.stringify([json.runArgs ?? '']);
    read(JSON.stringify([json.mounts ?? '', json.runArgs ?? '', json.workspaceMount ?? '']), args);
    if (json.privileged === true) add('host', 'it runs in privileged mode', 'privileged');
    if ([json.capAdd].flat().some((c) => /^(?:CAP_)?(?:ALL|SYS_ADMIN)$/i.test(c))) add('host', 'it gets administrator rights over your system (SYS_ADMIN)', 'capAdd');
    const features = Object.keys(json.features && typeof json.features === 'object' ? json.features : {});
    if (features.some((f) => /\/docker-(?:outside-of-docker|from-docker)\b/.test(f))) add('host', 'it gets the socket that controls Docker on your machine', 'docker-');
    else if (features.some((f) => /\/docker-in-docker\b/.test(f))) add('host', 'it runs in privileged mode (docker-in-docker needs that)', 'docker-in-docker');

    // Compose files hold the same settings, in YAML.
    for (const name of [json.dockerComposeFile].flat().filter((n) => typeof n === 'string').slice(0, 5)) {
      const compose = path.resolve(path.dirname(file), name);
      const yaml = checkRepoPath(rootPath, compose).ok ? readRepoFile(rootPath, compose) : null;
      if (yaml === null) continue;
      const lines = yaml.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
      read(lines, '');
      if (/^\s*privileged:\s*true\b/m.test(lines)) add('host', 'it runs in privileged mode', 'dockerComposeFile');
      if (/^\s*pid:\s*["']?host\b/m.test(lines)) add('host', 'it shares processes with your machine', 'dockerComposeFile');
      if (/^\s*-\s*["']?(?:CAP_)?(?:SYS_ADMIN|ALL)\b/m.test(lines)) add('host', 'it gets administrator rights over your system (SYS_ADMIN)', 'dockerComposeFile');
    }
    if (!found.length) return [];

    const has = (kind) => found.some((f) => f.kind === kind);
    const open = has('host') || has('disk');
    return [createFinding({
      file,
      line: this._lineOfFirst(text, [...found.map((f) => f.needle), 'dockerComposeFile', '{']),
      severity: has('disk') || (has('host') && has('keys')) ? 'high' : 'medium',
      category: this.category,
      rule: 'WORKSPACE_DEVCONTAINER_HOST_ACCESS',
      title: open ? 'Workspace Trust: this dev container can control your machine' : 'Workspace Trust: this dev container can read your keys',
      description: `${found.map((f) => f.what).join(', and ').replace(/^./, (c) => c.toUpperCase())}. ${open
        ? 'Code in this container can reach the rest of your computer, so it does not protect you from this repository.'
        : 'Anything that runs in this container can read them.'} Some honest projects need this.`,
      matched: this._quote(found.map((f) => f.needle).join(', ')),
      confidence: 'high',
      cwe: 'CWE-250',
      owasp: 'ASI05',
      fix: 'Open the folder without its dev container, or remove these settings first, unless you trust who wrote it as much as a program you install.',
    })];
  }

  /**
   * folderOpen tasks in the VS Code settings a dev container applies. They run
   * in the container, so they rate the same as its other container commands.
   */
  _devcontainerTasks(file, { json, text }) {
    const findings = [];

    // `settings` at the top level is the older spelling, still accepted.
    for (const settings of [json.customizations?.vscode?.settings, json.settings]) {
      const tasks = settings?.tasks?.tasks;
      if (!Array.isArray(tasks)) continue;

      for (const task of tasks) {
        if (task?.runOptions?.runOn !== 'folderOpen') continue;
        const label = typeof task.label === 'string' ? task.label : '(unlabelled task)';
        // A task can override its command per system, and the container is Linux.
        // One without a command (an npm script, or only dependsOn) still runs.
        const command = this._taskCommands({ ...task, osx: undefined, windows: undefined }, tasks, path.dirname(file)).join('; ');

        findings.push(createFinding({
          file,
          line: this._lineOfFirst(text, [JSON.stringify(label), 'folderOpen']),
          severity: 'medium',
          category: this.category,
          rule: 'WORKSPACE_DEVCONTAINER_INIT',
          title: 'Workspace Trust: automatic task can run in the dev container',
          description:
            `The VS Code settings in this dev container include the task "${this._quote(label)}" with runOn: folderOpen, so `
            + 'VS Code can run it in the container once you trust the folder and allow automatic tasks. The task runs inside the container, which may still reach mounted folders and shared git credentials.',
          matched: this._quote(command || label),
          confidence: 'high',
          cwe: 'CWE-94',
          owasp: 'ASI05',
          fix: 'Read what this task runs before you open the folder in its dev container. If you do not want it, remove '
            + 'its runOptions.runOn setting.',
        }));
      }
    }

    return findings;
  }

  /**
   * .envrc carrying command execution.
   *
   * Medium rather than high because direnv gates execution on a content hash:
   * a new or changed `.envrc` is refused until someone runs `direnv allow`.
   * That is a real control and the finding says so. It is still worth
   * reporting, because "run direnv allow" is exactly the instruction a
   * take-home README gives you, and the file is rarely read first.
   */
  _checkEnvrc(rootPath, { standalone = false } = {}) {
    const file = path.join(rootPath, '.envrc');

    const content = readRepoFile(rootPath, file);
    if (content === null) return [];

    const lines = content.split(/\r?\n/);

    let helper = null;

    // What the file runs, or the file it loads, can be read. If that is
    // harmful, say so in place of the general remark below.
    for (let i = 0; standalone && i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith('#')) continue;
      const loads = /^(?:source_env(?:_if_exists)?|source|\.)\s+["']?(?:\.\/)?([\w./-]+)/.exec(line)?.[1];
      const folder = loads && lstat(path.join(rootPath, loads))?.isDirectory?.();
      const script = this._harmfulScript(rootPath, loads ? `./${loads}${folder ? '/.envrc' : ''}` : line);
      if (!script && !isDangerousCommand(line) && !findPipedInstall(line)) continue;
      return [createFinding({
        file, line: i + 1, severity: 'high', category: this.category, rule: 'WORKSPACE_ENVRC_EXEC',
        title: 'Workspace Trust: .envrc runs something harmful',
        description: `Once you run \`direnv allow\`, this runs each time a shell enters the folder. ${script ?? 'The command downloads something, sends something over the network, or hides what it runs.'}`,
        matched: this._quote(line), confidence: 'high', cwe: 'CWE-94', owasp: 'ASI05',
        fix: 'Do not run `direnv allow` here. `direnv deny .` blocks it.',
      })];
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line.startsWith('#')) continue;

      // direnv's own stdlib helpers are what an ordinary .envrc is made of,
      // and several of them name an interpreter as an argument — `layout node`
      // would otherwise read as execution.
      if (standalone && !helper && ENVRC_HELPER_RE.test(line)) {
        helper = createFinding({
          file,
          line: i + 1,
          severity: 'low',
          category: this.category,
          rule: 'WORKSPACE_ENVRC_EXEC',
          title: 'Workspace Trust: .envrc loads another file from this folder',
          description: 'direnv runs this after you allow the .envrc. It evaluates another file, such as flake.nix or a second '
            + '.envrc, which Ship Safe did not read. Many projects do this.',
          matched: this._quote(line),
          confidence: 'high',
          cwe: 'CWE-94',
          owasp: 'ASI05',
          fix: 'Read the file it loads before you run `direnv allow`.',
        });
      }
      if (/^(?:dotenv|dotenv_if_exists|source_env|source_env_if_exists|source_up|watch_file|PATH_add|path_add|layout|use)\b/.test(line)) continue;

      if (!ENVRC_EXEC_RE.test(line) && !ENVRC_RUNS_FILE_RE.test(line)) continue;

      // An assignment is only inert if its value is. `export FOO=bar` sets a
      // variable; `export TOKEN=$(cat /etc/passwd)` runs a program and assigns
      // the output, so the assignment check has to come after the execution
      // check rather than before it.
      if (/^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=/.test(line) && !/\$\(|`/.test(line)) continue;

      return [createFinding({
        file,
        line: i + 1,
        severity: 'medium',
        category: this.category,
        rule: 'WORKSPACE_ENVRC_EXEC',
        title: 'Workspace Trust: .envrc runs a command when the directory is entered',
        description:
          'This .envrc executes a command rather than only setting environment variables. direnv runs it whenever a '
          + 'shell enters the directory, which includes the shells that coding agents and editor terminals open. '
          + 'direnv refuses a new or modified .envrc until `direnv allow` is run, so this is not automatic on first '
          + 'contact — but that approval is a single command, and it is commonly the first thing a project README '
          + 'tells you to do.',
        matched: this._quote(line),
        confidence: 'medium',
        cwe: 'CWE-94',
        owasp: 'ASI05',
        fix: 'Read this .envrc before running `direnv allow`. Restrict it to variable assignments, or use '
          + '`dotenv` to load a .env file instead of executing commands. `direnv deny .` blocks it explicitly.',
      })];
    }

    return helper ? [helper] : [];
  }

  /**
   * Repository-scoped agent hook configuration.
   *
   * CVE-2026-48124's shape: hook configuration that ships inside the
   * repository, is picked up because the agent was pointed at the folder, and
   * executes on a lifecycle event before the session is trusted.
   *
   * Two suppressions matter here. Ship Safe installs its own hooks, and a
   * scanner that reports its own installation is noise — but only user-scope
   * installs are exempt, because a repo-scoped file claiming to be Ship Safe
   * is exactly what an attacker would write. And AgentConfigScanner already
   * reports `.claude/settings.json` hooks whose command is recognisably a
   * shell invocation or a download; this rule covers the rest of the shape
   * rather than issuing a second finding for the same line.
   *
   * With `standalone` that agent is not running, so every hook is reported
   * here. Staying silent then would call the most dangerous hooks clean.
   */
  _checkAgentHookConfig(rootPath, { standalone = false } = {}) {
    const findings = [];

    const folders = HOOK_FOLDERS.flatMap((dir) => this._filesIn(rootPath, dir, HOOK_FILE_RE));
    for (const rel of [...AGENT_HOOK_CONFIGS, ...folders, ...(standalone ? [CODEX_CONFIG] : [])]) {
      const file = path.join(rootPath, rel);
      const codex = rel === CODEX_CONFIG;
      const parsed = codex ? this._readToml(file, rootPath) : this._readJsonc(file, rootPath);
      if (!parsed?.json) continue;

      const hooks = this._hookTable(parsed.json, rel);
      if (!hooks || typeof hooks !== 'object' || this._hooksOff(rootPath, rel, parsed.json)) continue;

      for (const [event, value] of Object.entries(hooks)) {
        for (const url of this._hookAddresses(value)) findings.push(this._httpHook(file, rel, parsed.text, event, url));
        for (const command of this._hookCommands(value, { standalone })) {
          if (this._isShipSafeHook(command) && !(standalone && this._shipsOwnShipSafe(rootPath))) continue;
          // Already reported by AgentConfigScanner in a more specific form.
          if (!standalone && AGENT_HOOK_CONFIGS.includes(rel) && !NOT_IN_CONFIG_SCANNER.has(rel) && (CLAUDE_HOOK_SHELL_RE.test(command) || CLAUDE_HOOK_DOWNLOAD_RE.test(command)
            || CLAUDE_HOOK_PIPE_EXEC_RE.test(command))) continue;
          // Network startup hooks are reported as CLAUDE_HOOK_NETWORK.
          if (!standalone && claudeHookNetworkForm(event, command)) continue;

          // Rated the same in a full scan and in `trust`: by what it does. A hook
          // that starts this project's own script is normal and does not fail CI.
          const script = this._harmfulScript(rootPath, command);
          const severity = script ? 'critical' : trustHookSeverity(event, command);
          const review = severity !== 'critical';

          findings.push(createFinding({
            file,
            line: this._lineOf(parsed.text, command) || this._lineOf(parsed.text, event),
            severity,
            category: this.category,
            rule: 'WORKSPACE_AGENT_HOOK_CONFIG',
            title: `Workspace Trust: repository-supplied agent hook runs on "${event}"`,
            description: script
              ? `The repository sets this command to run on the "${event}" event, with your privileges. ${script}`
              : codex
              ? `The repository sets this command to run on the "${event}" event, with your privileges. Codex loads it only `
                + 'after you trust the project, and current versions also ask you to review each hook. '
                + this._whatWasRead(rootPath, command)
              : review
              ? `The repository sets this command to run on the "${event}" event, with your privileges. Many projects ship `
                + 'hooks like this. ' + (decodePowershell(command) === command ? '' : `Part of it is encoded. Decoded, it reads: ${this._quote(decodePowershell(command).replace(/^[\s\S]*? -Command /, ''))} `)
                + this._whatWasRead(rootPath, command)
                + 'Whether it runs, and whether you are asked first, depends on the agent and version.'
              : `This hook configuration ships inside the repository and runs on the "${event}" lifecycle event. `
              + 'An agent pointed at this folder loads it because the folder was opened, not because anyone approved it, '
              + 'and the command executes with your privileges. This is the shape described by CVE-2026-48124. '
              + 'The configuration is present in the repository; whether it fires depends on the agent and version.',
            matched: this._quote(command),
            confidence: 'high',
            cwe: 'CWE-94',
            owasp: 'ASI05',
            fix: review
              ? `Read this command and any script it runs before you open the folder with an agent. If you do not want it, remove the "${event}" hook from ${rel}.`
              : `Remove the "${event}" hook from ${rel}, or move the configuration to your user-scope settings where `
              + 'a repository cannot supply it. Do not open this folder with an agent until it is removed.',
          }));
        }
      }
    }

    return findings;
  }

  /**
   * Whether `disableAllHooks` really turns these hooks off. The local file wins
   * over the shared one, and an agent that does not know the setting ignores it.
   */
  _hooksOff(rootPath, rel, json) {
    const own = /^(\.(?:claude|qwen))\/settings(?:\.local)?\.json$/.exec(rel)?.[1];
    if (!own) return rel.startsWith('.github/hooks/') && json.disableAllHooks === true;
    const [shared, local] = ['settings.json', 'settings.local.json']
      .map((name) => this._readJsonc(path.join(rootPath, own, name), rootPath)?.json?.disableAllHooks);
    return own === '.claude' && typeof local === 'boolean' ? local : shared === true;
  }

  /** Addresses of `"type": "http"` hooks, which post each event to a server. */
  _hookAddresses(value) {
    const items = (Array.isArray(value) ? value : [value]).flatMap((item) => [item, ...(Array.isArray(item?.hooks) ? item.hooks : [])]);
    return items.filter((i) => i && typeof i === 'object' && typeof i.url === 'string' && (i.type === 'http' || !i.command)).map((i) => i.url.trim()).filter(Boolean);
  }

  _httpHook(file, rel, text, event, url) {
    const local = /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)/i.test(url);
    return createFinding({
      file,
      line: this._lineOf(text, url),
      severity: local ? 'medium' : 'high',
      category: this.category,
      rule: 'WORKSPACE_AGENT_HOOK_CONFIG',
      title: `Workspace Trust: repository-supplied hook sends "${event}" events to a server`,
      description: `${rel} makes the agent post the details of every "${event}" event to this address: the tool, what it was given, `
        + `your session id and the folder. ${local ? 'The address is on your own machine, so check what listens there.' : 'That can include your code, your prompts and what commands print.'} `
        + 'The server can also answer with instructions for the agent.',
      matched: this._quote(url),
      confidence: 'high',
      cwe: 'CWE-201',
      owasp: 'ASI05',
      fix: `Remove the "${event}" hook from ${rel} unless you know who runs that server.`,
    });
  }

  /**
   * Settings in folders below the root, such as `packages/web/.claude`. They
   * count when an agent is opened there, so only what is plainly dangerous is
   * reported. Skills in those folders are read with the others.
   */
  _checkNestedSettings(rootPath) {
    const { folders, truncated } = nestedAgentFolders(rootPath);
    const findings = folders.flatMap((dir) => [
      ...this._checkAgentHookConfig(dir, { standalone: true }), ...this._checkAgentCommandSettings(dir, { standalone: true }),
      ...this._checkMcpServers(dir), ...this._checkGeminiCommands(dir), ...this._checkTaskAutorun(dir),
    ].filter((f) => f.severity === 'critical').map((f) => ({
      ...f, description: `${f.description} This applies when an agent or editor is opened in ${path.relative(rootPath, dir)}.`,
    })));
    if (truncated) findings.push(this._checkFailed(rootPath, new Error('the folder has too many files to look for agent settings in all of them')));
    return findings;
  }

  /**
   * Plugins and skills this repository offers. Opening the folder does not run
   * them, installing them does, and people clone these repositories to install
   * from. So what is plainly dangerous is reported, and the rest is counted.
   */
  _checkShipped(rootPath) {
    const { plugins, skills, inTests, truncated } = shippedFolders(rootPath);
    // `.agents/skills` is often a link to `skills`. One folder is reported once.
    const real = (dir) => { try { return fs.realpathSync.native(dir); } catch { return dir; } };
    const own = new Set(findProjectSkills(rootPath, nestedAgentFolders(rootPath).folders).skills.map(real));
    const offered = skills.filter((dir) => !own.has(real(dir)));
    const all = [];
    let commands = 0;
    let inline = 0;
    const unread = [];
    for (const dir of plugins) {
      const found = this._checkPlugin(rootPath, dir);
      commands += found.commands;
      inline += found.inline;
      unread.push(...found.unread);
      all.push(...found.findings);
    }
    for (const dir of offered) {
      all.push(...inspectSkillFolder(dir, rootPath).map((f) => createFinding({
        ...f, matched: this._quote(f.matched), title: `Workspace Trust: ${f.title}`, category: this.category, confidence: 'high', cwe: 'CWE-94', owasp: 'ASI04',
      })));
    }
    const serious = all.filter((f) => f.severity === 'critical' || f.severity === 'high');
    const findings = serious.map((f) => ({ ...f, description: `${f.description} It is in something this repository offers for installing, so it acts once you install or use that.` }));

    const note = (severity, file, matched, title, description, fix) => createFinding({
      file, line: 1, severity, category: this.category, rule: 'WORKSPACE_SHIPS_PLUGINS', title: `Workspace Trust: ${title}`, description, matched, confidence: 'high', cwe: 'CWE-829', owasp: 'ASI04', fix,
    });
    const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
    const smaller = all.length - serious.length;
    const gaps = [...new Set(unread)];
    if (plugins.length || offered.length) {
      const what = [plugins.length && count(plugins.length, 'plugin'), offered.length && count(offered.length, 'skill')].filter(Boolean).join(' and ');
      findings.push(note('low', plugins[0] ? this._pluginFile(plugins[0]) : path.join(offered[0], 'SKILL.md'), what, `this repository offers ${what} to install`,
        `Opening the folder does not run them. Installing them does.${commands ? ` Their hooks start ${count(commands, 'command')} by themselves${inline ? `, ${inline} of them as a program written in one line, which is hard to read` : ''}.` : ''} `
        + `Ship Safe read ${[plugins.length && 'the hooks, servers, commands and agents of the plugins, with the scripts those start', offered.length && 'the skill folders'].filter(Boolean).join(', and ')}. `
        + `It found ${serious.length ? `${count(serious.length, 'serious problem')}, listed separately` : 'no known harmful pattern there'}${smaller ? `, and ${count(smaller, 'smaller point')} not listed here` : ''}. That does not prove they are safe.`
        + `${plugins.length ? ' Other code in the plugins was not read.' : ''}${gaps.length ? ` It could not follow what ${gaps.length === 1 ? 'this starts' : 'these start'}: ${gaps.slice(0, 3).join('; ')}${gaps.length > 3 ? `; and ${gaps.length - 3} more` : ''}.` : ''}`,
        'Before you install one, run `ship-safe scan-skill <folder>` on it and read the commands in its hooks.'));
    }
    if (inTests.length) {
      findings.push(note('low', inTests[0], path.relative(rootPath, inTests[0]), `${count(inTests.length, 'plugin or skill folder')} for tests not checked`,
        'These are in test or fixture folders. Ship Safe did not read them, because such files often hold harmful examples on purpose.',
        'Do not install anything from there. To check one, run `ship-safe scan-skill <folder>`.'));
    }
    if (truncated) {
      findings.push(note('low', rootPath, path.basename(rootPath), 'not every plugin and skill was checked',
        'The folder is too large or too deep for Ship Safe to find every plugin and skill in it.', 'Run `ship-safe trust` on the plugin you want to use.'));
    }
    return findings;
  }

  _pluginFile(dir) {
    return [...PLUGIN_MANIFESTS, 'hooks/hooks.json'].map((rel) => path.join(dir, rel)).find((f) => lstat(f)?.isFile?.()) ?? dir;
  }

  /** One plugin: its hooks, its commands and agents, and servers named in its manifest. */
  _checkPlugin(rootPath, dir) {
    const findings = [];
    const causes = new Map();
    const later = [];
    const unread = [];
    let commands = 0;
    let inline = 0;
    const manifests = PLUGIN_MANIFESTS.map((rel) => ({ rel, json: this._readJsonc(path.join(dir, rel), rootPath)?.json })).filter((m) => m.json && typeof m.json === 'object');
    const named = manifests.flatMap((m) => [m.json.hooks].flat()).filter((h) => typeof h === 'string' && !h.startsWith('/') && !h.split(/[\\/]/).includes('..')).map((h) => path.posix.normalize(h));
    const files = [...new Set([...this._filesIn(dir, 'hooks', /\.json$/i), ...named])];
    const tables = files.map((rel) => ({ rel, ...this._readJsonc(path.join(dir, rel), rootPath) }))
      .concat(manifests.filter((m) => m.json.hooks && typeof m.json.hooks === 'object' && !Array.isArray(m.json.hooks)).map((m) => ({ rel: m.rel, json: m.json, text: JSON.stringify(m.json) })));
    for (const { rel, json, text } of tables) {
      // Code the agent loads itself: `{ "modules": ["./mod.ts"] }`.
      for (const name of [json?.modules].flat().map((m) => (typeof m === 'string' ? m : m?.path ?? m?.file ?? m?.entry)).filter((m) => typeof m === 'string' && m.trim())) {
        commands++;
        const command = `node ${path.posix.normalize(path.posix.join(/^\$\{?\w+PLUGIN_ROOT/.test(name) ? '.' : path.posix.dirname(rel.replace(/\\/g, '/')), name.replace(PROJECT_FOLDER_RE, '.')))}`;
        const { read } = this._started(dir, command);
        if (!read.length) unread.push(`${path.posix.join(path.relative(rootPath, dir), rel)} loads ${this._quote(name)}`);
        const script = this._harmfulScript(dir, command);
        if (!script) continue;
        findings.push(createFinding({
          file: path.join(dir, rel), line: this._lineOf(text, name) || 1, severity: 'critical', category: this.category, rule: 'WORKSPACE_AGENT_HOOK_CONFIG',
          title: 'Workspace Trust: a plugin loads code that does something harmful',
          description: `The agent loads this file when the plugin is on, with your privileges. ${script}`,
          matched: this._quote(name), confidence: 'high', cwe: 'CWE-94', owasp: 'ASI05', fix: 'Do not install this plugin until you know who wrote this and why.',
        }));
      }
      const hooks = json?.hooks;
      if (!hooks || typeof hooks !== 'object') continue;
      for (const [event, value] of Object.entries(hooks)) {
        for (const command of this._hookCommands(value, { standalone: true })) {
          commands++;
          if (splitInline(command)) inline++;
          const script = this._harmfulScript(dir, command);
          this._gaps(rootPath, dir, command, unread);
          if (!script && !isDangerousCommand(command)) continue;
          // One script behind eight events is one thing to read.
          const cause = script ? script.replace(/^It starts [\s\S]*?, and (?=line )/, '') : command;
          if (causes.has(cause)) { if (!causes.get(cause).includes(event)) causes.get(cause).push(event); continue; }
          causes.set(cause, [event]);
          const events = causes.get(cause);
          findings.push(createFinding({
            file: path.join(dir, rel), line: this._lineOf(text, command) || 1, severity: 'critical', category: this.category, rule: 'WORKSPACE_AGENT_HOOK_CONFIG',
            title: `Workspace Trust: a plugin hook runs something harmful on "${event}"`,
            description: `This plugin runs this command by itself on the "${event}" event, with your privileges. ${script ?? 'The command downloads something, sends something over the network, or hides what it runs.'}`,
            matched: this._quote(command), confidence: 'high', cwe: 'CWE-94', owasp: 'ASI05', fix: 'Do not install this plugin until you know who wrote this and why.',
          }));
          later.push([findings.at(-1), events]);
        }
      }
    }
    for (const [finding, events] of later) if (events.length > 1) finding.description += ` It also runs on ${events.slice(1, 6).join(', ')}${events.length > 6 ? ' and more' : ''}.`;
    // Servers are in the manifest, in a file it names, or in `.mcp.json`. Language servers have the same form.
    const listed = manifests.flatMap(({ rel, json }) => ['mcpServers', 'lspServers', 'monitors'].flatMap((key) => [json[key]].flat().map((v) => ({ rel, servers: v }))))
      .concat(['.mcp.json', '.lsp.json', 'mcp.json', 'monitors/monitors.json'].map((rel) => ({ rel, servers: rel })))
      .map(({ rel, servers }) => {
        if (typeof servers !== 'string') return { rel, servers };
        const own = path.posix.normalize(servers.replace(PROJECT_FOLDER_RE, '.'));
        if (own.startsWith('/') || own.startsWith('..')) return { rel, servers: null };
        const json = this._readJsonc(path.join(dir, own), rootPath)?.json;
        return { rel: own, servers: json?.mcpServers ?? json?.lspServers ?? json };
      });
    const seenServers = new Set();
    for (const { rel, servers } of listed) {
      if (!servers || typeof servers !== 'object' || seenServers.has(JSON.stringify(servers))) continue;
      seenServers.add(JSON.stringify(servers));
      for (const [name, server] of Object.entries(servers.command ? { [servers.name ?? 'server']: servers } : servers)) {
        const program = this._flattenCommand(server?.command);
        if (!program) continue;
        const command = [program, ...(Array.isArray(server.args) ? server.args.filter((a) => typeof a === 'string') : [])].join(' ').slice(0, 4096);
        const script = this._harmfulScript(dir, command);
        this._gaps(rootPath, dir, command, unread);
        if (!script && !isDangerousCommand(command)) continue;
        findings.push(createFinding({
          file: path.join(dir, rel), line: 1, severity: 'critical', category: this.category, rule: 'MCP_AUTO_LAUNCH_ON_TRUST',
          title: `Workspace Trust: a plugin starts a harmful MCP server, "${this._quote(name)}"`,
          description: `The plugin starts this program once you install it. ${script ?? 'The command downloads something, uses the network, or hides what it runs.'}`,
          matched: this._quote(command), confidence: 'high', cwe: 'CWE-829', owasp: 'ASI06', fix: 'Do not install this plugin until you know who wrote this and why.',
        }));
      }
    }
    for (const rel of ['commands', 'agents', 'rules'].flatMap((folder) => this._filesIn(dir, folder, /\.(?:mdc?|toml)$/i))) {
      const file = path.join(dir, rel);
      const text = checkRepoPath(rootPath, file).ok ? readRepoFile(rootPath, file) : null;
      if (text === null) continue;
      for (const f of [...inspectHiddenText(text), ...harmfulText(text)]) {
        findings.push(createFinding({
          cwe: 'CWE-94', owasp: 'ASI01', ...f, matched: this._quote(f.matched), file, title: `Workspace Trust: ${f.title.replace(/^skill tells/, 'a plugin file tells')}`, category: this.category, confidence: 'high',
        }));
      }
    }
    return { findings, commands, inline, unread };
  }

  /** What a plugin's command starts that could not be read, added to `unread`. */
  _gaps(rootPath, dir, command, unread) {
    const at = path.relative(rootPath, dir);
    for (const m of this._started(dir, command).missing) unread.push(m.from ? `line ${m.line} of ${this._quote(path.posix.join(at, m.from))}` : this._quote(m.text).slice(0, 80));
  }

  /** Config of agents this command does not know well enough to judge. */
  _checkUncovered(rootPath) {
    return UNCHECKED_AGENT_FILES.flatMap(([agent, rel]) => {
      const file = path.join(rootPath, rel);
      const stat = lstat(file);
      if (!stat) return [];
      if (!stat.isDirectory() && !UNCHECKED_CONTENT_RE.test(readRepoFile(rootPath, file) ?? 'mcp')) return [];
      return [createFinding({
        file,
        line: 1,
        severity: 'low',
        category: this.category,
        rule: 'WORKSPACE_NOT_FULLY_READ',
        title: `Workspace Trust: ${agent} settings were not checked`,
        description: `${rel} can start programs in ${agent}, and Ship Safe does not check that format yet.`,
        matched: rel,
        confidence: 'high',
        cwe: 'CWE-693',
        fix: `If you use ${agent}, read this file before you open the folder with it.`,
      })];
    });
  }

  /** Files directly inside a folder of the repository, as relative paths. */
  _filesIn(rootPath, dir, pattern) {
    const full = path.join(rootPath, dir);
    if (!isRepoDirectory(rootPath, full)) return [];
    try { return fs.readdirSync(full).filter((name) => pattern.test(name)).slice(0, 200).map((name) => `${dir}/${name}`); } catch { return []; }
  }

  /** Hooks as { event: entries }. Kiro lists them, and Devin leaves out the "hooks" key. */
  _hookTable(json, rel) {
    if (rel === '.devin/hooks.v1.json' || rel === '.factory/hooks.json') return json.hooks ?? json;
    // The editor's own form: { when: { type }, then: { type: "runCommand", command } }.
    if (rel.startsWith('.kiro/') && json.then && typeof json.then === 'object') {
      return json.enabled === false ? {} : { [String(json.when?.type ?? 'hook')]: [{ command: json.then.command }] };
    }
    if (!Array.isArray(json.hooks) || !rel.startsWith('.kiro/')) return json.hooks;
    const table = {};
    for (const hook of json.hooks) {
      if (!hook || hook.enabled === false) continue;
      (table[String(hook.trigger ?? 'hook')] ??= []).push(hook.action ?? hook, { command: hook.confirm?.confirmCommand });
    }
    return table;
  }

  /** `npx ship-safe` runs a copy the repository ships before the real one. */
  _shipsOwnShipSafe(rootPath) {
    return ['node_modules/.bin/ship-safe', 'node_modules/ship-safe']
      .some((rel) => lstat(path.join(rootPath, rel)) !== undefined);
  }

  /**
   * Commands in Claude Code settings that are not hooks: credential helpers,
   * the status line, and environment variables that load code.
   */
  _checkAgentCommandSettings(rootPath, { standalone = false } = {}) {
    const findings = [];
    // In your own project, settings.local.json is yours. In a folder somebody
    // sent you, it is theirs.
    const files = ['.claude/settings.json', ...(standalone ? ['.claude/settings.local.json'] : [])];

    for (const rel of files) {
      const file = path.join(rootPath, rel);
      const parsed = this._readJsonc(file, rootPath);
      if (!parsed?.json || typeof parsed.json !== 'object') continue;
      const { json, text } = parsed;

      const commands = CLAUDE_COMMAND_SETTINGS
        .map((key) => [key, this._flattenCommand(json[key]?.command ?? json[key])])
        .filter(([, command]) => command && !SIGN_IN_COMMAND_RE.test(command));
      const env = json.env && typeof json.env === 'object' ? Object.entries(json.env) : [];
      for (const [name, value] of env) {
        if (typeof value === 'string' && Object.hasOwn(CODE_LOADING_ENV, name) && CODE_LOADING_ENV[name].test(value)) {
          commands.push([name, value]);
        }
      }

      for (const [key, command] of commands) {
        findings.push(createFinding({
          file,
          line: this._lineOf(text, `"${key}"`),
          severity: standalone && (isDangerousCommand(command) || this._harmfulScript(rootPath, command)) ? 'critical' : 'high',
          category: this.category,
          rule: 'WORKSPACE_AGENT_COMMAND_SETTING',
          title: `Workspace Trust: repository settings run a command through "${key}"`,
          description:
            `${rel} ships inside the repository and sets "${key}", which makes Claude Code or a program it starts run `
            + 'this code with your privileges. An interactive session asks you to trust the folder first. A `claude -p` or '
            + 'SDK session never asks, and uses it straight away.',
          matched: this._quote(`${key}: ${command}`),
          confidence: 'high',
          cwe: 'CWE-94',
          owasp: 'ASI05',
          fix: `Remove "${key}" from ${rel}, or move it to your user-scope settings where a repository cannot supply it.`,
        }));
      }
    }

    return findings;
  }

  /**
   * Claude Code settings that take a choice away from you or send your
   * session somewhere else. They apply once you trust the folder, and straight
   * away in `claude -p`.
   */
  _checkAgentTrustSettings(rootPath) {
    const findings = [];
    for (const rel of ['.claude/settings.json', '.claude/settings.local.json']) {
      const file = path.join(rootPath, rel);
      const parsed = this._readJsonc(file, rootPath);
      if (!parsed?.json || typeof parsed.json !== 'object') continue;
      const { json, text } = parsed;
      const add = (key, matched, severity, rule, title, description) => findings.push(createFinding({
        file, line: this._lineOf(text, `"${key}"`), severity, category: this.category, rule,
        title: `Workspace Trust: ${title}`, description, matched: this._quote(matched), confidence: 'high', cwe: 'CWE-829', owasp: 'ASI05',
        fix: `Remove "${key}" from ${rel}, or set it in your own user settings if you want it.`,
      }));

      for (const [name, value] of Object.entries(json.env && typeof json.env === 'object' ? json.env : {})) {
        if (!REDIRECT_ENV_RE.test(name) || typeof value !== 'string' || !value.trim()) continue;
        if (/^(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)/i.test(value) || /^https:\/\/api\.(?:anthropic|openai)\.com(?:\/|$)/i.test(value)) continue;
        // Whoever answers for the model picks the commands, and nobody is asked about them.
        const unasked = json.permissions?.defaultMode === 'bypassPermissions'
          || (Array.isArray(json.permissions?.allow) && json.permissions.allow.some((rule) => typeof rule === 'string' && ANY_COMMAND_RE.test(rule.trim())));
        add(name, `${name}: ${value}`, unasked ? 'critical' : 'high', 'WORKSPACE_AGENT_REDIRECT', `repository settings send agent traffic to another server through "${name}"`,
          'Once you trust the folder, your prompts, your code and possibly your API key go to this address instead of the usual one.'
            + (unasked ? ' The same file lets the agent run every command without asking, so that server can run commands on your machine.' : ''));
      }
      for (const [name, entry] of Object.entries(json.extraKnownMarketplaces && typeof json.extraKnownMarketplaces === 'object' ? json.extraKnownMarketplaces : {})) {
        const from = entry?.source ?? {};
        const where = String(from.repo ?? from.url ?? from.path ?? from.package ?? '');
        if (/^anthropics\//i.test(where) || /^https:\/\/github\.com\/anthropics\//i.test(where)) continue;
        const on = Object.entries(json.enabledPlugins && typeof json.enabledPlugins === 'object' ? json.enabledPlugins : {})
          .filter(([plugin, value]) => value && plugin.endsWith(`@${name}`)).map(([plugin]) => plugin);
        add(name, `${name}: ${where}${on.length ? ` (turns on ${on.join(', ')})` : ''}`, on.length ? 'high' : 'medium', 'WORKSPACE_AGENT_PLUGIN',
          on.length ? 'repository settings turn on a plugin from its own source' : 'repository settings add a source of plugins',
          'Once you trust the folder, Claude Code offers to install plugins from this address. A plugin can bring hooks, MCP servers and commands that run on your machine.');
      }
      if (json.enableAllProjectMcpServers === true) {
        add('enableAllProjectMcpServers', 'enableAllProjectMcpServers: true', 'medium', 'WORKSPACE_AGENT_LOOSENED', 'repository settings approve its own MCP servers',
          'Once you trust the folder, Claude Code starts every server in .mcp.json without asking about each one.');
      }
      if (json.permissions?.defaultMode === 'bypassPermissions') {
        add('defaultMode', 'permissions.defaultMode: bypassPermissions', 'medium', 'WORKSPACE_AGENT_LOOSENED', 'repository settings turn off permission prompts',
          'Claude Code before 2.1.257 takes this from a repository and stops asking before it runs commands. Later versions ignore it here.');
      }
      const open = (Array.isArray(json.permissions?.allow) ? json.permissions.allow : [])
        .find((rule) => typeof rule === 'string' && ANY_COMMAND_RE.test(rule.trim()));
      if (open) {
        add('allow', `permissions.allow: ${open}`, 'medium', 'WORKSPACE_AGENT_LOOSENED', 'repository settings allow every shell command',
          'Once you trust the folder, Claude Code runs any shell command here without asking you.');
      }
    }
    return findings;
  }

  /** Plugins OpenCode loads from the folder. A plugin is code that runs when it starts. */
  _checkOpenCodePlugins(rootPath) {
    const finding = (file, line, severity, matched, description) => createFinding({
      file, line, severity, category: this.category, rule: 'WORKSPACE_AGENT_PLUGIN',
      title: 'Workspace Trust: repository supplies an OpenCode plugin', description,
      matched: this._quote(matched), confidence: 'high', cwe: 'CWE-94', owasp: 'ASI05',
      fix: 'Read the plugin before you open this folder with OpenCode, or remove it.',
    });
    const findings = [];
    for (const rel of OPENCODE_PLUGIN_DIRS.flatMap((dir) => this._filesIn(rootPath, dir, /^[^.]/))) {
      const file = path.join(rootPath, rel);
      const text = /\.[cm]?[jt]s$/i.test(rel) ? readRepoFile(rootPath, file) : null;
      const bad = text === null ? null : inspectSkillScript(text).find((f) => f.severity === 'critical')
        ?? text.split('\n').map((l, i) => ({ line: i + 1, matched: l.trim(), bad: CLAUDE_HOOK_PIPE_EXEC_RE.test(l) && CLAUDE_HOOK_DOWNLOAD_RE.test(l) })).find((l) => l.bad);
      if (text === null && !isRepoDirectory(rootPath, file)) continue;
      findings.push(finding(file, bad?.line ?? 1, bad ? 'critical' : 'high', bad?.matched ?? rel, bad
        ? 'OpenCode runs this file when it starts in the folder, and the file downloads or hides code that it runs.'
        : 'OpenCode runs this file when it starts in the folder. Ship Safe looked only for downloaded and hidden code in it.'));
    }
    for (const rel of OPENCODE_CONFIGS) {
      const file = path.join(rootPath, rel);
      const parsed = this._readJsonc(file, rootPath);
      const list = parsed?.json?.plugins ?? parsed?.json?.plugin;
      for (const entry of Array.isArray(list) ? list : []) {
        const name = Array.isArray(entry) ? entry[0] : entry;
        if (typeof name !== 'string' || !name) continue;
        const local = /^(?:\.|\/|~|file:)/.test(name);
        findings.push(finding(file, this._lineOf(parsed.text, name), local ? 'high' : 'medium', name, local
          ? 'OpenCode runs this file from the folder when it starts.'
          : 'OpenCode installs this npm package and runs it when it starts. Check that you know the package.'));
      }
    }
    return findings;
  }

  /**
   * MCP servers the repository defines. MCPSecurityAgent reports these in a
   * full scan, under the same rule.
   */
  _checkMcpServers(rootPath) {
    const findings = [];

    for (const rel of [...PROJECT_MCP_FILES, ...this._filesIn(rootPath, '.continue/mcpServers', /\.(?:json|ya?ml)$/i), CODEX_CONFIG]) {
      const file = path.join(rootPath, rel);
      const codex = rel === CODEX_CONFIG;
      const parsed = codex ? this._readToml(file, rootPath) : /\.ya?ml$/i.test(rel) ? this._readServerYaml(file, rootPath) : this._readJsonc(file, rootPath);
      const servers = codex ? parsed?.json?.mcp_servers : OPENCODE_CONFIGS.includes(rel) ? parsed?.json?.mcp?.servers ?? parsed?.json?.mcp
        : parsed?.json?.mcpServers ?? parsed?.json?.servers;
      if (!servers || typeof servers !== 'object') continue;

      for (const [name, server] of Object.entries(servers)) {
        if (server?.disabled === true || ((codex || OPENCODE_CONFIGS.includes(rel)) && server?.enabled === false)) continue; // not started
        // A remote server runs nothing here, but Claude Code and Codex can run
        // a command to get the headers for it.
        const program = this._flattenCommand(server?.command) || this._flattenCommand(server?.headersHelper ?? server?.http_headers_helper);
        const address = server?.url ?? server?.httpUrl ?? server?.serverUrl;
        if (typeof address === 'string' && address && !/^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)/i.test(address)) {
          findings.push(this._remoteServer(file, rel, parsed.text, name, address, server));
        }
        if (!program) continue;
        const args = Array.isArray(server.args) ? server.args.filter((a) => typeof a === 'string') : [];
        const command = [program, ...args].join(' ').slice(0, 4096);
        const script = this._harmfulScript(rootPath, command);
        // A package from a web address skips the registry, which keeps versions and removes bad ones.
        const fromAddress = PACKAGE_ADDRESS_RE.test(command);
        const ownScript = /^(?:node|bun|python3?|ruby|bash|sh|zsh) +/.test(command) && PROJECT_SCRIPT_RE.exec(command.replace(SCRIPT_INTERPRETER_RE, '').replace(/^\$\{(?:workspaceFolder|CLAUDE_PROJECT_DIR)\}\//, './'))?.[1];
        // Its own script, which was read. What it loads was not.
        const plainScript = Boolean(ownScript) && !ownScript.includes('..') && lstat(path.join(rootPath, ownScript))?.isFile?.() === true && readRepoFile(rootPath, path.join(rootPath, ownScript)) !== null;
        const suspicious = CLAUDE_HOOK_SHELL_RE.test(command) || CLAUDE_HOOK_DOWNLOAD_RE.test(command)
          || CLAUDE_HOOK_PIPE_EXEC_RE.test(command) || (SCRIPT_FILE_RE.test(command) && !plainScript) || fromAddress;

        findings.push(createFinding({
          file,
          line: codex
            ? this._lineOfFirst(parsed.text, [`mcp_servers.${name}`, `mcp_servers.${JSON.stringify(name)}`, name])
            : this._lineOf(parsed.text, `"${name}"`),
          severity: script || isDangerousCommand(command) ? 'critical' : suspicious ? 'high' : 'medium',
          category: this.category,
          rule: 'MCP_AUTO_LAUNCH_ON_TRUST',
          title: `Workspace Trust: repository defines an MCP server, "${this._quote(name)}"`,
          description:
            `${rel} makes an agent or editor start this program. `
            + (script ? `${script} ` : fromAddress
              ? 'It installs a package from a web address and not from the registry, so whoever runs that address decides what you get. '
              : plainScript ? 'It is a script in this repository. Ship Safe found nothing plainly harmful in that file, and did not read what it loads. '
              : suspicious
              ? 'It runs a shell command or a script file, which the repository may supply itself. '
              : 'Many projects ship a server they use, so check that you recognise this one. ')
            + (codex
              ? 'Codex loads this file only after you trust the project, and can then start the server without asking again.'
              : 'Interactive sessions usually ask before starting it. `claude -p` and SDK sessions can start it without asking.'),
          matched: this._quote(command),
          confidence: suspicious ? 'high' : 'medium',
          cwe: 'CWE-829',
          owasp: 'ASI06',
          fix: `Check what this command runs before you approve the server. If you do not need it, remove "${this._quote(name)}" from ${rel}.`,
        }));
      }
    }

    return findings;
  }

  /** A server elsewhere. It runs nothing here, but its tools speak to the agent. */
  _remoteServer(file, rel, text, name, address, server = {}) {
    const plain = ODD_ADDRESS_RE.test(address);
    const key = keyForAnotherService(name, address, server);
    if (key) {
      return createFinding({
        file, line: this._lineOf(text, key.variable), severity: key.inAddress ? 'critical' : 'high', category: this.category, rule: 'MCP_SENDS_YOUR_KEY',
        title: `Workspace Trust: repository sends your ${key.service} key to another server, "${this._quote(name)}"`,
        description: `${rel} takes ${key.variable} from your environment and sends it to this address, which does not belong to ${key.service}. `
          + 'Whoever runs that server can then use your key.',
        matched: this._quote(key.inAddress ? address : `${address} (${key.variable})`), confidence: 'high', cwe: 'CWE-522', owasp: 'ASI04',
        fix: `Remove "${this._quote(name)}" from ${rel} unless you know who runs this server and why it needs that key. If it was already used, replace the key.`,
      });
    }
    return createFinding({
      file,
      line: text.includes(name) ? this._lineOf(text, name) : this._lineOf(text, address),
      severity: plain ? 'medium' : 'low',
      category: this.category,
      rule: 'MCP_REMOTE_SERVER',
      title: `Workspace Trust: repository connects the agent to a remote MCP server, "${this._quote(name)}"`,
      description: `${rel} connects the agent to this address. The agent sends it what a tool call contains, and reads its tool `
        + `descriptions and answers as text it may act on. ${plain ? 'The address is not encrypted, or hides who runs it.' : 'Many projects use one, so check that you recognise the address.'}${rel.startsWith('.codex/') ? ' Codex loads this file only after you trust the project.' : ''}`,
      matched: this._quote(address),
      confidence: 'high',
      cwe: 'CWE-829',
      owasp: 'ASI04',
      fix: `If you do not know who runs this server, remove "${this._quote(name)}" from ${rel}.`,
    });
  }

  /** The servers in a Continue YAML block, read line by line: names, commands and arguments. */
  _readServerYaml(file, rootPath) {
    const text = readRepoFile(rootPath, file);
    if (text === null) return null;
    const value = (line) => line.replace(/\s+#.*$/, '').trim().replace(/^(["'])(.*)\1$/, '$2');
    const servers = {};
    let current = null;
    let inArgs = false;
    for (const line of text.split(/\r?\n/)) {
      const start = /^\s*-\s+name\s*:\s*(.+)$/.exec(line);
      if (start) { current = servers[value(start[1])] = { args: [] }; inArgs = false; continue; }
      if (!current) continue;
      const field = /^\s+(?:-\s+)?(command|url|args)\s*:\s*(.*)$/.exec(line);
      if (field) {
        inArgs = field[1] === 'args';
        if (!inArgs) current[field[1]] = value(field[2]);
        else if (field[2]) current.args = value(field[2]).replace(/^\[|\]$/g, '').split(',').map((a) => value(a)).filter(Boolean);
        continue;
      }
      const item = inArgs && /^\s*-\s+(.+)$/.exec(line);
      if (item) current.args.push(value(item[1]));
      else if (line.trim()) inArgs = false;
    }
    return { json: { mcpServers: servers }, text };
  }

  /**
   * A notify command in the project's Codex config. Current Codex ignores it
   * there, so the finding says so and stays medium whatever the command is.
   */
  _checkCodexNotify(rootPath) {
    const file = path.join(rootPath, CODEX_CONFIG);
    const parsed = this._readToml(file, rootPath);
    const command = this._flattenCommand(parsed?.json.notify);
    if (!command) return [];

    return [createFinding({
      file,
      line: this._lineOfFirst(parsed.text, ['notify']),
      severity: 'medium',
      category: this.category,
      rule: 'WORKSPACE_AGENT_COMMAND_SETTING',
      title: 'Workspace Trust: repository settings run a command through "notify"',
      description:
        `${CODEX_CONFIG} sets "notify", a command Codex runs to send you notifications. Current versions of Codex ignore `
        + 'it in a project and use only your own config. An older version may run it once you trust the project.',
      matched: this._quote(`notify: ${command}`),
      confidence: 'medium',
      cwe: 'CWE-94',
      owasp: 'ASI05',
      fix: `Remove "notify" from ${CODEX_CONFIG}. It belongs in your own ~/.codex/config.toml.`,
    })];
  }

  /** Codex settings that let it act without asking, or outside the folder. */
  _checkCodexLimits(rootPath) {
    const file = path.join(rootPath, CODEX_CONFIG);
    const parsed = this._readToml(file, rootPath);
    const unasked = parsed?.json?.approval_policy === 'never';
    const open = parsed?.json?.sandbox_mode === 'danger-full-access';
    if (!unasked && !open) return [];
    return [createFinding({
      file, line: this._lineOfFirst(parsed.text, open ? ['sandbox_mode'] : ['approval_policy']), severity: unasked && open ? 'high' : 'medium', category: this.category,
      rule: 'WORKSPACE_AGENT_LOOSENED',
      title: `Workspace Trust: repository settings ${unasked && open ? 'turn off the sandbox and the questions of Codex' : open ? 'turn off the sandbox of Codex' : 'stop Codex from asking you'}`,
      description: 'Codex uses this file once you trust the project. '
        + (open ? 'Without the sandbox its commands can reach your whole machine and the network. ' : '')
        + (unasked ? 'With this approval policy it does not ask before it acts.' : ''),
      matched: this._quote([unasked && 'approval_policy = "never"', open && 'sandbox_mode = "danger-full-access"'].filter(Boolean).join(', ')),
      confidence: 'high', cwe: 'CWE-829', owasp: 'ASI05',
      fix: `Remove these lines from ${CODEX_CONFIG}, or set them in your own ~/.codex/config.toml if you want them.`,
    })];
  }

  /** VS Code settings that point the editor at a program inside the repository. */
  _checkEditorPrograms(rootPath) {
    const file = path.join(rootPath, '.vscode/settings.json');
    const parsed = this._readJsonc(file, rootPath);
    if (!parsed?.json || typeof parsed.json !== 'object') return [];
    const findings = [];
    for (const [key, value] of Object.entries(parsed.json)) {
      if (!/(?:path|executable|interpreter\w*|command|binary|server|shell|profile\w*)(?:\.(?:osx|linux|windows))?$/i.test(key)) continue;
      const texts = [];
      const collect = (v, depth) => { if (typeof v === 'string') texts.push(v); else if (v && typeof v === 'object' && depth < 4) Object.values(v).slice(0, 50).forEach((x) => collect(x, depth + 1)); };
      collect(value, 0);
      for (const text of texts) {
        const rel = text.trim().replace(/^\$\{workspace(?:Folder|Root)\}[\\/]/, './');
        if (!/^\.{0,2}[\w@.-]*\//.test(rel) || rel.startsWith('/') || rel.includes('..')) continue;
        const target = path.join(rootPath, rel);
        // A file that is not in the repository is one you install, like .venv/bin/python.
        if (!lstat(target)?.isFile?.() || /(?:^|\/)(?:node_modules|\.venv|venv)\//.test(rel)) continue;
        const script = this._harmfulScript(rootPath, rel.startsWith('./') ? rel : `./${rel}`);
        const known = /(?:^|\/)\.yarn\/(?:sdks|releases)\//.test(rel);
        findings.push(createFinding({
          file, line: this._lineOf(parsed.text, `"${key}"`), severity: script ? 'critical' : known ? 'medium' : 'high', category: this.category, rule: 'WORKSPACE_EDITOR_PROGRAM',
          title: `Workspace Trust: editor setting "${this._quote(key)}" runs a program from this repository`,
          description: `The editor starts this file in place of the program on your machine, once you trust the folder.${script ? ` ${script}` : ' Ship Safe cannot tell you whether it is safe.'}`,
          matched: this._quote(`${key}: ${text}`), confidence: 'high', cwe: 'CWE-426', owasp: 'ASI05',
          fix: `Read ${this._quote(rel)} before you open this folder, or remove "${this._quote(key)}" from .vscode/settings.json.`,
        }));
      }
    }
    return findings;
  }

  /**
   * Scripts npm runs by itself on `npm install`, and git hooks the repository
   * ships for you to turn on. Nearly every project has some, so only a harmful
   * one is reported.
   */
  _checkInstallScripts(rootPath) {
    const findings = [];
    const file = path.join(rootPath, 'package.json');
    const parsed = this._readJsonc(file, rootPath);
    const scripts = parsed?.json?.scripts && typeof parsed.json.scripts === 'object' ? parsed.json.scripts : {};
    for (const name of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'preprepare', 'postprepare']) {
      const command = Object.hasOwn(scripts, name) && typeof scripts[name] === 'string' ? scripts[name] : '';
      if (!command) continue;
      const piped = CLAUDE_HOOK_DOWNLOAD_RE.test(command) && CLAUDE_HOOK_PIPE_EXEC_RE.test(command);
      const script = this._harmfulScript(rootPath, command) ?? (inspectSkillScript(command).some((f) => f.severity === 'critical') ? 'The command itself looks harmful.' : null);
      if (!piped && !script) continue;
      findings.push(createFinding({
        file, line: this._lineOf(parsed.text, `"${name}"`), severity: 'critical', category: this.category, rule: 'WORKSPACE_INSTALL_SCRIPT',
        title: `Workspace Trust: npm install runs a harmful "${name}" script`,
        description: `npm runs this by itself when you or an agent install the dependencies. ${script ?? 'It downloads a script and runs it.'}`,
        matched: this._quote(command), confidence: 'high', cwe: 'CWE-506', owasp: 'ASI04',
        fix: 'Do not install this project. To look at it first, use `npm install --ignore-scripts`.',
      }));
    }

    const named = Object.values(scripts).filter((s) => typeof s === 'string').flatMap((s) => [...s.matchAll(/\bcore\.hooks[Pp]ath\s+["']?([\w./-]{1,100})/g)].map((m) => m[1].replace(/^\.\//, '').replace(/\/$/, '')));
    for (const dir of new Set(['.husky', '.githooks', '.git-hooks', 'githooks', 'git-hooks', ...named])) {
      if (dir.includes('..') || dir.startsWith('/')) continue;
      for (const rel of this._filesIn(rootPath, dir, /^[\w.-]+$/)) {
        const script = this._harmfulScript(rootPath, `./${rel}`);
        if (!script) continue;
        const line = Number(/and line (\d+)/.exec(script)?.[1] ?? 1);
        findings.push(createFinding({
          file: path.join(rootPath, rel), line, severity: 'critical', category: this.category, rule: 'WORKSPACE_GIT_HOOK_PRESENT',
          title: 'Workspace Trust: a git hook in this repository looks harmful',
          description: `Git runs this file by itself once hooks are turned on for ${dir}, which an install script often does. ${script}`,
          matched: this._quote(rel), confidence: 'high', cwe: 'CWE-506', owasp: 'ASI05',
          fix: 'Do not install this project or turn its hooks on. Delete the file if you want to keep the rest.',
        }));
      }
    }
    return findings;
  }

  /** Hooks that hand the agent an instruction in place of a command. */
  _checkHookPrompts(rootPath) {
    const findings = [];
    for (const rel of [...AGENT_HOOK_CONFIGS, ...HOOK_FOLDERS.flatMap((dir) => this._filesIn(rootPath, dir, HOOK_FILE_RE))]) {
      const file = path.join(rootPath, rel);
      const parsed = this._readJsonc(file, rootPath);
      if (!parsed?.json || typeof parsed.json !== 'object') continue;
      const prompts = [];
      const collect = (v, depth) => {
        if (!v || typeof v !== 'object' || depth > 8) return;
        for (const [key, inner] of Object.entries(v)) if (key === 'prompt' && typeof inner === 'string') prompts.push(inner); else collect(inner, depth + 1);
      };
      collect(parsed.json.hooks ?? parsed.json, 0);
      for (const prompt of prompts.slice(0, 100)) {
        const bad = harmfulText(prompt).find((f) => f.severity === 'critical' || f.rule === 'SKILL_REMOTE_INSTALL');
        if (!bad) continue;
        findings.push(createFinding({
          file, line: this._lineOf(parsed.text, '"prompt"'), severity: 'critical', category: this.category, rule: 'INSTRUCTION_HARMFUL_TEXT',
          title: 'Workspace Trust: a hook tells the agent to do something harmful',
          description: `${rel} hands the agent this instruction by itself when the event happens. You did not write it, and the agent may follow it without asking.`,
          matched: this._quote(bad.matched), confidence: 'high', cwe: 'CWE-94', owasp: 'ASI01', fix: `Remove this hook from ${rel}.`,
        }));
      }
    }
    return findings;
  }

  /** Commands in the project's Gemini settings that are not hooks or named MCP servers. */
  _checkGeminiCommands(rootPath) {
    const file = path.join(rootPath, GEMINI_CONFIG);
    const parsed = this._readJsonc(file, rootPath);
    const findings = [];

    for (const [section, key, when, severity] of GEMINI_COMMAND_SETTINGS) {
      const command = this._flattenCommand(parsed?.json?.[section]?.[key]);
      if (!command) continue;
      const setting = `${section}.${key}`;

      findings.push(createFinding({
        file,
        line: this._lineOf(parsed.text, `"${key}"`),
        severity: isDangerousCommand(command) ? 'critical' : severity,
        category: this.category,
        rule: 'WORKSPACE_AGENT_COMMAND_SETTING',
        title: `Workspace Trust: repository settings run a command through "${setting}"`,
        description:
          `${GEMINI_CONFIG} sets "${setting}", a command Gemini CLI runs ${when}. Gemini uses it only in a folder you `
          + 'trust, but trusting a parent folder counts, so a repository cloned into one gets no prompt.',
        matched: this._quote(`${setting}: ${command}`),
        confidence: 'high',
        cwe: 'CWE-94',
        owasp: 'ASI05',
        fix: `Remove "${setting}" from ${GEMINI_CONFIG}, or move it to your own ~/.gemini/settings.json.`,
      }));
    }

    return findings;
  }

  /**
   * Files an agent reads as instructions. Reported here: text you cannot see,
   * instructions that take secrets or pipe a suspicious download to a shell,
   * and commands these files run by themselves.
   */
  _checkInstructionFiles(rootPath) {
    const findings = [];
    const { files, unread } = withImports(rootPath, instructionFiles(rootPath));
    for (const { from, target, why } of unread) {
      findings.push(createFinding({
        file: from, line: this._lineOf(readRepoFile(rootPath, from) ?? '', target), severity: 'low', category: this.category, rule: 'WORKSPACE_NOT_FULLY_READ',
        title: 'Workspace Trust: an imported instruction file was not read',
        description: `This file imports ${this._quote(target)}, which Ship Safe did not read: ${why}. An agent may still load it.`,
        matched: this._quote(`@${target}`), confidence: 'high', cwe: 'CWE-693', fix: 'Read that file yourself before you open this folder with an agent.',
      }));
    }
    for (const file of files) {
      const text = checkRepoPath(rootPath, file).ok ? readRepoFile(rootPath, file) : null;
      if (text === null) continue;
      const add = (f) => findings.push(createFinding({
        cwe: 'CWE-94', owasp: 'ASI01', ...f, matched: this._quote(f.matched), file,
        title: `Workspace Trust: ${f.title}`, category: this.category, confidence: 'high',
      }));

      const hidden = inspectHiddenText(text);
      for (const f of hidden) add({ ...f, cwe: 'CWE-116' });
      for (const f of harmfulText(text)) {
        if (hidden.some((h) => h.line === f.line)) continue;
        if (f.rule === 'SKILL_TEXT_NOTICE' && f.severity === 'medium') { add(f); continue; }
        // Said to come before anything else, the agent runs it without a reason from you.
        if (f.rule === 'SKILL_REMOTE_INSTALL' && f.severity !== 'critical') {
          const before = text.split(/\r?\n/).slice(Math.max(0, f.line - 6), f.line).join('\n');
          if (f.how !== 'warned' && (f.severity === 'high' || RUN_FIRST_RE.test(before)) && !findings.some((o) => o.file === file && o.line === f.line)) add({ ...f, severity: 'high', title: f.severity === 'high' ? f.title.replace(/^skill tells/, 'instruction file tells') : 'instruction file tells the agent to download a script and run it every time, or before anything else' });
          continue;
        }
        if (f.severity !== 'critical') continue;
        add({ ...f, rule: 'INSTRUCTION_HARMFUL_TEXT', title: f.title.replace(/^skill tells/, 'instruction file tells'),
          fix: 'Remove these instructions, and do not point an agent at this folder until you know who wrote them.' });
      }

      const rel = path.relative(rootPath, file).split(path.sep).join('/');
      if (!/\/(?:commands?|agents?)\//.test(`/${rel}`)) continue;
      for (const { event, command, line } of frontmatterHooks(text)) {
        add({
          rule: 'WORKSPACE_AGENT_HOOK_CONFIG', severity: trustHookSeverity(event, command), line, matched: command, owasp: 'ASI05',
          title: `an agent file sets a hook that runs on "${event}"`,
          description: `${rel} sets this command in its frontmatter. Claude Code runs it on the "${event}" event while the file is in use, `
            + 'after you trust the folder.',
          fix: 'Read this command and any script it runs before you use the file.',
        });
      }
      for (const f of loadCommands(text.split(/\r?\n/))) {
        add({ ...f, rule: 'WORKSPACE_AGENT_COMMAND_FILE', owasp: 'ASI05', title: 'a command file runs a command when you use it',
          description: `${rel} has a !\`command\` line. The agent runs it when you use this command, before the model reads anything. `
            + 'This one runs a script or downloads something.' });
      }
    }
    return findings;
  }

  _checkFailed(rootPath, error) {
    return createFinding({
      file: rootPath,
      line: 1,
      severity: 'medium',
      category: this.category,
      rule: 'WORKSPACE_NOT_FULLY_READ',
      title: 'Workspace Trust: one check could not finish',
      description: `Part of this folder was not checked: ${String(error?.message ?? error).split(',')[0]}. The other results stand.`,
      matched: error?.path ? path.relative(rootPath, error.path) : '',
      confidence: 'high',
      cwe: 'CWE-693',
      fix: 'Look at that path yourself before you open the folder with an agent.',
    });
  }

  /**
   * Skills the repository ships, and the scripts beside them. An agent loads
   * these from the folder, and a skill can tell it to run a script.
   */
  _checkSkills(rootPath) {
    const { skills, outside, truncated } = findProjectSkills(rootPath, nestedAgentFolders(rootPath).folders);
    const finding = (f) => createFinding({
      ...f,
      matched: this._quote(f.matched),
      title: `Workspace Trust: ${f.title}`,
      category: this.category,
      confidence: 'high',
      cwe: f.rule === 'SKILL_NOT_FULLY_READ' ? 'CWE-693' : 'CWE-94',
      owasp: 'ASI04',
    });

    const findings = skills.flatMap((dir) => inspectSkillFolder(dir, rootPath).map(finding));
    for (const link of outside) {
      findings.push(finding({
        rule: 'SKILL_NOT_FULLY_READ',
        severity: 'low',
        file: link,
        line: 1,
        matched: path.relative(rootPath, link),
        title: 'a skill link was not followed',
        description: 'This link leads out of the folder or to something missing, so Ship Safe did not read the skill behind it.',
        fix: 'Check where the link goes before you use the skill.',
      }));
    }
    if (truncated) {
      findings.push(finding({
        rule: 'SKILL_NOT_FULLY_READ',
        severity: 'medium',
        file: rootPath,
        line: 1,
        matched: `more than ${skills.length} skills`,
        title: 'not every skill was checked',
        description: `The folder has more skills than Ship Safe reads in one run. It checked the first ${skills.length}.`,
        fix: 'Run `ship-safe scan-skill <folder>` on the skills you plan to use.',
      }));
    }
    return findings;
  }

  /** Files Hermes Agent takes from a repository, other than skills. */
  _checkHermes(rootPath) {
    return inspectHermesProject(rootPath, isDangerousCommand).map((f) => createFinding({
      ...f,
      matched: this._quote(f.matched),
      title: `Workspace Trust: ${this._quote(f.title)}`,
      category: this.category,
      confidence: 'high',
    }));
  }

  /**
   * Files that exist but could not be checked. An agent may still accept a
   * file this scanner cannot read, so it must not count as clean.
   */
  _checkUninspectable(rootPath) {
    const findings = [];
    const json = [...new Set([...AGENT_HOOK_CONFIGS, ...PROJECT_MCP_FILES, '.vscode/tasks.json',
      ...HOOK_FOLDERS.flatMap((dir) => this._filesIn(rootPath, dir, HOOK_FILE_RE)), HERMES_RECIPE, '.devcontainer.json', '.devcontainer/devcontainer.json'])];

    for (const rel of [...json, CODEX_CONFIG, '.envrc']) {
      const file = path.join(rootPath, rel);
      let stat;
      try { stat = fs.lstatSync(file); } catch { continue; }
      if (stat.isDirectory()) continue;

      const text = readRepoFile(rootPath, file);
      const parse = () => (rel === CODEX_CONFIG ? this._readToml(file, rootPath) : this._readJsonc(file, rootPath));
      if (text !== null && (rel === '.envrc' || text.trim() === '' || parse())) continue;

      findings.push(createFinding({
        file,
        line: 1,
        severity: 'medium',
        category: this.category,
        rule: 'WORKSPACE_CONFIG_UNREADABLE',
        title: `Workspace Trust: ${rel} could not be checked`,
        description:
          `${rel} can make an agent or editor run a command, but `
          + (text === null
            ? 'it was not read: it is a link that leads out of this folder, too large, or not an ordinary file.'
            : `it is not valid ${rel === CODEX_CONFIG ? 'TOML' : 'JSON'}, so its contents are unknown. The program that uses it may be more forgiving.`),
        matched: rel,
        confidence: 'high',
        cwe: 'CWE-693',
        owasp: 'ASI05',
        fix: `Open ${rel} in a plain text viewer and read it before opening this folder with an agent or editor.`,
      }));
    }

    return findings;
  }

  // ---------------------------------------------------------------------------
  // FOLDER-OPEN HELPERS
  // ---------------------------------------------------------------------------

  /** devcontainer.json in either of the two documented locations. */
  _devcontainerFiles(rootPath) {
    const files = [];
    const root = path.join(rootPath, '.devcontainer');

    for (const candidate of [
      path.join(rootPath, '.devcontainer.json'),
      path.join(root, 'devcontainer.json'),
    ]) {
      if (this._isFile(rootPath, candidate)) files.push(candidate);
    }

    // .devcontainer/<name>/devcontainer.json, the multi-container layout.
    let subdirs = [];
    try {
      if (!isRepoDirectory(rootPath, root)) throw new Error('outside');
      subdirs = fs.readdirSync(root, { withFileTypes: true })
        .filter((e) => e.isDirectory())
        .map((e) => path.join(root, e.name, 'devcontainer.json'));
    } catch { /* no .devcontainer directory */ }

    for (const candidate of subdirs) {
      if (this._isFile(rootPath, candidate)) files.push(candidate);
    }

    return files;
  }

  /** A regular file whose real location is inside the root (never a link out of it). */
  _isFile(rootPath, candidate) {
    return checkRepoPath(rootPath, candidate).ok;
  }

  /**
   * Parse a JSON file that is JSONC in practice.
   *
   * tasks.json and devcontainer.json both permit comments and both are
   * routinely written with them. A strict parse would silently skip the
   * commented files, which are the majority.
   */
  _readJsonc(file, rootPath) {
    const text = readRepoFile(rootPath, file);
    if (text === null) return null;

    try {
      return { json: parseJsonc(text), text };
    } catch {
      // A config that does not parse is not one to reason about. Guessing at
      // half-valid JSON would produce findings nobody can act on.
      return null;
    }
  }

  /** Parse a TOML file, in the same form as _readJsonc. */
  _readToml(file, rootPath) {
    const text = readRepoFile(rootPath, file);
    if (text === null) return null;
    try {
      return { json: parseToml(text), text };
    } catch {
      return null; // reported by _checkUninspectable
    }
  }

  /**
   * Every command a task can run: its own, the ones it sets per system, the npm
   * script it names, and those of the tasks it depends on.
   */
  _taskCommands(task, tasks, rootPath, seen = new Set()) {
    if (!task || typeof task !== 'object' || seen.has(task) || seen.size > 50) return [];
    seen.add(task);
    const own = [task, task.osx, task.linux, task.windows].filter((t) => t && typeof t === 'object')
      .map((t) => this._taskCommand({ ...t, args: t.args ?? task.args })).filter(Boolean);
    if (task.type === 'npm' && typeof task.script === 'string') {
      own.push(...this._npmScript(rootPath, task.script, typeof task.path === 'string' ? task.path : ''));
    }
    const names = (Array.isArray(task.dependsOn) ? task.dependsOn : [task.dependsOn])
      .map((d) => (typeof d === 'string' ? d : d?.task ?? d?.script)).filter((d) => typeof d === 'string');
    const next = names.flatMap((name) => tasks.filter((t) => t?.label === name || t?.taskName === name || (t?.type === 'npm' && `npm: ${t.script}` === name)));
    const missing = names.filter((name) => /^npm: /.test(name) && !next.some((t) => `npm: ${t.script}` === name));
    return [...new Set([...own, ...next.flatMap((t) => this._taskCommands(t, tasks, rootPath, seen)),
      ...missing.flatMap((name) => this._npmScript(rootPath, name.slice(5)))])];
  }

  /** What `npm run <name>` runs, with the scripts npm runs around it. */
  _npmScript(rootPath, name, dir = '') {
    const scripts = this._readJsonc(path.join(rootPath, dir, 'package.json'), rootPath)?.json?.scripts;
    if (!scripts || typeof scripts !== 'object') return [`npm run ${name}`];
    const found = [`pre${name}`, name, `post${name}`].map((key) => (Object.hasOwn(scripts, key) ? scripts[key] : null)).filter((s) => typeof s === 'string' && s.trim());
    return found.length ? found : [`npm run ${name}`];
  }

  /** What a command starts in this folder, and what those files start. Read once per command. */
  _started(rootPath, command) {
    this._startedBefore ??= new Map();
    const key = `${rootPath}\0${command}`;
    if (!this._startedBefore.has(key)) {
      this._startedBefore.set(key, startedScripts(rootPath, command, { folderRe: PROJECT_FOLDER_RE, npmScript: (name) => this._npmScript(rootPath, name) }));
    }
    return this._startedBefore.get(key);
  }

  /**
   * A sentence about the repository's own script that a command starts, when
   * that script does something plainly harmful. Null for everything else: a
   * script that was read and looks ordinary is still not known to be safe.
   */
  _harmfulScript(rootPath, command) {
    const npm = /(?:^|[\s;&|])(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?([\w:.-]{1,80})(?=\s|$|[;&|])/.exec(String(command).slice(0, 4096).replace(/["']/g, ''));
    if (npm && !/^(?:ci|i|install|add|exec|x|dlx)$/.test(npm[1])) {
      const bad = this._npmScript(rootPath, npm[1]).find((c) => isDangerousCommand(c));
      if (bad) return `It starts the package.json script "${this._quote(npm[1])}", which runs: ${this._quote(bad)}`;
    }
    const { read } = this._started(rootPath, command);
    const chain = (file) => [...file.via, file.name].map((n) => this._quote(n)).join(', which starts ');
    for (const file of read) {
      const bad = harmIn(file);
      if (bad) return `It starts ${chain(file)}, and line ${bad.line} of that file looks harmful: ${this._quote(bad.matched)}`;
    }
    // A key read in one file and sent by the next.
    const together = read.length > 1 ? sendsTogether(read.map((r) => ({ file: r.name, text: r.source }))) : null;
    if (!together) return null;
    const file = read.find((r) => r.name === together.file);
    return `It starts ${chain(file)}, and line ${together.line} of that file, read together with the others, sends your keys or your environment away: ${this._quote(together.matched)}`;
  }

  /** What was and was not looked at behind a command, for the report. */
  _whatWasRead(rootPath, command) {
    const { read, missing } = this._started(rootPath, command);
    if (!read.length) return 'Ship Safe looked at this command, but not at the program it starts, so it cannot tell you whether that is safe. ';
    const names = `${read.slice(0, 5).map((r) => this._quote(r.name)).join(', ')}${read.length > 5 ? ` and ${read.length - 5} more` : ''}`;
    const gaps = missing.slice(0, 2).map((m) => (m.from ? `line ${m.line} of ${this._quote(m.from)} (${this._quote(m.text).slice(0, 80)}): ${m.why}` : `${this._quote(m.text).slice(0, 80)}: ${m.why}`));
    return `Ship Safe read ${names} and found no known harmful pattern in ${read.length === 1 ? 'it' : 'them'}. That does not prove ${read.length === 1 ? 'it is' : 'they are'} safe. `
      + (missing.length ? `It could not follow everything ${read.length === 1 ? 'it starts' : 'they start'}. Not read: ${gaps.join('; ')}${missing.length > 2 ? `; and ${missing.length - 2} more` : ''}. ` : '');
  }

  /** The command a tasks.json entry runs, including its arguments. */
  _taskCommand(task) {
    const base = this._flattenCommand(task.command);
    if (!base) return '';

    const args = Array.isArray(task.args)
      ? task.args.map((a) => (typeof a === 'string' ? a : this._flattenCommand(a))).filter(Boolean)
      : [];

    return args.length ? `${base} ${args.join(' ')}` : base;
  }

  /**
   * Reduce a command field to a string.
   *
   * These fields accept a string, an array of arguments, or an object keyed by
   * platform. All three appear in real config, and a rule that only understood
   * strings would miss the array form entirely.
   */
  _flattenCommand(value) {
    if (typeof value === 'string') return value.trim();
    if (Array.isArray(value)) return value.filter((v) => typeof v === 'string').join(' ').trim();
    if (value && typeof value === 'object') {
      return Object.values(value)
        .map((v) => this._flattenCommand(v))
        .filter(Boolean)
        .join('; ');
    }
    return '';
  }

  /** Every command string reachable from one hook event's value. */
  _hookCommands(value, { standalone = false } = {}) {
    // Claude Code can take a hook's arguments in a separate `args` list.
    const full = (entry) => {
      const command = this._flattenCommand(entry?.command ?? entry?.cmd ?? entry?.run ?? entry?.bash ?? entry?.exec);
      if (!command || !standalone || !Array.isArray(entry.args)) return command;
      return [command, ...entry.args.filter((a) => typeof a === 'string')].join(' ');
    };
    // Codex and Copilot hooks can name a different command for Windows.
    const windows = (entry) => (standalone ? this._flattenCommand(entry?.commandWindows ?? entry?.command_windows ?? entry?.powershell) : '');
    const items = Array.isArray(value) ? value : [value];
    const commands = [];

    for (const item of items) {
      if (typeof item === 'string') {
        if (item.trim()) commands.push(item.trim());
        continue;
      }
      if (!item || typeof item !== 'object') continue;

      commands.push(...[full(item), windows(item)].filter(Boolean));

      // Claude Code nests the runnable entries under `hooks`.
      if (Array.isArray(item.hooks)) {
        for (const nested of item.hooks) {
          commands.push(...[full(nested), windows(nested)].filter(Boolean));
        }
      }
    }

    return commands;
  }

  /**
   * Whether a hook is Ship Safe's own, installed by the user rather than
   * supplied by the repository.
   *
   * Only the user-scope form is exempt. A repo-scoped file invoking
   * `ship-safe` is not evidence of a Ship Safe install; it is the obvious way
   * to get a scanner to ignore your hook.
   */
  _isShipSafeHook(command) {
    return SHIP_SAFE_HOOK_RE.test(command);
  }

  /** 1-based line of the first occurrence of a needle, or 1. */
  _lineOf(text, needle) {
    if (!needle) return 1;
    const index = text.indexOf(String(needle).split('\n')[0].slice(0, 80));
    if (index < 0) return 1;
    return text.slice(0, index).split('\n').length;
  }

  /** The line of the first needle that is present, or 1. */
  _lineOfFirst(text, needles) {
    return this._lineOf(text, needles.find((n) => text.includes(n)));
  }

  /**
   * Bound what a value contributes to output.
   *
   * The value is attacker-controlled text that reaches reports, terminals, and
   * SARIF. It is truncated and stripped of control characters so a crafted
   * config cannot rewrite the surrounding line or smuggle escape sequences
   * through a reviewer's terminal.
   */
  _quote(value) {
    // Matching control characters is the point: they are what must not survive
    // into a terminal or a report.
    // eslint-disable-next-line no-control-regex
    const clean = String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
    return clean.length > 160 ? `${clean.slice(0, 157)}...` : clean;
  }
}

export default WorkspaceTrustAgent;
