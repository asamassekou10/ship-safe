/**
 * Safe Git
 * ========
 *
 * Every git process Ship Safe starts goes through this module.
 *
 * Ship Safe scans repositories it has no reason to trust, and git reads a lot
 * of configuration from the repository it runs in. Several of those keys name
 * programs that git executes on its own initiative, even for commands that
 * look read-only (`git status`, `git diff`, `git log -p`, `git grep`). A
 * scanner that shells out to git in a hostile checkout can therefore be made
 * to run the attacker's code. The other classic failure is argument
 * injection: a revision or path taken from the repository, or from a CI
 * variable, that starts with `-` and is parsed as an option (`--output=<file>`
 * writes anywhere; `git grep -O<cmd>` runs a command).
 *
 * Two profiles:
 *
 *   passive  Scanning. Git must not execute anything the repository
 *            configured, must not touch the network, must not write to the
 *            repository, and must not prompt. Used by every scan mode.
 *
 *   active   An operation the user explicitly asked for in their own
 *            repository (create a fix branch, commit, push). Arguments are
 *            hardened and the pager is off, but hooks, filters and credential
 *            helpers behave exactly as they would if the user ran git
 *            themselves: disabling a project's pre-commit hooks or Git LFS
 *            behind the user's back would be its own surprise.
 *
 * What the passive profile neutralises (command-line config outranks every
 * file-based scope, including the repository's `.git/config`):
 *
 *   core.fsmonitor         -> false          (hook run when the index is read)
 *   core.hooksPath         -> null device    (no hook can be found)
 *   core.pager / pagers    -> --no-pager, GIT_PAGER=cat
 *   diff.external, diff.<driver>.command
 *                          -> --no-ext-diff on every diff-producing command
 *   diff.<driver>.textconv -> --no-textconv on every diff-producing command
 *   filter.<driver>.clean/smudge/process
 *                          -> overridden to empty for every driver the
 *                             effective config defines (enumerated first)
 *   gc.auto, maintenance.auto, gc.recentObjectsHook
 *                          -> gc.auto=0, maintenance.auto=false, so no
 *                             automatic gc (and no recentObjectsHook) runs
 *   log.showSignature / gpg.program
 *                          -> log.showSignature=false
 *   lazy fetch / promisor remotes, ext:: and every other transport
 *                          -> protocol.allow=never, GIT_NO_LAZY_FETCH=1
 *   implicit bare repositories embedded in the tree
 *                          -> safe.bareRepository=explicit
 *   replace refs that rewrite history         -> GIT_NO_REPLACE_OBJECTS=1
 *   opportunistic index writes                -> GIT_OPTIONAL_LOCKS=0
 *   credential / terminal prompts             -> GIT_TERMINAL_PROMPT=0
 *   output-format keys a hostile repo could use to confuse parsers
 *                          -> color.ui=false, diff.noprefix=false,
 *                             diff.mnemonicPrefix=false
 *
 * What it cannot do, and callers must handle:
 *
 *   - It cannot stop git from reading the repository's config files at all.
 *     A key added to git in the future that executes a program is not covered
 *     until it is added here.
 *   - `core.worktree` can point the work tree outside the scan root. Callers
 *     that turn git output into file paths must keep them inside the root
 *     (see `insideRoot` in fs-boundary.js).
 *   - System configuration (`/etc/gitconfig`) and the user's global
 *     configuration are honoured. They belong to the person running the scan,
 *     and Git for Windows relies on system config for line endings and
 *     symlink handling, which change what `git diff` reports.
 *   - It is not a sandbox. It removes git's own exec paths; it does not
 *     isolate git from the filesystem or the network at the OS level.
 *
 * Every call uses execFile semantics (no shell) and an argument vector.
 */

import { execFileSync, spawnSync } from 'child_process';
import os from 'os';
import path from 'path';

const NULL_DEVICE = os.devNull || (process.platform === 'win32' ? '\\\\.\\nul' : '/dev/null');

/** Keys pinned for every passive git call, as `key=value` pairs for `-c`. */
export const PASSIVE_CONFIG = Object.freeze([
  'core.fsmonitor=false',
  `core.hooksPath=${NULL_DEVICE}`,
  'core.pager=cat',
  'protocol.allow=never',
  'safe.bareRepository=explicit',
  'log.showSignature=false',
  'gc.auto=0',
  'maintenance.auto=false',
  'color.ui=false',
  'diff.noprefix=false',
  'diff.mnemonicPrefix=false',
]);

/**
 * Keys safe to inject into tools that run git themselves (gh). Network
 * transports stay enabled because those tools exist to talk to a remote.
 */
const CHILD_TOOL_CONFIG = Object.freeze([
  'core.fsmonitor=false',
  'core.pager=cat',
  'log.showSignature=false',
  'safe.bareRepository=explicit',
]);

const FILTER_KEY_RE = /^filter\.(.+)\.(?:clean|smudge|process|required)$/i;

/** Per-process cache of filter drivers by working directory. */
const filterCache = new Map();

/**
 * Whether a value is safe to pass to git as a revision.
 *
 * Rejects anything git could parse as an option, plus whitespace and control
 * characters, which no real ref name contains. `--end-of-options` is also
 * passed before revisions, so this is the second of two independent checks.
 */
export function isSafeRevision(rev) {
  if (typeof rev !== 'string' || rev.length === 0 || rev.length > 512) return false;
  if (rev.startsWith('-')) return false;
  // eslint-disable-next-line no-control-regex
  if (/[\s\x00-\x1f\x7f]/.test(rev)) return false;
  return true;
}

export function assertSafeRevision(rev) {
  if (!isSafeRevision(rev)) {
    const shown = typeof rev === 'string' ? JSON.stringify(rev.slice(0, 80)) : String(rev);
    throw new Error(`Refusing git revision ${shown}: revisions may not start with "-" or contain whitespace or control characters`);
  }
  return rev;
}

/**
 * Environment for a git child process.
 *
 * Inherits the user's environment (PATH, HOME, GIT_DIR/GIT_INDEX_FILE when
 * Ship Safe runs inside a git hook) and pins the variables listed above.
 */
export function gitEnv(mode = 'passive', base = process.env) {
  const env = { ...base };
  delete env.GIT_EXTERNAL_DIFF;
  env.GIT_PAGER = 'cat';
  env.PAGER = 'cat';
  if (mode === 'passive') {
    env.GIT_TERMINAL_PROMPT = '0';
    env.GIT_NO_LAZY_FETCH = '1';
    env.GIT_NO_REPLACE_OBJECTS = '1';
    env.GIT_OPTIONAL_LOCKS = '0';
  }
  return env;
}

/**
 * Environment for tools that run git internally (the GitHub CLI). Uses
 * GIT_CONFIG_COUNT (git 2.31+) so the pinned keys reach every nested git.
 */
export function childToolEnv(base = process.env) {
  const env = gitEnv('active', base);
  let count = Number.parseInt(env.GIT_CONFIG_COUNT ?? '0', 10);
  if (!Number.isInteger(count) || count < 0) count = 0;
  for (const pair of CHILD_TOOL_CONFIG) {
    const eq = pair.indexOf('=');
    env[`GIT_CONFIG_KEY_${count}`] = pair.slice(0, eq);
    env[`GIT_CONFIG_VALUE_${count}`] = pair.slice(eq + 1);
    count += 1;
  }
  env.GIT_CONFIG_COUNT = String(count);
  return env;
}

function configArgs(pairs) {
  return pairs.flatMap((pair) => ['-c', pair]);
}

/**
 * Filter drivers the effective configuration defines, so each can be pinned
 * empty. Reading config does not execute anything.
 */
function filterOverrides(cwd) {
  const key = path.resolve(cwd);
  if (filterCache.has(key)) return filterCache.get(key);

  let overrides = [];
  const result = spawnSync('git', [
    '--no-pager', ...configArgs(PASSIVE_CONFIG),
    'config', '--null', '--name-only', '--get-regexp', '^filter\\.',
  ], {
    cwd,
    env: gitEnv('passive'),
    encoding: 'utf8',
    timeout: 10_000,
    stdio: ['ignore', 'pipe', 'ignore'],
    windowsHide: true,
  });

  if (result.status === 0 && typeof result.stdout === 'string') {
    const drivers = new Set();
    for (const name of result.stdout.split('\0')) {
      const match = FILTER_KEY_RE.exec(name.trim());
      if (match) drivers.add(match[1]);
    }
    overrides = [...drivers].flatMap((driver) => [
      `filter.${driver}.clean=`,
      `filter.${driver}.smudge=`,
      `filter.${driver}.process=`,
      `filter.${driver}.required=false`,
    ]);
  }

  filterCache.set(key, overrides);
  return overrides;
}

/** Global arguments that precede the subcommand. */
export function globalArgs(cwd, mode = 'passive') {
  if (mode !== 'passive') return ['--no-pager'];
  return ['--no-pager', ...configArgs(PASSIVE_CONFIG), ...configArgs(filterOverrides(cwd))];
}

/**
 * Run git and return stdout. Throws like execFileSync on a non-zero exit,
 * with stdout/stderr attached to the error.
 *
 * @param {string[]} args  subcommand and its arguments
 * @param {object}   opts  { cwd, mode, timeout, maxBuffer, encoding, stdio, input }
 */
export function git(args, {
  cwd,
  mode = 'passive',
  timeout = 30_000,
  maxBuffer = 10 * 1024 * 1024,
  encoding = 'utf8',
  stdio = ['ignore', 'pipe', 'pipe'],
  input,
} = {}) {
  if (!cwd) throw new Error('safe-git: cwd is required');
  if (!Array.isArray(args) || args.some((a) => typeof a !== 'string')) {
    throw new TypeError('safe-git: args must be an array of strings');
  }
  return execFileSync('git', [...globalArgs(cwd, mode), ...args], {
    cwd,
    env: gitEnv(mode),
    encoding,
    timeout,
    maxBuffer,
    stdio: input === undefined ? stdio : ['pipe', stdio[1], stdio[2]],
    input,
    windowsHide: true,
    shell: false,
  });
}

/** Like `git`, but returns null instead of throwing. */
export function tryGit(args, opts) {
  try {
    return git(args, opts);
  } catch {
    return null;
  }
}

/** Run git with inherited stdio (interactive passthrough). Returns spawnSync result. */
export function gitInteractive(args, { cwd, mode = 'passive' } = {}) {
  return spawnSync('git', [...globalArgs(cwd, mode), ...args], {
    cwd,
    env: gitEnv(mode),
    stdio: 'inherit',
    windowsHide: true,
    shell: false,
  });
}

/** True when `cwd` is inside a git work tree. */
export function isInsideWorkTree(cwd) {
  const out = tryGit(['rev-parse', '--is-inside-work-tree'], { cwd, timeout: 10_000 });
  return typeof out === 'string' && out.trim() === 'true';
}

/** Clear cached filter-driver lookups (tests). */
export function _resetSafeGitCache() {
  filterCache.clear();
}

export default {
  git,
  tryGit,
  gitInteractive,
  gitEnv,
  childToolEnv,
  globalArgs,
  isSafeRevision,
  assertSafeRevision,
  isInsideWorkTree,
  PASSIVE_CONFIG,
};
