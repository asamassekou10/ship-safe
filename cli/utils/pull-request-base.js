/**
 * The hiding settings of the branch a pull request goes to
 * ========================================================
 *
 * `ci` can run in a pull request without a base report. The ignore rules and
 * comments in the checkout are then the ones the change itself brings, so a
 * change could hide its own hole. Git has the base branch's own version, as
 * long as the checkout goes back one commit.
 */

import crypto from 'crypto';
import path from 'path';
import { git } from './safe-git.js';
import { marksIn } from './inline-ignore.js';

/**
 * Null outside a pull request. `settings` is null when the base branch is not
 * in this checkout.
 * @returns {{ settings: object|null }|null}
 */
export function pullRequestBase(rootPath, env = process.env) {
  const github = env.GITHUB_ACTIONS === 'true' && /^pull_request/.test(env.GITHUB_EVENT_NAME ?? '');
  const gitlab = Boolean(env.GITLAB_CI && env.CI_MERGE_REQUEST_IID);
  if (!github && !gitlab) return null;
  const run = (args) => git(args, { cwd: rootPath, timeout: 20_000, maxBuffer: 64 * 1024 * 1024 });
  const quiet = (args) => { try { return run(args); } catch { return null; } };
  const commit = (name) => quiet(['rev-parse', '--verify', '--quiet', `${name}^{commit}`])?.trim() || null;

  let base = null;
  if (gitlab) base = /^[0-9a-f]{40,64}$/.test(env.CI_MERGE_REQUEST_DIFF_BASE_SHA ?? '') ? commit(env.CI_MERGE_REQUEST_DIFF_BASE_SHA) : null;
  else {
    // GitHub checks out a merge it made itself: its first parent is the base branch. A merge
    // the author made has the author's own commit there, so it has to be GitHub's.
    const ours = /^refs\/pull\/\d+\/merge$/.test(env.GITHUB_REF ?? '') && commit('HEAD') === env.GITHUB_SHA;
    if (ours) base = commit('HEAD^1');
    if (!base && /^[\w./-]+$/.test(env.GITHUB_BASE_REF ?? '')) base = commit(`refs/remotes/origin/${env.GITHUB_BASE_REF}`);
  }
  if (!base || base === commit('HEAD')) return { settings: null };

  const top = quiet(['rev-parse', '--show-toplevel'])?.trim();
  const prefix = quiet(['rev-parse', '--show-prefix'])?.trim() ?? '';
  if (!top) return { settings: null };
  const read = (rel) => quiet(['show', `${base}:${rel}`]);
  const lines = (text) => (text ?? '').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  // `.ship-safeignore` also counts from a folder above.
  let ignore = null;
  for (let dir = prefix.replace(/\/$/, ''); ignore === null; dir = path.posix.dirname(dir)) {
    ignore = read(path.posix.join(dir || '.', '.ship-safeignore'));
    if (!dir || dir === '.') break;
  }
  let policy = {};
  try { policy = JSON.parse(read(`${prefix}.ship-safe.policy.json`) ?? '{}') ?? {}; } catch { /* a broken file sets nothing */ }
  const baseline = read(`${prefix}.ship-safe/baseline.json`);
  // `git grep` exits with 1 when there is nothing, which is an answer too.
  let marked = '';
  try { marked = run(['grep', '-h', '-I', '-i', '--no-color', 'ship-safe-ignore', base, '--', '.']); } catch (error) { if (error.status !== 1) return { settings: null }; }
  return {
    settings: {
      ignore: lines(ignore),
      gitignore: lines(read(`${prefix}.gitignore`)),
      baseline: baseline === null ? null : crypto.createHash('sha256').update(baseline).digest('hex').slice(0, 16),
      policyRules: Array.isArray(policy.ignoreRules) ? policy.ignoreRules.map(String) : [],
      policySeverities: policy.customSeverityOverrides && typeof policy.customSeverityOverrides === 'object'
        ? Object.fromEntries(Object.entries(policy.customSeverityOverrides).map(([k, v]) => [k, String(v)])) : {},
      inline: marksIn(marked),
    },
  };
}
