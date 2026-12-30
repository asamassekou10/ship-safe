/**
 * Whether a workflow checks out code from a pull request
 * =======================================================
 *
 * `pull_request_target` and `workflow_run` start with the repository's own
 * secrets. That is fine until a step checks out the contributor's code. The
 * reference can be written in place, or passed through `env:` or a step output,
 * so this follows it one step instead of looking for a single spelling.
 */

const FROM_PR = /github\.event\.pull_request\.(?:head|merge_commit_sha|number)|github\.event\.(?:number|issue\.number)|github\.head_ref|GITHUB_HEAD_REF|workflow_run\.(?:head|pull_requests)|refs\/pull\//;
const PR_LOOKUP = /\bgh\s+(?:pr\s+(?:view|list)|api\s[^\n]*\/pulls)|\bpulls\.get\b/;

/** The checkout line, as { index, text }, or null. */
export function forkCheckout(workflow) {
  const source = String(workflow).replace(/^\s*#.*$/gm, (c) => c.replace(/[^\n]/g, ' '));
  const direct = /\bgh\s+pr\s+checkout\b|\bgit\s+(?:checkout|switch|fetch|clone|pull)\b[^\n]*(?:pull\/|github\.head_ref|GITHUB_HEAD_REF|pull_request\.head)|\ballow-unsafe-pr-checkout\s*:\s*true\b/i.exec(source);
  if (direct) return { index: direct.index, text: direct[0] };

  // `ref: ${{ ... }}`, also folded onto the next line.
  for (const m of source.matchAll(/\b(?:ref|repository)\s*:\s*(?:[>|][-+]?\s*\n\s*)?["']?([^\n]*(?:\$\{\{|refs\/)[^\n]*)/g)) {
    if (comesFromPullRequest(m[1], source)) return { index: m.index, text: m[0].trim() };
  }
  return null;
}

function comesFromPullRequest(value, source) {
  if (FROM_PR.test(value)) return true;
  const env = value.match(/\benv\.(\w{1,80})/)?.[1];
  if (env) return new RegExp(`(?:^|\\s)${env}\\s*[:=][^\\n]*(?:${FROM_PR.source})`, 'm').test(source);
  // A step or job output, in a workflow that looks the pull request up.
  return /\b(?:steps|needs)\.[\w-]+\.outputs\./.test(value) && (PR_LOOKUP.test(source) || FROM_PR.test(source));
}
