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

const COPY_RE = /^\s*(?:-\s*)?(?:run\s*:\s*)?(?:rsync|cp)\s+(?:-[\w-]+\s+)*([^;&|]+)$/;
const ONLY_READS_RE = /^\s*(?:-\s*)?(?:run\s*:\s*)?(?:cat|diff|ls|head|wc|grep|test)\s[^;&|$`]*$/;
/** Folders of text and pictures. Anything else may be code that a build then runs. */
const DATA_FOLDER_RE = /(?:^|\/)(?:locales?|translations?|i18n|l10n|langs?|languages?|messages|docs?|content|posts|data|assets|images|img|media|fonts)\/?$/i;

/**
 * Whether the pull request's code is checked out into a folder of its own and
 * nothing in the workflow is seen running from it. Its data can then be copied
 * out, such as translation files. A copy that could bring code along counts
 * as running it, and so does anything this does not understand.
 */
export function keptApart(workflow) {
  const source = String(workflow).replace(/(^|\s)#.*$/gm, '$1');
  if (/\bgh\s+pr\s+checkout\b|\bgit\s+(?:checkout|switch|fetch|clone|pull)\b/i.test(source)) return false;
  const lines = source.split('\n');
  const folders = [];
  for (let i = 0; i < lines.length; i++) {
    const step = /^(\s*)-\s/.exec(lines[i]);
    if (!step) continue;
    let to = i + 1;
    while (to < lines.length && (!lines[to].trim() || /^\s*/.exec(lines[to])[0].length > step[1].length)) to++;
    const text = lines.slice(i, to).join('\n');
    if (!/\buses\s*:\s*["']?actions\/checkout@/.test(text)) continue;
    if (![...text.matchAll(/\b(?:ref|repository)\s*:\s*([^\n]+)/g)].some((m) => comesFromPullRequest(m[1], source)) && !/allow-unsafe-pr-checkout\s*:\s*true/.test(text)) continue;
    const folder = /^\s*path\s*:\s*["']?(?:\.\/)?([\w-]+)\/?["']?\s*$/m.exec(text)?.[1];
    if (!folder) return false;
    folders.push({ folder, from: i, to });
  }
  if (!folders.length) return false;
  return folders.every(({ folder }) => lines.every((line, i) => {
    if (folders.some((f) => i >= f.from && i < f.to)) return true;
    if (!new RegExp(`(?<![\\w.-])${folder}(?![\\w-])`).test(line.replace(/\$\{\{[^}]*\}\}/g, ''))) return true;
    // A name or a label that holds the word, and the folder a commit is made from.
    if (/^\s*(?:-\s*)?(?:name|repository|if|id|labels?|commit_message|title|branch)\s*:/.test(line) || ONLY_READS_RE.test(line)) return true;
    const copy = COPY_RE.exec(line)?.[1].trim().split(/\s+/).map((w) => w.replace(/["']/g, '').replace(/^\.\//, ''));
    if (!copy || copy.length < 2) return false;
    return copy.slice(0, -1).every((from) => {
      if (from !== folder && !from.startsWith(`${folder}/`)) return !from.includes('$');
      const inside = from.slice(folder.length + 1);
      return inside.replace(/\/$/, '').split('/').length >= 2 && !/[*?$]/.test(inside) && DATA_FOLDER_RE.test(inside);
    });
  }));
}

function comesFromPullRequest(value, source) {
  if (FROM_PR.test(value)) return true;
  const env = value.match(/\benv\.(\w{1,80})/)?.[1];
  if (env) return new RegExp(`(?:^|\\s)${env}\\s*[:=][^\\n]*(?:${FROM_PR.source})`, 'm').test(source);
  // A step or job output, in a workflow that looks the pull request up.
  return /\b(?:steps|needs)\.[\w-]+\.outputs\./.test(value) && (PR_LOOKUP.test(source) || FROM_PR.test(source));
}
