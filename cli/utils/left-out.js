/**
 * What a check leaves out, and who decided that
 * =============================================
 *
 * A pass says nothing about files that were not read. `ci` names them, and in
 * a pull request it does not let the change itself add to the list: a line in
 * `.ship-safeignore` that arrives together with the code it hides is not a
 * decision the project made.
 */

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { inferCodeScope } from '../agents/base-agent.js';
import { isExampleFile, isTestFile, distrustRules, MAX_FILE_SIZE, readIgnoreLines, SKIP_DIRS } from './patterns.js';
import { readRepoFile } from './fs-boundary.js';
import { git } from './safe-git.js';

const CODE_RE = /\.(?:erb|dart|[cm]?[jt]sx?|vue|svelte|es6|jsm|pyw?|rb|php\d?|phtml|inc|go|java|kt|cs|rs|swift|c|cc|cpp|h|scala|ex|exs|pl|lua|luau|sh|bash|zsh|ps1|sql|tf|ipynb)$/i;
/** Folders a package manager or a tool fills. Nobody expects these to be read. */
const INSTALLED_RE = /(?:^|\/)(?:node_modules|bower_components|jspm_packages|\.git|\.?venv|site-packages|__pycache__|\.(?:next|nuxt|output|nyc_output|cache|parcel-cache|turbo|vercel|netlify|serverless|yarn|gradle|pytest_cache|mypy_cache|ruff_cache|tox|pnpm|expo|docusaurus|ship-safe))\//;
const SIDE_FOLDER_RE = /^(?:docs?|documentation|__tests__|tests?|spec|testdata|fixtures?|examples?|samples?|demos?|mocks?|benchmarks?|generated)$/i;
const MAX_FILES = 50_000;

/** The settings in a repository that hide findings, for a base report. */
export function hidingSettings(rootPath) {
  let policy = {};
  try { policy = JSON.parse(readRepoFile(rootPath, path.join(rootPath, '.ship-safe.policy.json')) ?? '{}') ?? {}; } catch { /* reported where the policy is loaded */ }
  return {
    ignore: readIgnoreLines(rootPath, '.ship-safeignore'),
    gitignore: readIgnoreLines(rootPath, '.gitignore'),
    baseline: baselineHash(rootPath),
    policyRules: Array.isArray(policy.ignoreRules) ? policy.ignoreRules.map(String) : [],
    policySeverities: policy.customSeverityOverrides && typeof policy.customSeverityOverrides === 'object'
      ? Object.fromEntries(Object.entries(policy.customSeverityOverrides).map(([k, v]) => [k, String(v)])) : {},
  };
}

function baselineHash(rootPath) {
  const text = readRepoFile(rootPath, path.join(rootPath, '.ship-safe/baseline.json'));
  return text === null ? null : crypto.createHash('sha256').update(text).digest('hex').slice(0, 16);
}

/**
 * Settings the change adds. From here on this process leaves them unused.
 * @returns {{ file: string, added: string[] }[]}
 */
export function distrustAdded(rootPath, base) {
  const now = hidingSettings(rootPath);
  const added = (key) => now[key].filter((line) => !(Array.isArray(base[key]) ? base[key] : []).includes(line));
  const ignore = added('ignore');
  const gitignore = added('gitignore');
  distrustRules({ '.ship-safeignore': ignore, '.gitignore': gitignore });
  // Files that git itself leaves out are not part of the change.
  const hides = gitignore.length ? trackedButIgnored(rootPath) : [];
  const policy = [...added('policyRules'), ...Object.entries(now.policySeverities).filter(([k, v]) => base.policySeverities?.[k] !== v).map(([k, v]) => `${k}: ${v}`)];
  return [
    { file: '.ship-safeignore', added: ignore },
    { file: '.gitignore', added: hides.length ? gitignore : [] },
    { file: '.ship-safe.policy.json', added: policy },
  ].filter((f) => f.added.length);
}

function trackedButIgnored(rootPath) {
  try { return git(['ls-files', '-z', '-ci', '--exclude-standard'], { cwd: rootPath, timeout: 20_000 }).split('\0').filter(Boolean); } catch { return []; }
}

/** Every file of the project, relative: from git where there is one. */
export function projectFiles(rootPath) {
  try {
    const listed = git(['ls-files', '-z', '-co', '--exclude-standard'], { cwd: rootPath, timeout: 20_000 }).split('\0').filter(Boolean);
    if (listed.length) return listed.slice(0, MAX_FILES);
  } catch { /* not a repository */ }
  const found = [];
  const visit = (rel, depth) => {
    let list;
    try { list = fs.readdirSync(path.join(rootPath, rel), { withFileTypes: true }); } catch { return; }
    for (const entry of list) {
      if (found.length >= MAX_FILES) return;
      const at = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) { if (depth < 20 && !INSTALLED_RE.test(`${at}/`)) visit(at, depth + 1); } else if (entry.isFile()) found.push(at);
    }
  };
  visit('', 0);
  return found;
}

/**
 * Code files this check did not read or does not count, by reason.
 * `scanned` holds the absolute paths that were read.
 */
export function leftOut(rootPath, scanned, { includeTests = false } = {}) {
  const read = new Set([...scanned].map((f) => path.relative(rootPath, f).replace(/\\/g, '/')));
  const groups = { ignored: new Map(), folders: new Map(), notCounted: new Map() };
  const count = (group, name) => groups[group].set(name, (groups[group].get(name) ?? 0) + 1);
  const hasIgnore = readIgnoreLines(rootPath, '.ship-safeignore').length > 0;
  const large = [];
  const side = new Set();
  for (const rel of projectFiles(rootPath)) {
    if (INSTALLED_RE.test(rel) || !CODE_RE.test(rel)) continue;
    const parts = rel.split('/');
    const skipped = parts.slice(0, -1).findIndex((p) => SKIP_DIRS.has(p));
    if (skipped >= 0) { count('folders', `${parts.slice(0, skipped + 1).join('/')}/`); continue; }
    const absolute = path.join(rootPath, rel);
    const named = parts.slice(0, -1).findIndex((p) => SIDE_FOLDER_RE.test(p));
    const where = named >= 0 ? `${parts.slice(0, named + 1).join('/')}/` : parts.length > 1 ? `${parts[0]}/` : rel;
    if (/\.min\.js$/.test(rel) && named < 0) { count('folders', `${where}${where.endsWith('/') ? '*.min.js' : ''}`); continue; }
    if (!includeTests && (isTestFile(absolute, rootPath) || isExampleFile(absolute, rootPath)
      || ['test', 'fixture', 'benchmark', 'docs', 'generated'].includes(inferCodeScope(rel)))) { count('notCounted', where); side.add(rel); continue; }
    if (read.has(rel)) continue;
    // Links and large files are named elsewhere.
    const stat = fs.lstatSync(absolute, { throwIfNoEntry: false });
    if (stat?.isFile() && stat.size > MAX_FILE_SIZE) large.push(rel);
    else if (stat?.isFile()) count('ignored', hasIgnore ? '.ship-safeignore or .gitignore' : '.gitignore');
  }
  const list = (map) => [...map].map(([name, files]) => ({ name, files })).sort((a, b) => b.files - a.files);
  return { ignored: list(groups.ignored), folders: list(groups.folders), notCounted: list(groups.notCounted), large, used: side.size ? usedAnyway(rootPath, read, side) : [] };
}

/**
 * Files in a test or example folder that the project's own code loads. The
 * folder says "not part of the product", the import says it is.
 */
function usedAnyway(rootPath, read, side) {
  const used = new Map();
  const mark = (by, base, name) => {
    const at = path.posix.normalize(path.posix.join(base, name));
    const stem = at.replace(/\.[cm]?[jt]sx?$/, '');
    for (const rel of [at, ...['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.js', '.py', '/__init__.py', '.php'].map((end) => stem + end)]) {
      if (side.has(rel) && !used.has(rel)) used.set(rel, by);
    }
  };
  for (const rel of read) {
    if (!/\.(?:[cm]?[jt]sx?|vue|svelte|py|php)$/i.test(rel) || inferCodeScope(rel) !== 'production' || /(?:^|\/)[\w.-]*(?:config|setup)\.[cm]?[jt]s$|(?:^|\/)conftest\.py$/i.test(rel)) continue;
    const text = readRepoFile(rootPath, path.join(rootPath, rel));
    if (!text) continue;
    const base = path.posix.dirname(rel);
    if (/\.py$/i.test(rel)) {
      for (const m of text.matchAll(/^[ \t]*(?:from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+\(?[ \t]*([\w, \t]*)|import[ \t]+([\w.]+))/gm)) {
        const name = (m[4] ?? m[2]).replace(/\./g, '/');
        const from = m[1] ? path.posix.join(base, ...Array(m[1].length - 1).fill('..')) : '.';
        for (const n of [name, ...(m[3] ?? '').split(',').map((w) => path.posix.join(name || '.', w.trim().split(/\s/)[0]))]) if (n) { mark(rel, from, n); if (!m[1]) mark(rel, base, n); }
      }
    } else if (/\.php$/i.test(rel)) {
      for (const m of text.matchAll(/\b(?:require|include)(?:_once)?\b[^;\n]{0,60}?["']\/?([^"'\n]{1,200}\.php)["']/g)) mark(rel, base, m[1]);
    } else {
      for (const m of text.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["'`](\.{1,2}\/[^"'`\n$]{1,300})["'`]/g)) mark(rel, base, m[1]);
    }
  }
  return [...used].map(([file, by]) => ({ file, by }));
}

/** As sentences for a log, or an empty list. */
export function describeLeftOut(left) {
  const total = (list) => list.reduce((n, e) => n + e.files, 0);
  const files = (n) => `${n} code file${n === 1 ? '' : 's'}`;
  const names = (list) => `${list.slice(0, 5).map((e) => e.name).join(', ')}${list.length > 5 ? ` and ${list.length - 5} more` : ''}`;
  return [
    left.ignored.length && `Not checked: ${files(total(left.ignored))} left out by ${names(left.ignored)}`,
    left.folders.length && `Not checked: ${files(total(left.folders))} in ${names(left.folders)} (names that usually mean build output or copies)`,
    left.notCounted.length && `Not counted: ${files(total(left.notCounted))} for tests, examples or docs in ${names(left.notCounted)} (add --include-tests to count them)`,
    left.used?.length && `Not counted, but the project's own code loads ${left.used.length === 1 ? 'it' : 'them'}: ${left.used.slice(0, 3).map((u) => `${u.file} (from ${u.by})`).join(', ')}${left.used.length > 3 ? ` and ${left.used.length - 3} more` : ''}. Use --include-tests to have ${left.used.length === 1 ? 'it' : 'them'} count.`,
  ].filter(Boolean);
}
