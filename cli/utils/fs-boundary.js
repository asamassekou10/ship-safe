/**
 * Filesystem boundary for scans
 * =============================
 *
 * A scanned repository decides what its directory tree looks like, including
 * symbolic links. Followed blindly, a committed symlink lets the repository
 * point the scanner anywhere on the machine running it:
 *
 *   leak.txt -> /proc/self/environ           read the scanner's own secrets
 *   notes    -> ../../../.aws                 read the user's credentials
 *   zero.js  -> /dev/zero                     read forever
 *   loop     -> ..                            walk forever
 *   .ship-safe/history.json -> ~/.bashrc      overwrite a file on write
 *
 * The rules this module enforces:
 *
 *   - Discovery never descends into a symlinked directory and never returns a
 *     symlink (cli/utils/glob.js). Targets inside the root are scanned at their
 *     real path; targets outside it are never opened.
 *   - Lists of paths that come from elsewhere (git output, user input) are
 *     filtered to regular files whose real location is inside the root.
 *   - Symlinks that were not followed are recorded, with the link text as
 *     written, so a report can say what it did not look at and why. The link
 *     text is reported; the target is never read.
 *   - Ship Safe's own state files are written without following symlinks at
 *     any path component below the scan root.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';

/** Upper bounds for the symlink census, so a pathological tree cannot stall a scan. */
const CENSUS_MAX_DIRS = 50_000;
const CENSUS_MAX_DEPTH = 64;
const MAX_RECORDED = 200;

const censusCache = new Map();
const skippedByRoot = new Map();

// =============================================================================
// PATH CONTAINMENT
// =============================================================================

export function realRoot(rootPath) {
  const resolved = path.resolve(rootPath);
  try {
    return fs.realpathSync.native(resolved);
  } catch {
    return resolved;
  }
}

/** Lexical containment: is `candidate` equal to or below `root`? */
export function isInside(root, candidate) {
  const rel = path.relative(root, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/** Strip control characters from repository-controlled text before printing it. */
export function printable(value, max = 200) {
  // eslint-disable-next-line no-control-regex
  return String(value).replace(/[\x00-\x1f\x7f-\x9f]/g, '?').slice(0, max);
}

// Home directories, the current user's or anyone else's. A link committed
// from one machine names that machine's user; neither belongs in a report.
const HOME_PREFIX_RES = [
  /^\/(?:Users|home)\/[^/]+/,
  /^\/root(?=\/|$)/,
  /^\/var\/root(?=\/|$)/,
  /^[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/][^\\/]+/i,
];

// Absolute system locations that identify nothing about a person or project
// and are worth showing as written (a link to /etc/passwd should say so).
const SYSTEM_PREFIX_RE = /^\/(?:etc|proc|dev|sys|var|usr|bin|sbin|lib|lib64|opt|tmp|private\/(?:etc|var|tmp)|System|Library)(?=\/|$)/;

/**
 * Link text as it may appear in a report. Relative link text is shown as
 * written. An absolute target is never shown with a home directory or an
 * unknown absolute prefix: inside the scan root it becomes root-relative, in
 * the current user's home it becomes `~/...`, in another home `<home>/...`,
 * under a well-known system directory it is shown as written, and anything
 * else is reduced to `<outside-root>/<name>`.
 */
export function redactLinkTarget(target, rootPath = null) {
  const text = String(target ?? '');
  if (!text) return text;
  const absolute = path.isAbsolute(text) || /^[A-Za-z]:[\\/]/.test(text);
  if (!absolute) return text;

  if (rootPath) {
    for (const base of new Set([path.resolve(rootPath), realRoot(rootPath)])) {
      if (isInside(base, path.resolve(text))) {
        return `./${path.relative(base, path.resolve(text)).replace(/\\/g, '/')}`;
      }
    }
  }

  let home = '';
  try { home = os.homedir(); } catch { /* no home */ }
  if (home && (text === home || text.startsWith(home + path.sep) || text.startsWith(`${home}/`))) {
    return `~${text.slice(home.length).replace(/\\/g, '/')}`;
  }
  for (const re of HOME_PREFIX_RES) {
    const m = re.exec(text);
    if (m) return `<home>${text.slice(m[0].length).replace(/\\/g, '/')}`;
  }
  if (SYSTEM_PREFIX_RE.test(text)) return text;
  return `<outside-root>/${path.basename(text)}`;
}

/**
 * Decide whether a path may be read as part of a scan of `root`.
 *
 * Returns `{ ok: true, real }` for a regular file whose real location is
 * inside the root, otherwise `{ ok: false, reason, link? }`. Never opens the
 * file; for a symlink only the link text and the target's metadata are read.
 */
export function classifyPath(rootReal, absPath) {
  let lst;
  try {
    lst = fs.lstatSync(absPath);
  } catch {
    return { ok: false, reason: 'missing' };
  }

  if (lst.isFile()) {
    // A regular file reached through a symlinked parent directory can still
    // live outside the root, so check the real location too.
    let real;
    try { real = fs.realpathSync.native(absPath); } catch { return { ok: false, reason: 'unresolvable' }; }
    if (!isInside(rootReal, real)) return { ok: false, reason: 'outside-root' };
    return { ok: true, real };
  }

  if (lst.isSymbolicLink()) {
    let link = '';
    try { link = fs.readlinkSync(absPath); } catch { /* unreadable link text */ }
    let real;
    try {
      real = fs.realpathSync.native(absPath);
    } catch (err) {
      return { ok: false, reason: err?.code === 'ELOOP' ? 'symlink-loop' : 'symlink-dangling', link };
    }
    if (!isInside(rootReal, real)) return { ok: false, reason: 'symlink-outside-root', link };
    let st;
    try { st = fs.statSync(real); } catch { return { ok: false, reason: 'symlink-dangling', link }; }
    if (!st.isFile()) return { ok: false, reason: 'symlink-to-non-file', link };
    return { ok: true, real, link };
  }

  if (lst.isDirectory()) return { ok: false, reason: 'directory' };
  return { ok: false, reason: 'special-file' };
}

/**
 * Keep only paths that are safe to read for a scan of `rootPath`.
 * @returns {{ files: string[], skipped: { path: string, reason: string, link?: string }[] }}
 */
export function filterInsideRoot(rootPath, paths) {
  const rootReal = realRoot(rootPath);
  const files = [];
  const skipped = [];
  for (const p of paths) {
    const abs = path.resolve(rootPath, p);
    if (!isInside(path.resolve(rootPath), abs)) {
      skipped.push({ path: abs, reason: 'outside-root' });
      continue;
    }
    const verdict = classifyPath(rootReal, abs);
    if (verdict.ok) files.push(abs);
    else skipped.push({ path: abs, reason: verdict.reason, ...(verdict.link ? { link: verdict.link } : {}) });
  }
  for (const entry of skipped) recordSkipped(rootPath, entry);
  return { files, skipped };
}

// =============================================================================
// SKIPPED-COVERAGE LEDGER
// =============================================================================

function ledger(rootPath) {
  const key = path.resolve(rootPath);
  if (!skippedByRoot.has(key)) skippedByRoot.set(key, { entries: new Map(), counts: {}, truncated: false });
  return skippedByRoot.get(key);
}

/** Record one path the scan deliberately did not read. */
export function recordSkipped(rootPath, { path: p, reason, link }) {
  const book = ledger(rootPath);
  const rel = path.relative(path.resolve(rootPath), path.resolve(rootPath, p)).replace(/\\/g, '/') || '.';
  const key = `${reason}:${rel}`;
  if (book.entries.has(key)) return;
  book.counts[reason] = (book.counts[reason] || 0) + 1;
  if (book.entries.size >= MAX_RECORDED) {
    book.truncated = true;
    return;
  }
  book.entries.set(key, { path: rel, reason, ...(link !== undefined ? { link: printable(redactLinkTarget(link, rootPath)) } : {}) });
}

/**
 * What a scan of `rootPath` skipped, for reports.
 * @returns {{ total: number, counts: object, entries: object[], truncated: boolean }}
 */
export function skippedCoverage(rootPath) {
  const book = skippedByRoot.get(path.resolve(rootPath));
  if (!book) return { total: 0, counts: {}, entries: [], truncated: false };
  const total = Object.values(book.counts).reduce((a, b) => a + b, 0);
  return {
    total,
    counts: { ...book.counts },
    entries: [...book.entries.values()].sort((a, b) => a.path.localeCompare(b.path) || a.reason.localeCompare(b.reason)),
    truncated: book.truncated,
  };
}

const REASON_TEXT = {
  'symlink-outside-root': 'symlink pointing outside the scan root (not followed, target not read)',
  'symlink-in-root': 'symlink inside the scan root (target scanned at its real path)',
  'symlink-loop': 'symlink loop (not followed)',
  'symlink-dangling': 'dangling symlink',
  'symlink-to-non-file': 'symlink to a directory or device (not followed)',
  'special-file': 'not a regular file (FIFO, socket or device)',
  'outside-root': 'resolves outside the scan root',
  'too-large': 'larger than the per-file size limit',
  'census-truncated': 'directory tree too large or deep for the symlink census',
};

export function describeSkipReason(reason) {
  return REASON_TEXT[reason] || reason;
}

/** One-line human summary of skipped coverage, or null when nothing was skipped. */
export function summarizeSkipped(coverage) {
  if (!coverage || coverage.total === 0) return null;
  const parts = Object.entries(coverage.counts)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([reason, n]) => `${n} ${describeSkipReason(reason)}`);
  return `Not scanned: ${parts.join('; ')}`;
}

/** Reset ledgers and caches (tests, long-running processes between scans). */
export function resetBoundaryState(rootPath) {
  if (rootPath) {
    skippedByRoot.delete(path.resolve(rootPath));
    censusCache.delete(path.resolve(rootPath));
  } else {
    skippedByRoot.clear();
    censusCache.clear();
  }
}

// =============================================================================
// SYMLINK CENSUS
// =============================================================================

/**
 * Walk the real directory tree below `rootPath` without following symlinks
 * and record every symlink found, classified by where it points. Bounded in
 * directories visited and depth. Cached per root for the life of the process.
 *
 * @param {string} rootPath
 * @param {{ skipDirs?: Set<string> }} [opts]
 */
export function censusSymlinks(rootPath, { skipDirs = new Set() } = {}) {
  const key = path.resolve(rootPath);
  if (censusCache.has(key)) return censusCache.get(key);

  const rootReal = realRoot(rootPath);
  const result = { symlinks: 0, outside: 0, truncated: false };
  const stack = [{ dir: key, depth: 0 }];
  let visited = 0;

  while (stack.length > 0) {
    const { dir, depth } = stack.pop();
    if (++visited > CENSUS_MAX_DIRS || depth > CENSUS_MAX_DEPTH) {
      result.truncated = true;
      recordSkipped(rootPath, { path: path.relative(key, dir) || '.', reason: 'census-truncated' });
      break;
    }
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!skipDirs.has(entry.name)) stack.push({ dir: abs, depth: depth + 1 });
        continue;
      }
      if (entry.isSymbolicLink()) {
        result.symlinks += 1;
        const verdict = classifyPath(rootReal, abs);
        const reason = verdict.ok ? 'symlink-in-root' : verdict.reason;
        if (reason === 'symlink-outside-root') result.outside += 1;
        recordSkipped(rootPath, { path: abs, reason, link: verdict.link ?? '' });
        continue;
      }
      if (!entry.isFile()) {
        recordSkipped(rootPath, { path: abs, reason: 'special-file' });
      }
    }
  }

  censusCache.set(key, result);
  return result;
}

// =============================================================================
// WRITES THAT DO NOT FOLLOW SYMLINKS
// =============================================================================

const O_NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;

/**
 * Create `dir` (and missing parents below `root`) without following a symlink
 * at any component. Throws if an existing component is a symlink or not a
 * directory.
 */
export function ensureDirNoFollow(root, dir) {
  const base = path.resolve(root);
  const target = path.resolve(dir);
  if (!isInside(base, target)) {
    throw new Error(`Refusing to create ${target}: outside ${base}`);
  }
  const parts = path.relative(base, target).split(path.sep).filter(Boolean);
  let current = base;
  for (const part of parts) {
    current = path.join(current, part);
    let st = null;
    try { st = fs.lstatSync(current); } catch { /* missing */ }
    if (!st) {
      fs.mkdirSync(current);
      continue;
    }
    if (st.isSymbolicLink()) throw new Error(`Refusing to write through symlink: ${current}`);
    if (!st.isDirectory()) throw new Error(`Refusing to write: ${current} is not a directory`);
  }
}

/**
 * Write a file without following a symlink at the final component, and, when
 * `root` is given, at any directory component between `root` and the file.
 * Refuses to replace anything that is not a regular file.
 */
export function writeFileNoFollow(filePath, data, { root = null, encoding = 'utf8', mode = 0o644 } = {}) {
  const target = path.resolve(filePath);
  if (root) {
    ensureDirNoFollow(root, path.dirname(target));
  }

  let st = null;
  try { st = fs.lstatSync(target); } catch { /* new file */ }
  if (st && !st.isFile()) {
    throw new Error(st.isSymbolicLink()
      ? `Refusing to write through symlink: ${target}`
      : `Refusing to overwrite non-regular file: ${target}`);
  }

  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | O_NOFOLLOW;
  const fd = fs.openSync(target, flags, mode);
  try {
    fs.writeFileSync(fd, data, typeof data === 'string' ? { encoding } : undefined);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Read a Ship Safe state file below `root` only if it is a regular file that
 * is not reached through a symlink. Returns null otherwise.
 */
export function readStateFile(root, filePath) {
  const target = path.resolve(filePath);
  const verdict = classifyPath(realRoot(root), target);
  if (!verdict.ok || verdict.link !== undefined) return null;
  const result = readRegularFile(target, { maxBytes: MAX_REPO_READ_BYTES });
  return result.error ? null : result.content;
}

// =============================================================================
// READS THAT NEVER LEAVE THE ROOT AND NEVER BLOCK
// =============================================================================

const O_NONBLOCK = fs.constants.O_NONBLOCK ?? 0;

/** Default ceiling for one fixed-name read. Discovery caps files at 1 MB. */
export const MAX_REPO_READ_BYTES = 8 * 1024 * 1024;

/**
 * Read a regular file without blocking on a FIFO or device and without
 * following a symlink at the final component.
 *
 * The open is non-blocking, so a FIFO (or a link to one) returns at once
 * instead of waiting for a writer, and the descriptor is checked with fstat
 * before a byte is read, so /dev/zero and friends are refused rather than read
 * forever. With `followFinal: true` a symlink at the final component is
 * allowed, for files that belong to the person running the scan (their own
 * `~/.claude/settings.json` may well be a dotfile-manager link); the
 * non-regular-file and size checks still apply to whatever it points at.
 *
 * Returns the content (a string, or a Buffer when `encoding` is null), or
 * `{ error }` describing why nothing was read.
 */
export function readRegularFile(filePath, {
  encoding = 'utf8', maxBytes = MAX_REPO_READ_BYTES, followFinal = false,
} = {}) {
  const flags = fs.constants.O_RDONLY | O_NONBLOCK | (followFinal ? 0 : O_NOFOLLOW);
  if (!followFinal && !O_NOFOLLOW) {
    // No O_NOFOLLOW on this platform (Windows): fall back to lstat.
    try {
      if (fs.lstatSync(filePath).isSymbolicLink()) return { error: 'symlink' };
    } catch { return { error: 'missing' }; }
  }
  let fd;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (err) {
    if (err?.code === 'ELOOP' || err?.code === 'EMLINK') return { error: 'symlink' };
    return { error: err?.code === 'ENOENT' ? 'missing' : 'unreadable' };
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) return { error: 'special-file' };
    if (st.size > maxBytes) return { error: 'too-large' };
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < st.size) {
      const n = fs.readSync(fd, buf, off, st.size - off, off);
      if (n === 0) break;
      off += n;
    }
    const data = off === st.size ? buf : buf.subarray(0, off);
    return { content: encoding === 'utf8' ? decodeText(data) : encoding ? data.toString(encoding) : data };
  } catch {
    return { error: 'unreadable' };
  } finally {
    try { fs.closeSync(fd); } catch { /* already closed */ }
  }
}

/** Text from bytes. Editors on Windows save UTF-16, and rules would see none of it. */
export function decodeText(data) {
  if (data.length > 1 && data[0] === 0xff && data[1] === 0xfe) return data.subarray(2).toString('utf16le');
  if (data.length > 1 && data[0] === 0xfe && data[1] === 0xff) return Buffer.from(data.subarray(2, data.length - (data.length % 2))).swap16().toString('utf16le');
  return data.toString('utf8');
}

/** Whether the first bytes of a file are not text. */
export function isBinaryStart(start) {
  const marked = start.length > 1 && ((start[0] === 0xff && start[1] === 0xfe) || (start[0] === 0xfe && start[1] === 0xff));
  return !marked && start.includes(0);
}

/**
 * Decide whether a fixed-name path inside a scanned repository may be read.
 *
 * Like `classifyPath`, but takes the scan root as given (not its real path)
 * and records anything other than a missing file in the skipped-coverage
 * ledger, so a config that was not read because it is a symlink out of the
 * root, a FIFO or a device shows up in the report instead of passing quietly.
 *
 * @returns {{ ok: true, real: string, link?: string } | { ok: false, reason: string, link?: string }}
 */
export function checkRepoPath(rootPath, filePath, { record = true } = {}) {
  const root = path.resolve(rootPath);
  const abs = path.resolve(root, filePath);
  if (!isInside(root, abs)) {
    return { ok: false, reason: 'outside-root' };
  }
  const verdict = classifyPath(realRoot(root), abs);
  if (!verdict.ok && record && verdict.reason !== 'missing' && verdict.reason !== 'directory') {
    recordSkipped(root, { path: abs, reason: verdict.reason, ...(verdict.link !== undefined ? { link: verdict.link } : {}) });
  }
  return verdict;
}

/**
 * Read a file at a fixed name inside the scanned repository (`package.json`,
 * `.mcp.json`, `.claude/settings.json`, a workflow, a hook script...).
 *
 * A symlink is followed only when its real target is a regular file inside the
 * root; a link out of the root, to a FIFO, a device or a directory, a loop, or
 * a regular file reached through a symlinked parent directory that leaves the
 * root is never opened. Returns the content, or null.
 */
export function readRepoFile(rootPath, filePath, {
  encoding = 'utf8', maxBytes = MAX_REPO_READ_BYTES, record = true,
} = {}) {
  const verdict = checkRepoPath(rootPath, filePath, { record });
  if (!verdict.ok) return null;
  // Open the resolved location with O_NOFOLLOW, so a swap between the check
  // and the open cannot redirect the read through a new final symlink.
  const result = readRegularFile(verdict.real, { encoding, maxBytes });
  if (result.error) {
    if (record && (result.error === 'special-file' || result.error === 'too-large')) {
      recordSkipped(rootPath, { path: path.resolve(rootPath, filePath), reason: result.error });
    }
    return null;
  }
  return result.content;
}

/** Whether a fixed-name path is a directory whose real location is inside the root. */
export function isRepoDirectory(rootPath, dirPath) {
  const root = path.resolve(rootPath);
  const abs = path.resolve(root, dirPath);
  if (!isInside(root, abs)) return false;
  try {
    if (!fs.statSync(abs).isDirectory()) return false;
    return isInside(realRoot(root), fs.realpathSync.native(abs));
  } catch {
    return false;
  }
}

/**
 * Drop-in for `fs.existsSync` on a fixed name inside the scanned repository:
 * true for a regular file or directory whose real location is inside the
 * root, false for anything else (a link out of the root is recorded as
 * skipped coverage).
 */
export function repoPathExists(rootPath, filePath) {
  const verdict = checkRepoPath(rootPath, filePath, { record: false });
  if (verdict.ok) return true;
  if ((verdict.reason === 'directory' || verdict.reason === 'symlink-to-non-file')
      && isRepoDirectory(rootPath, filePath)) return true;
  if (verdict.reason !== 'missing' && verdict.reason !== 'directory') {
    recordSkipped(path.resolve(rootPath), {
      path: path.resolve(rootPath, filePath), reason: verdict.reason,
      ...(verdict.link !== undefined ? { link: verdict.link } : {}),
    });
  }
  return false;
}

/**
 * Drop-in for `fs.readFileSync(file, 'utf8')` on a fixed name inside the
 * scanned repository, for callers that already handle a throw: same rules as
 * `readRepoFile`, but throws instead of returning null.
 */
export function readRepoFileStrict(rootPath, filePath, opts) {
  const text = readRepoFile(rootPath, filePath, opts);
  if (text === null) throw new Error(`Not read: ${path.basename(String(filePath))} is not a regular file inside the scan root`);
  return text;
}

export default {
  realRoot,
  isInside,
  classifyPath,
  filterInsideRoot,
  recordSkipped,
  skippedCoverage,
  summarizeSkipped,
  describeSkipReason,
  resetBoundaryState,
  censusSymlinks,
  ensureDirNoFollow,
  writeFileNoFollow,
  readStateFile,
  redactLinkTarget,
  readRegularFile,
  readRepoFile,
  checkRepoPath,
  isRepoDirectory,
  repoPathExists,
  readRepoFileStrict,
  printable,
};
