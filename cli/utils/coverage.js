/**
 * What a result covers
 * ====================
 *
 * "No findings" and "nothing was looked at" print the same number: zero. This
 * says which of the two it is. A good grade is only given when most of the code
 * is in a language whose values Ship Safe follows, and a file it could not read
 * or a dependency check that did not run is named.
 */

import fs from 'fs';
import path from 'path';
import { leftOut, projectFiles } from './left-out.js';
import { isBinaryStart } from './fs-boundary.js';

/** Languages whose values are followed from a request to a dangerous call. */
const FOLLOWED_RE = /\.(?:[cm]?[jt]sx?|vue|svelte|py|php|phtml)$/i;
/** Languages with a few line rules and the search for keys, and no more. */
const BASIC = {
  go: 'Go', rb: 'Ruby', erb: 'Ruby', java: 'Java', kt: 'Kotlin', kts: 'Kotlin', cs: 'C#', cshtml: 'C#', rs: 'Rust', swift: 'Swift',
  c: 'C', h: 'C', cc: 'C++', cpp: 'C++', cxx: 'C++', hpp: 'C++', m: 'Objective-C', scala: 'Scala', ex: 'Elixir', exs: 'Elixir', erl: 'Erlang', clj: 'Clojure',
  pl: 'Perl', pm: 'Perl', dart: 'Dart', r: 'R', groovy: 'Groovy', fs: 'F#', vb: 'Visual Basic', cr: 'Crystal', nim: 'Nim', zig: 'Zig', hs: 'Haskell', cfm: 'ColdFusion', jsp: 'Java', asp: 'ASP', aspx: 'ASP.NET',
};

/** Code under a name most of the rules do not look at. */
const ODD_NAMES = { es6: 'JavaScript (.es6)', jsm: 'JavaScript (.jsm)', pyw: 'Python (.pyw)', inc: 'PHP (.inc)', php3: 'PHP (.php3)', php4: 'PHP (.php4)', php5: 'PHP (.php5)', php7: 'PHP (.php7)', php8: 'PHP (.php8)' };
const SHELL_RE = /\.(?:sh|bash|zsh|ksh|fish|ps1|psm1|bat|cmd)$/i;

/** The language of a file, as far as few rules cover it. `start` is its first line. */
function barely(rel, start) {
  const ext = path.extname(rel).slice(1).toLowerCase();
  if (ext) return BASIC[ext] ?? ODD_NAMES[ext];
  const program = /^#!.*\b(node|deno|bun|tsx|python|php|ruby|perl)/.exec(start)?.[1];
  return program && `${{ python: 'Python', php: 'PHP', ruby: 'Ruby', perl: 'Perl' }[program] ?? 'JavaScript'} with no file ending`;
}

/**
 * @param {string} rootPath
 * @param {string[]} scanned  absolute paths of the files that were read
 * @param {{ includeTests?: boolean, deps?: object|null, left?: object }} [options]  `deps` is what runDepsAudit returned, or null when it was turned off
 */
export function coverageOf(rootPath, scanned, { includeTests = false, deps = null, left = leftOut(rootPath, scanned, { includeTests }) } = {}) {
  let followed = 0;
  let shell = 0;
  const basic = new Map();
  const unread = [];
  const looked = new Set();
  for (const file of scanned) {
    const rel = path.relative(rootPath, file).replace(/\\/g, '/');
    looked.add(rel);
    const follows = FOLLOWED_RE.test(rel);
    const start = opening(file);
    if (start === null) { unread.push(rel); continue; }
    const language = barely(rel, start);
    if (SHELL_RE.test(rel)) shell += 1;
    if (follows) followed += 1;
    else if (language) basic.set(language, (basic.get(language) ?? 0) + 1);
  }
  // A file nobody can open may never have reached the list above.
  for (const rel of projectFiles(rootPath)) {
    if (looked.has(rel) || !FOLLOWED_RE.test(rel) && !BASIC[path.extname(rel).slice(1).toLowerCase()]) continue;
    try { fs.accessSync(path.join(rootPath, rel), fs.constants.R_OK); } catch (error) { if (error.code === 'EACCES' || error.code === 'EPERM') unread.push(rel); }
  }
  // A few scripts beside other code are normal. A project of nothing else is barely checked.
  if (shell && !followed && !basic.size) basic.set('shell or PowerShell', shell);
  const languages = [...basic].map(([language, files]) => ({ language, files })).sort((a, b) => b.files - a.files);
  const weak = languages.reduce((n, l) => n + l.files, 0);
  const notChecked = deps?.notChecked ?? [];
  return {
    nothing: scanned.length === 0,
    rated: scanned.length > 0 && followed >= weak + unread.length && !(followed === 0 && notChecked.length > 0),
    followed,
    basic: languages,
    unread,
    folders: left.folders,
    dependencies: deps ? { checked: deps.checked ?? [], notChecked } : { checked: [], notChecked: [], off: true },
    complete: scanned.length > 0 && !weak && !unread.length && !left.folders.length && !notChecked.length
      && !left.ignored.length && !left.large?.length && !left.used?.length,
  };
}

/** The first line of a file that opens and holds text, or null. */
function opening(file) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const start = Buffer.alloc(1024);
    const got = start.subarray(0, fs.readSync(fd, start, 0, start.length, 0));
    return isBinaryStart(got) ? null : got.toString('utf8').split('\n', 1)[0];
  } catch { return null; } finally { if (fd !== undefined) fs.closeSync(fd); }
}

/** As sentences for a log, or an empty list. Skipped folders are named by describeLeftOut(). */
export function describeCoverage(coverage) {
  const files = (n) => `${n} file${n === 1 ? '' : 's'}`;
  const few = (list) => `${list.slice(0, 5).join(', ')}${list.length > 5 ? ` and ${list.length - 5} more` : ''}`;
  return [
    coverage.nothing && 'Nothing was checked: there are no files here that Ship Safe reads.',
    coverage.basic.length && `Barely checked: ${few(coverage.basic.map((l) => `${files(l.files)} in ${l.language}`))}. Only keys and a few known lines are looked for there, so a hole can pass. Use a scanner made for ${coverage.basic.length === 1 ? 'that language' : 'those languages'} too.`,
    coverage.unread.length && `Not checked: ${files(coverage.unread.length)} that could not be read as text (${few(coverage.unread)})`,
    ...coverage.dependencies.notChecked.map((d) => `Dependencies not checked: ${d.manifest} (${d.why})`),
  ].filter(Boolean);
}

/** A bad grade stands. A good one needs most of the code to have been checked. */
export const gradeShown = (coverage, score) => coverage.rated || (!coverage.nothing && score < 75);
