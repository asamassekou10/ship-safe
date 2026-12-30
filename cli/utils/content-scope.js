/**
 * Content scope helpers
 * =====================
 *
 * Markdown is both documentation and a container for code examples. Treating
 * every token in it as deployed source makes ordinary security guidance look
 * like a vulnerability. These helpers keep the distinction explicit while
 * preserving line numbers for an opt-in example scan.
 */

import fs from 'fs';
import path from 'path';
import { git } from './safe-git.js';

const MARKDOWN_EXTENSIONS = new Set([
  '.md', '.markdown', '.mdown', '.mkdn', '.mkd', '.mdx', '.mdc',
  '.rst', '.adoc', '.asciidoc', '.rdoc',
]);

/** Files where a credential is most often an example. */
export const EXAMPLE_PATH = /\.(?:mdx?|rst|adoc)$|(?:^|[\\/])(?:docs?|documentation|examples?|samples?)[\\/]/i;

const ENV_FILE = /^\.env(?:\.[\w.-]+)?$/;
const TEST_PATH = /(?:^|\/)(?:__tests__|tests?|test[-_](?:env\w*|data|fixtures?|keys?|certs?)|fixtures?)\/|\.(?:test|spec)\.[^/]+$|(?:^|\/)\.env\.test$/i;

/** Answers per file: git is asked once, however many keys a file holds. */
const kept = new Map();

/**
 * Whether git leaves this file out of the repository. A file that was added
 * before the rule, or by force, is in the repository whatever `.gitignore` says.
 */
export function keptOutOfGit(file, rootPath) {
  const key = path.resolve(file);
  if (kept.has(key)) return kept.get(key);
  const dir = path.dirname(key);
  let answer = false;
  try {
    git(['rev-parse', '--git-dir'], { cwd: dir, timeout: 10_000 });
    // Exits with an error when the file is tracked or no rule matches it.
    try { git(['check-ignore', '-q', '--', path.basename(key)], { cwd: dir, timeout: 10_000 }); answer = true; } catch { /* in the repository, or on its way there */ }
  } catch {
    // No repository here. All there is to go on is the file itself.
    const name = path.basename(key);
    const rules = [name, '.env*', '*.env', ...(name.startsWith('.env.') ? ['.env.*'] : [])];
    try { answer = fs.readFileSync(path.join(rootPath, '.gitignore'), 'utf-8').split('\n').some((l) => rules.includes(l.trim().replace(/^\//, ''))); } catch { /* no rules */ }
  }
  kept.set(key, answer);
  return answer;
}

/**
 * How serious a leaked key is where it was found. A key in documentation is
 * usually made up: worth a look, no more. One in an `.env` file that git leaves
 * out is where it belongs. Every command asks here, so the same key gets the
 * same answer from all of them.
 */
export function secretSeverity(file, severity, rootPath = null) {
  const inProject = (rootPath ? path.relative(rootPath, file) : String(file)).replaceAll('\\', '/');
  if (rootPath && ENV_FILE.test(path.basename(inProject)) && keptOutOfGit(file, rootPath)) return 'low';
  if (severity !== 'critical') return severity;
  if (TEST_PATH.test(inProject)) return 'medium';
  return EXAMPLE_PATH.test(inProject) ? 'high' : severity;
}

/** Whether a path is a documentation format with fenced code blocks. */
export function isDocumentationFile(filePath) {
  return MARKDOWN_EXTENSIONS.has(path.extname(String(filePath || '')).toLowerCase());
}

/**
 * Return the zero-based line indexes contained by CommonMark-style fenced
 * code blocks. Opening and closing fence lines are not code lines.
 *
 * This intentionally implements the fence rules rather than looking for a
 * bare ``` substring: a fence may be indented by up to three spaces, may use
 * tildes, and a closing fence must use the same marker and be at least as long
 * as the opener. An unclosed fence runs to EOF, as CommonMark specifies.
 */
export function markdownCodeLines(source) {
  const lines = String(source || '').split('\n');
  const codeLines = new Set();
  let fence = null;

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index].replace(/\r$/, '');

    if (!fence) {
      const opening = line.match(/^( {0,3})(`{3,}|~{3,})(.*)$/);
      if (!opening) continue;

      const marker = opening[2][0];
      const info = opening[3];
      // Backtick info strings cannot contain another backtick. Without this
      // guard, inline code such as ```` ``` ```` becomes a false fence.
      if (marker === '`' && info.includes('`')) continue;

      fence = { marker, length: opening[2].length };
      continue;
    }

    const closing = line.match(/^( {0,3})(`{3,}|~{3,})[ \t]*$/);
    if (closing && closing[2][0] === fence.marker && closing[2].length >= fence.length) {
      fence = null;
      continue;
    }

    codeLines.add(index);
  }

  return codeLines;
}
