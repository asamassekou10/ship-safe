/**
 * Source context — which lines are prose rather than code
 * ========================================================
 *
 * Several passes need the same distinction and get it wrong in the same way. A
 * `throw` inside a commented-out block is not control flow. An IP address in a
 * docstring is not a request target. An email in an RST example is not somebody's
 * personal data. Each of those was a real wrong conclusion before this existed,
 * and each was reached by a line-prefix test that cannot see a block it is in
 * the middle of.
 *
 * Prefixes are not enough because the lines that matter carry no marker: a
 * commented-out fix inside a block comment looks exactly like code, and the
 * body of a Python docstring looks exactly like text.
 */

/** Languages differ in how they open prose, not in that they do. */
const BLOCK_FORMS = {
  js: { line: [/^\s*\/\//], blocks: [{ open: '/*', close: '*/' }] },
  py: {
    line: [/^\s*#/],
    // Triple quotes are strings, not comments, but a module- or function-level
    // one is documentation in every way that matters here.
    blocks: [{ open: '"""', close: '"""' }, { open: "'''", close: "'''" }],
  },
};

const BY_EXT = {
  '.js': 'js', '.jsx': 'js', '.mjs': 'js', '.cjs': 'js',
  '.ts': 'js', '.tsx': 'js', '.mts': 'js', '.cts': 'js',
  '.py': 'py', '.pyi': 'py',
};

/** Formats with no block comment. In YAML, `src/*` is a path. */
const NO_BLOCKS = new Set(['.yml', '.yaml', '.toml', '.sh', '.bash', '.zsh', '.rb', '.ini', '.cfg', '.env', '.txt', '.md', '.mdx', '.mdc']);

/** Which dialect of prose a file uses, defaulting to the C-like one. */
export function dialectFor(file = '') {
  const ext = String(file).toLowerCase().match(/\.[a-z]+$/)?.[0];
  if (NO_BLOCKS.has(ext)) return { line: BLOCK_FORMS.js.line, blocks: [] };
  return BLOCK_FORMS[BY_EXT[ext] || 'js'];
}

/** Where a regular expression literal may start: after an operator, not a value. */
const BEFORE_REGEX = /(?:^|[=(,:[!&|?{};]|\breturn)\s*$/;

/**
 * Where a block opens on this line outside quoted text, or -1.
 *
 * `app.options('/*', cors())` holds no comment. Reading one there hides the
 * rest of the file, so quotes, template literals and regular expressions are
 * skipped. `state.template` carries an open backtick to the next line.
 */
function blockStart(line, from, forms, state) {
  const js = forms.blocks[0]?.open === '/*';
  // Most lines open nothing. Only an open or opening backtick needs the scan.
  if (!state.template && !(js && line.includes('`')) && !forms.blocks.some((b) => line.includes(b.open, from))) return null;
  let quote = state.template ? '`' : null;
  let found = null;
  for (let i = from; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = null;
      continue;
    }
    const block = forms.blocks.find((b) => line.startsWith(b.open, i));
    if (block) { found = { at: i, block }; break; }
    if (js ? line.startsWith('//', i) : c === '#') break;
    if (js && c === '/' && BEFORE_REGEX.test(line.slice(Math.max(0, i - 40), i))) {
      let inClass = false;
      let end = i + 1;
      for (; end < line.length && (inClass || line[end] !== '/'); end++) {
        if (line[end] === '\\') end++;
        else if (line[end] === '[') inClass = true;
        else if (line[end] === ']') inClass = false;
      }
      if (end < line.length) i = end;
      continue;
    }
    if (c === '"' || c === "'" || (js && c === '`')) quote = c;
  }
  state.template = js && !found && quote === '`';
  return found;
}

/**
 * A boolean per line: is this line inside a comment or a docstring?
 *
 * "This is a comment" clears a finding, so it is only said when it is certain:
 * the block opens outside quoted text, and it closes. A triple-quoted string
 * that is assigned or passed to a call is a value, not a docstring.
 *
 * Scanning stops at `upto`, apart from looking for the end of an open block.
 */
export function commentMask(lines, { upto = lines.length, file = null, dialect = null } = {}) {
  const forms = dialect || dialectFor(file);
  const limit = Math.min(upto, lines.length);
  const mask = new Array(limit).fill(false);
  const state = { template: false };
  const unclosed = new Set();

  for (let i = 0; i < limit; i++) {
    const line = lines[i] || '';
    if (!state.template && forms.line.some((pattern) => pattern.test(line))) { mask[i] = true; continue; }

    let from = 0;
    for (;;) {
      const hit = blockStart(line, from, forms, state);
      if (!hit) break;
      const { at, block } = hit;
      const before = line.slice(0, at).trim();
      const prose = block.open === '/*' ? true : /^[rubRUB]{0,2}$/.test(before);
      const close = line.indexOf(block.close, at + block.open.length);
      if (close !== -1) {
        // `/* why */ run()` still runs; `/* why */` alone does not.
        from = close + block.close.length;
        if (prose && before === '' && line.slice(from).trim() === '') mask[i] = true;
        continue;
      }

      if (unclosed.has(block.close)) break;
      let end = i + 1;
      while (end < lines.length && !(lines[end] || '').includes(block.close)) end++;
      if (end >= lines.length) { unclosed.add(block.close); break; }   // it never closes, so it is not a block
      if (prose) {
        if (before === '') mask[i] = true;
        for (let k = i + 1; k < end && k < limit; k++) mask[k] = true;
        // Code can follow the end of a comment on the same line.
        if (end < limit && lines[end].slice(lines[end].indexOf(block.close) + block.close.length).trim() === '') mask[end] = true;
      }
      i = end;
      break;
    }
  }

  return mask;
}

/**
 * Is this line a human-readable message rather than an instruction?
 *
 * A help string, a prompt, or an example is documentation that happens to live
 * in a string literal. The address inside `"OpenViking server URL (default:
 * http://127.0.0.1:1933)"` is being described, not contacted.
 */
export function isHumanReadableString(line) {
  const text = String(line);

  // A value under a key whose whole purpose is to be read by a person.
  if (/["'`]?\b(?:description|help|hint|prompt|label|placeholder|example|usage|title|message|doc|summary|tooltip)\b["'`]?\s*[:=]/i.test(text)) {
    return true;
  }

  // Prose markers inside the string itself.
  return /\((?:e\.?g\.?|default|example|for example)[:.]?\s/i.test(text)
    || /\b(?:e\.?g\.?|for example|such as)\b[^\n]{0,40}["'`]?https?:\/\//i.test(text);
}
