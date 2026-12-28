/**
 * Parse TOML 1.0, for reading a repository's .codex/config.toml.
 *
 * Written here rather than taken as a dependency: `ship-safe trust` runs on
 * folders nobody has vetted, and this needs one small, bounded reader.
 *
 * It also accepts what TOML 1.1 added (newlines and trailing commas in inline
 * tables, `\e` and `\xHH`), because a program may use a newer parser than the
 * author did. Everything else that is not TOML throws SyntaxError, including a
 * key set twice. The caller can then say "could not be checked" instead of
 * trusting a guess. Dates are returned as their source text.
 *
 * Tables have no prototype, so a key such as `__proto__` is only a key.
 */
export function parseToml(source) {
  const text = source.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const root = Object.create(null);
  // How each table came to exist, which decides what may add to it later:
  // 'implicit' (a parent in a header), 'header', 'dotted', 'inline', 'array'.
  const kinds = new WeakMap([[root, 'header']]);
  let pos = 0;

  const fail = (what) => {
    throw new SyntaxError(`${what} at line ${text.slice(0, pos).split('\n').length}`);
  };
  const newTable = (kind) => {
    const table = Object.create(null);
    kinds.set(table, kind);
    return table;
  };
  const match = (re) => {
    re.lastIndex = pos;
    const m = re.exec(text);
    if (m) pos = re.lastIndex;
    return m;
  };
  const eat = (token) => {
    if (!text.startsWith(token, pos)) return false;
    pos += token.length;
    return true;
  };
  const space = () => match(/[ \t]*/y);
  const blank = () => { while (match(/[ \t\n]+|#[^\n]*/y)); };
  const endOfLine = () => {
    match(/[ \t]*(?:#[^\n]*)?/y);
    if (pos < text.length && !eat('\n')) fail('Unexpected text');
  };

  const ESCAPES = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', e: '\x1b', '"': '"', '\\': '\\' };

  function basicString(multiline) {
    let out = '';
    for (;;) {
      if (pos >= text.length) fail('Unterminated string');
      if (multiline && text.startsWith('"""', pos)) {
        // Up to two quotes may sit directly before the closing three.
        const run = match(/"{3,5}/y)[0];
        return out + run.slice(3);
      }
      const c = text[pos];
      if (!multiline && c === '"') { pos++; return out; }
      if (!multiline && c === '\n') fail('Unterminated string');
      if (c !== '\\') { out += c; pos++; continue; }

      if (multiline && match(/\\[ \t]*\n[ \t\n]*/y)) continue;
      const code = match(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))/y);
      if (code) {
        const point = parseInt(code[1] ?? code[2] ?? code[3], 16);
        if (point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) fail('Invalid escape');
        out += String.fromCodePoint(point);
        continue;
      }
      const escaped = text[pos + 1];
      if (!Object.hasOwn(ESCAPES, escaped ?? '')) fail('Invalid escape');
      out += ESCAPES[escaped];
      pos += 2;
    }
  }

  function string() {
    if (eat('"""')) { eat('\n'); return basicString(true); }
    if (eat("'''")) {
      eat('\n');
      const m = match(/([\s\S]*?)'''('{0,2})/y) ?? fail('Unterminated string');
      return m[1] + m[2];
    }
    if (eat('"')) return basicString(false);
    const m = match(/'([^'\n]*)'/y);
    return m ? m[1] : null;
  }

  function key() {
    const parts = [];
    do {
      space();
      if (text.startsWith('"""', pos) || text.startsWith("'''", pos)) fail('Invalid key');
      parts.push(string() ?? match(/[A-Za-z0-9_-]+/y)?.[0] ?? fail('Expected a key'));
      space();
    } while (eat('.'));
    return parts;
  }

  function value() {
    const str = string();
    if (str !== null) return str;

    if (eat('[')) {
      const out = [];
      for (;;) {
        blank();
        if (eat(']')) return out;
        out.push(value());
        blank();
        if (!eat(',') && text[pos] !== ']') fail('Expected , or ]');
      }
    }

    if (eat('{')) {
      const table = newTable('dotted');
      const nested = [table];
      for (;;) {
        blank();
        if (eat('}')) {
          // An inline table is complete: nothing later may add to it.
          for (const t of nested) kinds.set(t, 'inline');
          return table;
        }
        assign(table, nested);
        blank();
        if (!eat(',') && text[pos] !== '}') fail('Expected , or }');
      }
    }

    const date = match(/\d{4}-\d\d-\d\d(?:[Tt ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:[Zz]|[+-]\d\d:\d\d)?)?(?![\w.+-])|\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?![\w.+-])/y);
    if (date) return date[0];
    const word = match(/[A-Za-z0-9_.+-]+/y)?.[0] ?? fail('Expected a value');
    if (word === 'true') return true;
    if (word === 'false') return false;
    if (/^[+-]?(?:inf|nan)$/.test(word)) return word.endsWith('nan') ? NaN : word[0] === '-' ? -Infinity : Infinity;
    // An underscore is allowed only between two digits.
    const digits = /(?<![0-9a-fA-F])_|_(?![0-9a-fA-F])/.test(word) ? '' : word.replace(/_/g, '');
    if (/^(?:0x[0-9a-fA-F]+|0o[0-7]+|0b[01]+|[+-]?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)$/.test(digits)) return Number(digits);
    return fail('Invalid value');
  }

  /** One `key = value`, where a dotted key creates tables on the way. */
  function assign(target, created = null) {
    const parts = key();
    if (!eat('=')) fail('Expected =');
    space();
    let table = target;
    for (const part of parts.slice(0, -1)) {
      if (!(part in table)) {
        table[part] = newTable('dotted');
        created?.push(table[part]);
      } else if (kinds.get(table[part]) !== 'dotted') {
        fail('Key already set');
      }
      table = table[part];
    }
    const last = parts.at(-1);
    if (last in table) fail('Key already set');
    table[last] = value();
  }

  /** `[a.b]` or `[[a.b]]`: the table that the following lines fill in. */
  function header() {
    const list = eat('[[');
    if (!list) pos++;
    const parts = key();
    if (!eat(list ? ']]' : ']')) fail('Expected ]');

    let table = root;
    for (const part of parts.slice(0, -1)) {
      if (!(part in table)) table[part] = newTable('implicit');
      let next = table[part];
      if (kinds.get(next) === 'array') next = next.at(-1);
      if (!kinds.has(next) || kinds.get(next) === 'inline') fail('Key already set');
      table = next;
    }

    const last = parts.at(-1);
    const existing = table[last];
    if (list) {
      if (existing === undefined) {
        table[last] = [];
        kinds.set(table[last], 'array');
      } else if (kinds.get(existing) !== 'array') {
        fail('Key already set');
      }
      const item = newTable('header');
      table[last].push(item);
      return item;
    }
    if (existing === undefined) return (table[last] = newTable('header'));
    if (kinds.get(existing) !== 'implicit') fail('Table already defined');
    kinds.set(existing, 'header');
    return existing;
  }

  let current = root;
  for (;;) {
    blank();
    if (pos >= text.length) return root;
    if (text[pos] === '[') current = header();
    else assign(current);
    endOfLine();
  }
}
