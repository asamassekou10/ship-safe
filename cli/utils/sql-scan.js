/**
 * Minimal PostgreSQL statement splitter.
 *
 * Migration analysis needs to answer questions like "does this file enable row
 * level security on that table?" Answering with a regex over the raw file goes
 * wrong in three predictable ways: a commented-out `ALTER TABLE ... ENABLE ROW
 * LEVEL SECURITY` counts as real, a `GRANT` inside a function body counts as
 * real, and a `;` inside a string splits one statement into two.
 *
 * This module does only the lexical part. It walks the source once and returns
 * statements with every comment removed and every string literal and
 * dollar-quoted body blanked out, so later regexes see structure and never
 * content. It does not parse SQL.
 *
 *   - `--` line comments and nested block comments are dropped
 *   - 'strings' (including '' escapes and E'...' backslash escapes) are blanked
 *   - $tag$ ... $tag$ bodies are blanked, with the raw text kept in `literals`
 *   - "quoted identifiers" are kept verbatim, because names live there
 *   - top-level `;` ends a statement
 *   - `COPY ... FROM stdin;` data blocks (pg_dump) are skipped to the `\.` line
 *   - SQL-standard function bodies (`BEGIN ATOMIC ... END`) stay one statement
 */

const IDENT_CHAR = /[A-Za-z0-9_$\u0080-\uffff]/;

/**
 * @param {string} source
 * @returns {Array<{ text: string, line: number, literals: string[] }>}
 *   `line` is the 1-based line of the statement's first token.
 */
export function splitSqlStatements(source) {
  const src = String(source || '').replace(/^\uFEFF/, '');
  const statements = [];
  const n = src.length;

  let i = 0;
  let line = 1;
  let out = '';
  let startLine = 0;
  let literals = [];

  const emit = (chunk) => {
    if (!startLine && /\S/.test(chunk)) startLine = line;
    out += chunk;
  };

  const finish = () => {
    if (/\S/.test(out)) {
      statements.push({ text: out.trim(), line: startLine || line, literals });
    }
    out = '';
    startLine = 0;
    literals = [];
  };

  while (i < n) {
    const ch = src[i];
    const next = src[i + 1];

    if (ch === '\n') {
      line++;
      out += ch;
      i++;
      continue;
    }

    // -- line comment
    if (ch === '-' && next === '-') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }

    // /* block comment */ (PostgreSQL nests these)
    if (ch === '/' && next === '*') {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (src[i] === '/' && src[i + 1] === '*') { depth++; i += 2; continue; }
        if (src[i] === '*' && src[i + 1] === '/') { depth--; i += 2; continue; }
        if (src[i] === '\n') { line++; out += '\n'; }
        i++;
      }
      out += ' ';
      continue;
    }

    // 'string' — E'...' allows backslash escapes, plain '...' only doubles ''
    if (ch === "'") {
      const prev = src[i - 1];
      const beforePrev = src[i - 2];
      const escapeString = (prev === 'E' || prev === 'e') && !(beforePrev && IDENT_CHAR.test(beforePrev));
      let j = i + 1;
      let body = '';
      while (j < n) {
        if (escapeString && src[j] === '\\') { body += src[j] + (src[j + 1] || ''); j += 2; continue; }
        if (src[j] === "'") {
          if (src[j + 1] === "'") { body += "''"; j += 2; continue; }
          break;
        }
        body += src[j];
        j++;
      }
      literals.push(body);
      emit("'" + body.replace(/[^\n]/g, ' ') + "'");
      for (const c of body) if (c === '\n') line++;
      i = j + 1;
      continue;
    }

    // "quoted identifier" — kept, `""` is an escaped quote
    if (ch === '"') {
      let j = i + 1;
      let body = '';
      while (j < n) {
        if (src[j] === '"') {
          if (src[j + 1] === '"') { body += '""'; j += 2; continue; }
          break;
        }
        body += src[j];
        j++;
      }
      emit('"' + body + '"');
      for (const c of body) if (c === '\n') line++;
      i = j + 1;
      continue;
    }

    // $tag$ ... $tag$ dollar quoting. `a$b$` inside an identifier is not a tag.
    if (ch === '$' && !(i > 0 && IDENT_CHAR.test(src[i - 1]))) {
      const tag = /^\$(?:[A-Za-z_\u0080-\uffff][A-Za-z0-9_\u0080-\uffff]*)?\$/.exec(src.slice(i, i + 80));
      if (tag) {
        const delimiter = tag[0];
        const end = src.indexOf(delimiter, i + delimiter.length);
        const bodyEnd = end === -1 ? n : end;
        const body = src.slice(i + delimiter.length, bodyEnd);
        literals.push(body);
        emit(delimiter + body.replace(/[^\n]/g, ' ') + (end === -1 ? '' : delimiter));
        for (const c of body) if (c === '\n') line++;
        i = end === -1 ? n : end + delimiter.length;
        continue;
      }
    }

    if (ch === ';') {
      const head = out;
      finish();
      i++;
      // pg_dump emits table data inline after COPY ... FROM stdin; skip it whole.
      if (/^\s*copy\b[\s\S]*\bfrom\s+stdin\b/i.test(head)) {
        const terminator = /^\\\.[ \t]*$/m;
        const rest = src.slice(i);
        const m = terminator.exec(rest);
        const skipTo = m ? i + m.index + m[0].length : n;
        for (let k = i; k < skipTo; k++) if (src[k] === '\n') line++;
        i = skipTo;
      }
      continue;
    }

    emit(ch);
    i++;
  }
  finish();

  return mergeAtomicBodies(statements);
}

/**
 * `CREATE FUNCTION ... BEGIN ATOMIC stmt; stmt; END;` holds top-level
 * semicolons that are not statement boundaries. Rejoin them so a GRANT inside
 * a function body is not mistaken for a real GRANT.
 */
function mergeAtomicBodies(statements) {
  const merged = [];
  for (let i = 0; i < statements.length; i++) {
    const s = statements[i];
    const opensBody =
      /^\s*create\s+(?:or\s+replace\s+)?(?:function|procedure)\b/i.test(s.text) &&
      /\bbegin\s+atomic\b/i.test(s.text) &&
      !/\bend\s*$/i.test(s.text);
    if (!opensBody) { merged.push(s); continue; }

    let text = s.text;
    const literals = [...s.literals];
    let j = i + 1;
    while (j < statements.length) {
      text += '; ' + statements[j].text;
      literals.push(...statements[j].literals);
      if (/^\s*end\b/i.test(statements[j].text)) break;
      j++;
    }
    merged.push({ text, line: s.line, literals });
    i = Math.min(j, statements.length - 1);
  }
  return merged;
}

// ── Identifier helpers ────────────────────────────────────────────────────────

export const IDENT = '(?:"(?:[^"]|"")+"|[A-Za-z_\\u0080-\\uffff][A-Za-z0-9_$\\u0080-\\uffff]*)';
/** `table`, `schema.table` or `db.schema.table` */
export const QNAME = `${IDENT}(?:\\s*\\.\\s*${IDENT}){0,2}`;

export function unquoteIdent(raw) {
  const s = String(raw).trim();
  return s.startsWith('"') && s.endsWith('"') ? s.slice(1, -1).replace(/""/g, '"') : s;
}

/**
 * Split `"public"."Profiles"` into `{ schema: 'public', name: 'profiles' }`.
 * Names are lower-cased: Postgres folds unquoted identifiers, and real
 * Supabase projects do not depend on quoted mixed-case names that differ only
 * by case. An unqualified name is `public`, the schema the API exposes.
 */
export function parseQualifiedName(raw) {
  const parts = [...String(raw).matchAll(new RegExp(IDENT, 'g'))].map((m) => unquoteIdent(m[0]));
  if (parts.length === 0) return null;
  const name = parts[parts.length - 1];
  const schema = parts.length >= 2 ? parts[parts.length - 2] : 'public';
  return { schema: schema.toLowerCase(), name: name.toLowerCase(), displayName: name };
}

/** Text inside the balanced parentheses that open at `text[openIndex]`. */
export function balancedParens(text, openIndex) {
  if (text[openIndex] !== '(') return null;
  let depth = 0;
  for (let i = openIndex; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')') {
      depth--;
      if (depth === 0) return { inner: text.slice(openIndex + 1, i), end: i + 1 };
    }
  }
  return null;
}

/** Split on commas that are not nested inside parentheses. */
export function splitTopLevel(text, separator = ',') {
  const parts = [];
  let depth = 0;
  let current = '';
  for (const ch of text) {
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    if (ch === separator && depth === 0) { parts.push(current); current = ''; continue; }
    current += ch;
  }
  if (current.trim()) parts.push(current);
  return parts;
}
