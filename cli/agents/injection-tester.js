/**
 * InjectionTester Agent
 * ======================
 *
 * Detects injection vulnerabilities by tracing data flow patterns
 * from user input to dangerous sinks.
 *
 * Covers: SQL Injection, NoSQL Injection, Command Injection,
 *         Code Injection, XSS, LDAP Injection, Template Injection,
 *         Header Injection, Path Traversal, Log Injection,
 *         GraphQL Injection, Open Redirect.
 */

import path from 'path';
import { BaseAgent, createFinding, isInsideJavaScriptNonCode } from './base-agent.js';

// =============================================================================
// INJECTION PATTERNS
// =============================================================================

/**
 * Whether the only argument at `from` is Django's `format_html('<p>{}</p>', value)`,
 * which escapes each value. The text itself has to be fixed: a value joined
 * into it, or marked safe on the way, is not escaped.
 */
function isDjangoFormat(source, from) {
  const call = /^\s*(?:\w+\.)?format_html\s*\(\s*(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')\s*,/.exec(source.slice(from, from + 2000));
  if (!call || !/^[ \t]*from[ \t]+django\.utils(?:\.html)?[ \t]+import\b[^#]{0,400}?\b(?:format_html|html)\b/m.test(source) || /^[ \t]*def[ \t]+format_html\b/m.test(source)) return false;
  let depth = 1;
  let quote = null;
  for (let i = from + call[0].length; i < Math.min(source.length, from + 4000); i++) {
    const c = source[i];
    if (quote) { if (c === '\\') i++; else if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'") quote = c;
    else if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c) && --depth === 0) {
      return /^\s*[,)]/.test(source.slice(i + 1)) && !/\b(?:mark_safe|SafeString|Markup)\b/.test(source.slice(from, i));
    }
  }
  return false;
}

const SQL_CLAUSE = String.raw`(?:SELECT\s+Q{1,400}?\sFROM\b|INSERT\s+INTO\b|UPDATE\s+Q{1,200}?\sSET\b|DELETE\s+FROM\b)`;
const sqlIn = (quote) => {
  const char = String.raw`(?:[^${quote}\\\n]|\\.)`;
  return `${quote}\\s*${SQL_CLAUSE.replaceAll('Q', char)}${char}{0,600}${quote}\\s*(?:\\+|%(?=\\s*[\\w(]))`;
};
const SQL_STRING_RE = new RegExp(`${sqlIn('"')}|${sqlIn("'")}`, 'gi');

/** Whether SQL text ends where a table or column name goes, not a value. */
const namesTable = (before) => /\b(?:FROM|INTO|UPDATE|JOIN|TABLE|EXISTS|INDEX|VIEW)\s+[`"'[]?$/i.test(before);

/**
 * A piece of SQL the code writes itself: a list of `?` marks, or a name put
 * through a quoting function for names.
 */
const writtenByCode = (hole) => /^\s*(?:this\.|self\.)?_*\w*placeholders?\w*\s*(?:\([^()]*\))?\s*$/i.test(hole)
  || /^\s*[\w$.]*(?:quote|escape)_?(?:sql)?_?(?:id|ident|identifier|name|table|column)\s*\([^()]*\)\s*$/i.test(hole);

/**
 * `sql` from Drizzle, Kysely, postgres.js and others, and Prisma's `$queryRaw`,
 * bind every value in the template. That is only so when `sql` comes from a
 * package, and `sql.raw(...)` inside it is not bound.
 */
function bindsItsValues(before, template, source) {
  if (/\braw\s*\(/.test(template)) return false;
  if (/(?:\bPrisma\.sql|\$(?:query|execute)Raw)\s*(?:<[^`]*>)?\s*$/.test(before)) return true;
  // `const pg = postgres(url)` and the `tx` of `pg.begin(async (tx) => ...)` bind as well, whatever their name.
  const tag = /(?<![\w$.])([A-Za-z_$][\w$]*)(?:<[^<>`]{0,200}>)?$/.exec(before.trimEnd())?.[1]?.replaceAll('$', '\\$');
  if (tag && /["'](?:postgres|@neondatabase\/serverless|@vercel\/postgres|slonik)["']/.test(source)
    && (new RegExp(`(?<![\\w$.])${tag}\\s*(?::[^=\\n]{1,40})?=\\s*(?:postgres|neon|createPool)\\s*\\(`).test(source)
      || new RegExp(`\\bsql\\s+as\\s+${tag}\\b`).test(source)
      || !new RegExp(`\\b(?:const|let|var|function|import)\\s+(?:\\{[^}]*)?${tag}\\b`).test(source) && new RegExp(`\\.(?:begin|savepoint|reserve|transaction)\\s*\\((?:[^()\\n]{0,40},)?\\s*(?:async\\s*)?\\(?\\s*${tag}\\s*\\)?\\s*=>`).test(source))) return true;
  return /(?<![\w$.])sql\s*(?:<[^`]*>)?\s*$/.test(before)
    && (/\bimport\s*\{[^}]*(?<!\bas\s)\bsql\b[^}]*\}\s*from\s*['"][^.'"]/.test(source)
      || /\bsql\s*=\s*(?:postgres|neon|createPool)\s*\(/.test(source));
}

const SQL_WORDS = String.raw`\b(?:SELECT\s|INSERT\s+INTO\b|UPDATE\s+\S+\s+SET\b|DELETE\s+FROM\b|WHERE\s|(?:ORDER|GROUP)\s+BY\b|LIMIT\s|(?:ALTER|CREATE|DROP)\s+TABLE\b)`;

/** Whether `name` is given SQL text somewhere in the file. */
function holdsSql(names, source) {
  return names.some((name) => {
    const n = name.replaceAll('$', '\\$');
    const given = new RegExp(`(?<![\\w$.])${n}\\s*(?::[^=\\n]{1,40})?(?:[+.]?=(?![=>])|\\.(?:push|append)\\()`, 'g');
    const times = [...source.matchAll(given)].slice(0, 20);
    // One plain string and nothing added to it: there is nothing to follow.
    if (times.every((m) => /^\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$]*`)\s*(?:;|\n\s*(?![.+%?])|$)/.test(source.slice(m.index + m[0].length)))) return false;
    return times.some((m) => (
      // Inside the first string of the value, not somewhere after it.
      new RegExp(`^[^\n;"'\`]{0,80}(?:\\(\\s*(?:[rbuf]{0,2}))?("{3}|'{3}|["'\`])(?:(?!\\1)[\\s\\S]){0,400}?${SQL_WORDS}`, 'i').test(source.slice(m.index + m[0].length, m.index + 700))));
  });
}

/** A query whose text was put together before the call that runs it. */
const runsBuiltSql = ({ source, sourceOffset, match }) => {
  const text = source.slice(sourceOffset + match[0].length, sourceOffset + match[0].length + 600);
  // Written in place over several lines, or filled in by `.format()`.
  if (/^\s*(?:`[^`\n]*\n|[rbu]*f(?:"{3}|'{3}))/.test(text)) return new RegExp(SQL_WORDS, 'i').test(text);
  // On the lines below the call: `raw(` and then `"SELECT ... %s" % name`.
  if (/^\s*\n\s*[rbuf]*["']/.test(text)) {
    const own = /^\s*(?:[rbuf]*(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')\s*)+/.exec(text)?.[0];
    return Boolean(own) && new RegExp(SQL_WORDS, 'i').test(own) && (/^\s*(?:%|\+|\.format\()/.test(text.slice(own.length)) || /(?<!\w)[rb]?f["'][^\n]*\{/.test(own));
  }
  if (/^\s*["']/.test(text)) return new RegExp(`^\\s*(["'])(?:(?!\\1)[^\\n])*${SQL_WORDS}(?:(?!\\1)[^\\n])*\\1\\.format\\(`, 'i').test(text);
  const names = /^\s*(?:(?:[\w$]+\.)*(?:text|sql|raw)\(\s*)?([\w$]+)/.exec(text);
  if (!names) return false;
  if (/^(?:req|request)$/.test(names[1])) return /query|execute|raw/i.test(match[0]) && /\b(?:db|pool|conn\w*|knex|sequelize|prisma|cursor|cur|database)\b/.test(match[0]);
  return holdsSql([names[1]], source);
};

/** `args = ['bash', '-c', text]` some lines above the call that starts it. */
const SHELL_LIST = String.raw`\[\s*["'](?:\/(?:usr\/)?bin\/)?(?:(?:ba|z|da)?sh["']\s*,\s*["']-\w*c|-\w*c)["']\s*,`;
const startsShell = ({ source, match }) => new RegExp(`(?<![\\w$.])${match[1].replaceAll('$', '\\$')}\\s*(?::[^=\\n]{1,40})?=\\s*${SHELL_LIST}`).test(source);

/** Whether the options of this call turn on a shell. */
const shellOption = ({ source, sourceOffset, match }) => {
  const text = source.slice(sourceOffset, sourceOffset + 1500);
  let depth = 0;
  for (let i = match[0].indexOf('('); i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return /\bshell\s*:\s*(?:true|["'`])/.test(text.slice(0, i));
  }
  return false;
};

const usesShell = ({ source }) => /child_process|\bshelljs\b|\bexeca\b/.test(source);

let aliasSource = null;
let aliases = new Set();
/** `const run = promisify(exec)`: a shell under a name of the project's own. */
function runsShell({ source, match }) {
  if (source !== aliasSource) {
    aliasSource = source;
    aliases = /child_process/.test(source) ? new Set([...source.matchAll(/\b(?:const|let|var)\s+([\w$]{1,60})\s*=\s*(?:util\s*\.\s*)?promisify\s*\(\s*(?:[\w$]{1,40}\s*\.\s*)?exec\s*\)/g)].map((m) => m[1])) : new Set();
  }
  return aliases.has(match[1]) && !/^exec(?:Sync|Async|Promise|P)?$/.test(match[1]);
}

const PATTERNS = [
  // ── SQL Injection ──────────────────────────────────────────────────────────
  {
    rule: 'SQL_INJECTION_TEMPLATE_LITERAL',
    title: 'SQL Injection via Template Literal',
    argument: 'match', // not the values bound after it
    // A bare `CREATE` alternative meant every template literal starting with
    // the word "Create" was SQL injection — `showToast(\`Create failed:
    // ${e}\`)` was 24 criticals on hermes-agent's file browser. Require the
    // clause structure that makes a string a statement rather than a sentence.
    regex: /`(?=[^`]*\$\{)[^`]*\b(?:SELECT\b[^`]*\bFROM\b|INSERT\s+INTO\b|UPDATE\b[^`]*\bSET\b|DELETE\s+FROM\b|DROP\s+TABLE\b|ALTER\s+TABLE\b|TRUNCATE\s+TABLE\b|CREATE\s+(?:TABLE|INDEX|VIEW|DATABASE)\b|REPLACE\s+INTO\b|MERGE\s+INTO\b)[^`]*`?/gi,
    isCodeMatch: ({ match, line, source }) => {
      if (bindsItsValues(line.slice(0, match.index), match[0], source)) return false;
      // A name where only a table or column can stand comes from the code
      // itself, unless a request picks it. The tracer decides.
      const holes = [...match[0].matchAll(/\$\{([^{}]*)\}/g)];
      if (holes.length && holes.every((h) => namesTable(match[0].slice(0, h.index)) || writtenByCode(h[1]))) match.needsTrace = true;
      return true;
    },
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    description: 'SQL query with interpolated template variable. Use parameterized queries ($1, ?) or an ORM.',
    fix: 'Use parameterized queries: db.query("SELECT * FROM users WHERE id = $1", [userId])',
  },
  {
    rule: 'SQL_INJECTION_CONCAT',
    title: 'SQL Injection via String Concatenation',
    argument: 'expression',
    // The clauses, not one verb: "Update the settings " + name is English.
    // Each quote ends at its own kind: "... WHERE id = '" + id + "'".
    regex: SQL_STRING_RE,
    isCodeMatch: ({ match }) => {
      // `"..." % name` is how Python fills in table names too.
      if (match[0].endsWith('%') || namesTable(match[0].replace(/["']\s*[+%]$/, ''))) match.needsTrace = true;
      return true;
    },
    severity: 'high',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    description: 'SQL built with string concatenation is vulnerable to injection. Use parameterized queries.',
    fix: 'Replace string concat with parameterized query or ORM method',
  },
  {
    rule: 'SQL_INJECTION_RAW',
    title: 'Raw SQL Query (Prisma/Sequelize/Knex)',
    regex: /(?:\$queryRaw|\.raw|knex\.raw)\s*\(\s*`[^`]*\$\{/gi,
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    description: 'ORM raw query with interpolated values bypasses parameterization. Use tagged templates or bind parameters.',
    fix: 'Prisma: use $queryRaw`...${Prisma.sql}...`; Sequelize: use bind parameters',
  },

  // ── NoSQL Injection ────────────────────────────────────────────────────────
  {
    rule: 'NOSQL_INJECTION_WHERE',
    title: 'NoSQL Injection via $where',
    regex: /\$where\s*:/g,
    severity: 'high',
    cwe: 'CWE-943',
    owasp: 'A03:2021',
    description: '$where in MongoDB executes JavaScript and is vulnerable to injection. Use standard query operators.',
    fix: 'Replace $where with standard MongoDB operators ($eq, $gt, $regex, etc.)',
  },
  {
    rule: 'NOSQL_INJECTION_DYNAMIC',
    title: 'NoSQL Injection via Dynamic Query',
    regex: /\.find\(\s*(?:req\.|request\.|ctx\.)/g,
    severity: 'high',
    cwe: 'CWE-943',
    owasp: 'A03:2021',
    description: 'Passing request data directly to MongoDB find() enables NoSQL injection. Validate and whitelist query fields.',
    fix: 'Validate input: only allow expected fields, cast types explicitly',
  },

  // ── Command Injection ──────────────────────────────────────────────────────
  {
    rule: 'CMD_INJECTION_EXEC_TEMPLATE',
    langs: ['js'],   // a template literal is JavaScript
    title: 'Command Injection via exec() Template',
    regex: /(?<!\/[a-z]{0,8}\.|[Rr]e(?:gex(?:p)?)?\.)\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{/g,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'Shell command with interpolated values enables command injection. Use execFile() with argument arrays.',
    fix: 'Use execFile(cmd, [arg1, arg2]) instead of exec(`cmd ${arg}`)',
  },
  {
    rule: 'CMD_INJECTION_EXEC_CONCAT',
    title: 'Command Injection via exec() Concatenation',
    regex: /\bexec(?:Sync)?\s*\(\s*["'][^"']*["']\s*\+/g,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'Shell command built with string concatenation enables injection. Use execFile() with arrays.',
    fix: 'Use execFile(cmd, [arg1, arg2]) or spawn(cmd, args) without shell: true',
  },
  {
    rule: 'CMD_INJECTION_SHELL_TRUE',
    title: 'Command Injection via shell: true',
    regex: /\bspawn(?:Sync)?\s*\([^)]*\bshell\s*:\s*true/g,
    severity: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'shell: true in spawn enables shell expansion and command injection. Pass args as array without shell.',
    fix: 'Remove shell: true and pass arguments as an array',
  },
  {
    rule: 'CMD_INJECTION_PYTHON_OS',
    title: 'Command Injection via os.system/popen',
    regex: /\b(?:os\.system|os\.popen|subprocess\.call|subprocess\.Popen)\s*\([^)]*(?:f['"]|\.format\(|\s*\+\s*)/g,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'Shell command with string formatting enables injection. Use subprocess.run() with args list.',
    fix: 'Use subprocess.run([cmd, arg1, arg2], shell=False)',
  },

  // ── Code Injection ─────────────────────────────────────────────────────────
  {
    rule: 'CODE_INJECTION_EVAL',
    title: 'Code Injection via eval()',
    regex: /\beval\s*\(\s*(?:req\.|request\.|ctx\.|params|query|body|input|data|user)/g,
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'A03:2021',
    description: 'eval() with user input executes arbitrary code. Never pass user data to eval.',
    fix: 'Use JSON.parse() for data, a sandboxed interpreter, or restructure to avoid eval',
  },
  {
    rule: 'CODE_INJECTION_EVAL_GENERIC',
    title: 'Code Injection: eval() Usage',
    // `\b` matches between `.` and `e`, so the bare form also claimed every
    // method named eval. On hermes-agent that was `cdp.eval(...)`, the Chrome
    // DevTools Protocol helper, 126 times across the desktop perf harness.
    // A method call on an object is a different API from the global sink this
    // rule describes; if a specific one is worth flagging it needs its own
    // rule that can say why.
    // `eval(object) {` defines a method of that name.
    regex: /(?<![.\w$])(?<!\bdef )eval\s*\((?!\s*[\w$, ]*\)\s*\{)/g,
    argument: 'first',   // `float(eval(rule))` is still eval
    severity: 'high',
    cwe: 'CWE-94',
    owasp: 'A03:2021',
    confidence: 'medium',
    description: 'eval() executes arbitrary code. Replace with JSON.parse(), Function, or a safer alternative.',
    fix: 'Replace eval() with JSON.parse() or a domain-specific parser',
  },
  {
    rule: 'CODE_INJECTION_NEW_FUNCTION',
    title: 'Code Injection via new Function()',
    regex: /\bnew\s+Function\s*\(/g,
    severity: 'high',
    cwe: 'CWE-94',
    owasp: 'A03:2021',
    description: 'new Function() is equivalent to eval(). Avoid dynamic code generation.',
    fix: 'Refactor to avoid dynamic code generation',
  },
  {
    rule: 'CODE_INJECTION_VM',
    title: 'Code Injection via vm.runInNewContext()',
    regex: /\bvm\.(?:runInNewContext|runInThisContext|compileFunction)\s*\(/g,
    severity: 'high',
    cwe: 'CWE-94',
    owasp: 'A03:2021',
    description: 'Node.js vm module does not provide security isolation. Use vm2 or isolated-vm for untrusted code.',
    fix: 'Use isolated-vm or a proper sandbox for untrusted code execution',
  },

  // ── XSS ────────────────────────────────────────────────────────────────────
  {
    rule: 'XSS_DANGEROUS_HTML',
    title: 'XSS via dangerouslySetInnerHTML',
    regex: /dangerouslySetInnerHTML\s*=\s*\{\s*\{/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'dangerouslySetInnerHTML can introduce XSS if the value contains user input.',
    fix: 'Sanitize with DOMPurify: dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(html)}}',
  },
  {
    rule: 'XSS_INNERHTML',
    // Fixed text and a call to a sanitiser are the two safe ways to use it.
    title: 'XSS via innerHTML Assignment',
    regex: /\.innerHTML\s*=(?!=)(?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*(?:[;,)}]|$)|\s*[\w.$]{0,60}(?:sanitize|purify|escapeHtml)\w{0,40}\()/gi,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'innerHTML with dynamic data leads to XSS. Use textContent or DOMPurify.',
    fix: 'Use element.textContent for text, or DOMPurify.sanitize() for HTML',
  },
  {
    rule: 'XSS_DOCUMENT_WRITE',
    title: 'XSS via document.write()',
    regex: /\bdocument\.write(?:ln)?\s*\(/g,
    skipComments: true,
    isCodeMatch: ({ source, sourceOffset }) => !isInsideJavaScriptNonCode(source, sourceOffset),
    severity: 'medium',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'document.write() is deprecated and can introduce XSS. Use DOM manipulation.',
    fix: 'Use createElement/appendChild or textContent instead',
  },
  {
    rule: 'XSS_OUTERHTML',
    title: 'XSS via outerHTML Assignment',
    regex: /\.outerHTML\s*=/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'outerHTML with dynamic content enables XSS. Sanitize with DOMPurify.',
    fix: 'Sanitize HTML with DOMPurify before assigning to outerHTML',
  },
  {
    rule: 'XSS_JQUERY_HTML',
    title: 'XSS via jQuery .html()',
    regex: /\$\([^)]+\)\.html\s*\(\s*(?!['"])/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'jQuery .html() with dynamic data enables XSS. Use .text() or sanitize.',
    fix: 'Use .text() for plain text or sanitize HTML with DOMPurify before .html()',
  },
  {
    rule: 'XSS_V_HTML',
    title: 'XSS via Vue v-html Directive',
    regex: /v-html\s*=\s*["']/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'Vue v-html renders raw HTML and is vulnerable to XSS. Sanitize before rendering.',
    fix: 'Sanitize with DOMPurify or use v-text for plain text',
  },

  // ── Path Traversal ─────────────────────────────────────────────────────────
  {
    rule: 'PATH_TRAVERSAL_FS',
    title: 'Path Traversal in File Operations',
    regex: /(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|stat|statSync)\s*\(\s*(?:req\.|request\.|ctx\.|params|query|`[^`]*\$\{)/g,
    // The upload middleware picks this path, not the person uploading.
    isCodeMatch: ({ line, match }) => {
      if (/\$\{$/.test(match[0])) match.needsTrace = true;
      return !/^[^(]*\(\s*(?:req|request)\.files?\b[^,)]*\.path\s*[,)]/.test(line.slice(match.index));
    },
    severity: 'critical',
    cwe: 'CWE-22',
    owasp: 'A01:2021',
    description: 'User input in file path enables directory traversal (../../etc/passwd). Validate and restrict paths.',
    fix: 'Use path.resolve() + validate that resolved path starts with allowed directory',
  },
  {
    rule: 'PATH_TRAVERSAL_DOTDOT',
    title: 'Path Traversal: No ../ Validation',
    regex: /path\.join\s*\([^)]*(?:req\.|request\.|ctx\.|params|query|body)/g,
    severity: 'high',
    cwe: 'CWE-22',
    owasp: 'A01:2021',
    description: 'path.join() with user input without ../​ validation enables traversal.',
    fix: 'After path.join, verify: if (!resolvedPath.startsWith(allowedDir)) throw new Error()',
  },

  // ── Text that is built first and run later ───────────────────────────────
  {
    rule: 'CMD_INJECTION_EXEC_CONCAT',
    title: 'Command Injection via a Built Command',
    langs: ['js'],
    regex: /(?<![\w$.]|\bfunction\s)([A-Za-z_$][\w$]{0,59})\s*\((?!\s*(?:["')]))/g,
    isCodeMatch: runsShell,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'A value from the request is part of a shell command, so the caller can add commands of their own.',
    fix: 'Use execFile(cmd, [arg1, arg2]) so no shell reads the value',
  },
  // `const cmd = 'convert ' + req.body.file; exec(cmd)`.
  {
    rule: 'CMD_INJECTION_EXEC_CONCAT',
    title: 'Command Injection via a Built Command',
    langs: ['js'],
    regex: /(?<![\w$.]|\bfunction\s)(?:(?:child_process|childProcess|cp|shell|shelljs)\.)?exec(?:Sync|Async|Promise|P)?\s*\((?!\s*(?:["'`)]))/g,
    isCodeMatch: usesShell,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'A value from the request is part of a shell command, so the caller can add commands of their own.',
    fix: 'Use execFile(cmd, [arg1, arg2]) so no shell reads the value',
  },
  {
    rule: 'CMD_INJECTION_EXEC_CONCAT',
    title: 'Command Injection via sh -c',
    langs: ['js'],
    regex: /\b(?:spawn|execFile|execa)(?:Sync)?\s*\(\s*["'`](?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh["'`]\s*,\s*\[\s*["'`]-\w*c["'`]\s*,/g,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'A value from the request is part of a command that sh -c runs, so the caller can add commands of their own.',
    fix: 'Start the program directly: spawn(cmd, [arg1, arg2])',
  },
  {
    rule: 'CMD_INJECTION_EXEC_CONCAT',
    title: 'Command Injection via sh -c',
    langs: ['js'],
    regex: /\b(?:spawn|execFile|execa)(?:Sync)?\s*\(\s*["'`](?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh["'`]\s*,\s*(?=([A-Za-z_$][\w$]*)\s*[,)])/g,
    isCodeMatch: startsShell,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'A value from the request is part of a command that sh -c runs, so the caller can add commands of their own.',
    fix: 'Start the program directly: spawn(cmd, [arg1, arg2])',
  },
  // `run('npx', ['eslint', file], { shell: true })`: the shell reads the list.
  {
    rule: 'CMD_INJECTION_SHELL_TRUE',
    title: 'Command Injection via the shell Option',
    langs: ['js'],
    regex: /(?<![\w$.])(?!spawn(?:Sync)?\b)(?:[\w$]+\.)?[A-Za-z_$][\w$]*\s*\(\s*(?:"[^"\n]*"|'[^'\n]*'|[A-Za-z_$][\w$.]*)\s*,\s*(?=\[|[A-Za-z_$][\w$]*\s*,)/g,
    isCodeMatch: (context) => usesShell(context) && shellOption(context),
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'With the shell option on, a shell reads the arguments, so the caller can add commands of their own.',
    fix: 'Remove the shell option. The arguments then reach the program as they are.',
  },
  {
    rule: 'CMD_INJECTION_PYTHON_OS',
    title: 'Command Injection via sh -c',
    langs: ['python'],
    regex: /\b(?:subprocess\.\w+|asyncio\.create_subprocess_exec|Popen)\s*\(\s*\*?(?=([A-Za-z_]\w*)\s*[,)])/g,
    isCodeMatch: startsShell,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'A value from the request is part of a command that sh -c runs, so the caller can add commands of their own.',
    fix: 'Use subprocess.run([cmd, arg1, arg2]) so no shell reads the value',
  },
  {
    rule: 'CMD_INJECTION_PYTHON_OS',
    title: 'Command Injection via a Built Command',
    langs: ['python'],
    regex: /\b(?:os\.system|os\.popen|(?:subprocess\.)?getoutput|(?:subprocess\.)?getstatusoutput|(?:asyncio\.)?create_subprocess_shell)\s*\(|\bsubprocess\.\w+\s*\(\s*\[\s*["'](?:\/(?:usr\/)?bin\/)?(?:ba|z|da)?sh["']\s*,\s*["']-\w*c["']\s*,/g,
    // The rule above already covers text put together inside the call.
    isCodeMatch: ({ line, match }) => !/^(?:os\.system|os\.popen)/.test(match[0]) || !/^[^)]*(?:f['"]|\.format\(|\s*\+\s*)/.test(line.slice(match.index + match[0].length)),
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'A value from the request is part of a shell command, so the caller can add commands of their own.',
    fix: 'Use subprocess.run([cmd, arg1, arg2]) so no shell reads the value',
  },
  {
    rule: 'SQL_INJECTION_CONCAT',
    title: 'SQL Injection via a Built Query',
    langs: ['js'],
    regex: /(?<![\w$])[\w$]*(?:\([^()\n]*\))?\??\.\s*(?:query|execute|exec|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|prepare|all|get|run|each|any|one|oneOrNone|many|manyOrNone|none)\s*(?:<[^()\n]{0,80}>)?\s*\((?!\s*(?:["')]|`[^`\n]*`))/g,
    isCodeMatch: runsBuiltSql,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    description: 'A value from the request is part of the query text, so the caller can change what the query does.',
    fix: 'Keep the query text fixed and bind the value: db.query("... WHERE id = $1", [id])',
  },
  {
    rule: 'SQL_INJECTION_CONCAT',
    title: 'SQL Injection via a Built Query',
    langs: ['python'],
    regex: /\.(?:execute|executemany|executescript|raw|fetch|fetchrow|fetchval|fetch_all|fetch_one|exec_driver_sql)\s*\(|\bread_sql(?:_query)?\s*\(/g,
    isCodeMatch: (at) => !/^\s*\)/.test(at.line.slice(at.match.index + at.match[0].length)) && runsBuiltSql(at),
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    description: 'A value from the request is part of the query text, so the caller can change what the query does.',
    fix: 'Keep the query text fixed and bind the value: cursor.execute("... WHERE id = %s", (id,))',
  },
  {
    rule: 'SQL_INJECTION_CONCAT',
    title: 'SQL Injection via Django extra()',
    langs: ['python'],
    regex: /\.extra\s*\(\s*(?=(?:where|select|tables|order_by)\s*=)/g,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    description: 'extra() puts its text into the query as it is, and a value from the request is part of it.',
    fix: 'Use filter(), or pass the value through the params argument of extra()',
  },
  {
    rule: 'NOSQL_INJECTION_DYNAMIC',
    title: 'NoSQL Injection: Request Object in a Filter',
    langs: ['js'],
    // Sequelize and TypeORM write `{ where: ... }`, and Prisma too.
    regex: /\.(?:findOne|findOneAndUpdate|findOneAndDelete|deleteOne|deleteMany|updateOne|updateMany|countDocuments)\s*\((?=\s*\{(?!\s*where\b))/g,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-943',
    owasp: 'A03:2021',
    description: 'A JSON body can hold { "$ne": null } where text was expected, and MongoDB reads that as an operator. A login check then matches any user.',
    fix: 'Turn the value into text first: String(req.body.email), or validate the body with a schema',
  },

  // ── A request value that reaches the call under another name ──────────────
  // `const file = req.query.file; readFile(file)`. Every file read takes a
  // variable, so these count only when the tracer finds the request behind it.
  {
    rule: 'PATH_TRAVERSAL_FS',
    title: 'Path Traversal in File Operations',
    langs: ['js'],
    regex: /(?<![\w$])(?:(?:readFile|writeFile|appendFile|unlink|readdir|rm)(?:Sync)?|createReadStream|createWriteStream)\s*\((?!\s*(?:req\.|request\.|ctx\.|params|query|\)))/g,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-22',
    owasp: 'A01:2021',
    description: 'A value from the request picks which file is used, so ../ can reach files outside the folder.',
    fix: 'Resolve the path, then check it is still inside the folder you allow',
  },
  {
    rule: 'PATH_TRAVERSAL_FS',
    title: 'Path Traversal in File Operations',
    langs: ['js'],
    // With a root folder the framework refuses ../ itself. Without one it still
    // does for a joined string, but not once path.join has worked it out.
    regex: /\bres(?:ponse)?\.(?:sendFile|download)\s*\((?![^\n]*,\s*(?:\{[^\n}]*\broot\b|\w*[Rr]oot\b))/g,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-22',
    owasp: 'A01:2021',
    description: 'A value from the request picks which file is sent. Express refuses ../ in the path, but not after path.join or path.resolve.',
    fix: "Pass the folder as the root option: res.sendFile(name, { root: '/srv/files' })",
  },
  {
    rule: 'PATH_TRAVERSAL_FS',
    title: 'Path Traversal in File Operations',
    langs: ['python'],
    regex: /(?<![\w.])(?:io\.)?open\s*\(|\b(?:send_file|FileResponse)\s*\(/g,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-22',
    owasp: 'A01:2021',
    description: 'A value from the request picks which file is used, so ../ can reach files outside the folder.',
    fix: 'Resolve the path, then check it with Path.is_relative_to(allowed_folder), or use send_from_directory',
  },
  {
    rule: 'TEMPLATE_INJECTION',
    title: 'Server-Side Template Injection',
    langs: ['js'],
    regex: /\b(?:ejs\.(?:render|compile)|pug\.(?:render|compile)|[Hh]andlebars\.compile|nunjucks\.(?:renderString|compile)|_\.template)\s*\(/g,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-1336',
    owasp: 'A03:2021',
    description: 'A value from the request is compiled as a template, so the caller can run code on the server.',
    fix: 'Render a template from a file and pass the value in as data',
  },
  {
    rule: 'TEMPLATE_INJECTION',
    title: 'Server-Side Template Injection',
    langs: ['python'],
    // Many classes have a `from_string`. Only a template engine's compiles it.
    regex: /\b(?:render_template_string|(?:\w*env(?:ironment)?\w*|engines\[[^\]]*\]|engine|jinja\w*|Environment\([^()]*\))\.from_string|(?:jinja2\.)?Template)\s*\(/gi,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-1336',
    owasp: 'A03:2021',
    description: 'A value from the request is compiled as a template, so the caller can run code on the server.',
    fix: 'Render a template from a file and pass the value in as data',
  },
  {
    rule: 'XSS_REFLECTED',
    title: 'Reflected XSS in a Response',
    langs: ['js'],
    regex: /\b(?:(?:res(?:ponse)?|reply)(?:\.(?:status|code|type|header)\([^()]*\)){0,4}\.(?:send|end|write)|c(?:tx)?\.html)\s*\((?=\s*(?:[`"'][^\n]{0,300}?<[a-z!]|\w*(?:html|page|markup)\w*\s*\)))/gi,
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'A value from the request is put into HTML without escaping, so a link can run script in the page.',
    fix: 'Escape the value, or use a template engine that escapes by default',
  },
  {
    rule: 'XSS_REFLECTED',
    title: 'Reflected XSS in a Response',
    langs: ['python'],
    regex: /\breturn\s+(?:make_response\s*\(\s*)?(?:f"[^"\n]{0,300}?<[a-z][^"\n]{0,300}"|f'[^'\n]{0,300}?<[a-z][^'\n]{0,300}'|"[^"\n]{0,300}?<[a-z][^"\n]{0,300}"\s*[+%][^\n]{0,500}|'[^'\n]{0,300}?<[a-z][^'\n]{0,300}'\s*[+%][^\n]{0,500})/gi,
    // FastAPI sends a string as JSON. Flask sends it as a web page.
    isCodeMatch: ({ source }) => /^\s*(?:from|import)\s+flask\b/m.test(source),
    argument: 'match',
    needsTrace: true,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'A value from the request is put into HTML without escaping, so a link can run script in the page.',
    fix: 'Escape the value with markupsafe.escape, or use render_template',
  },

  {
    rule: 'XSS_REFLECTED',
    title: 'Reflected XSS in a Response',
    langs: ['js'],
    // Koa, and a web `Response` that says it is HTML.
    regex: /\bctx\.(?:response\.)?body\s*=\s*[`"'][^\n]{0,300}?<[a-z!][^\n]{0,600}|\bnew\s+(?:Next)?Response\s*\((?=\s*[`"'][^\n]{0,300}?<[a-z!])/gi,
    isCodeMatch: ({ match, source }) => /^ctx/.test(match[0]) || /text\/html/.test(source.slice(match.index ?? 0)) || /text\/html/.test(source),
    argument: 'match',
    needsTrace: true,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'A value from the request is put into HTML without escaping, so a link can run script in the page.',
    fix: 'Escape the value, or use a template engine that escapes by default',
  },
  {
    rule: 'XSS_REFLECTED',
    title: 'Reflected XSS in a Response',
    langs: ['python'],
    // Django and FastAPI name the web page. `mark_safe` switches escaping off.
    regex: /\b(?:HttpResponse|HTMLResponse|mark_safe|Markup)\s*\((?!\s*\))/g,
    // Only text that holds a tag, or is declared safe to be one.
    isCodeMatch: ({ line, match, source, sourceOffset }) => (/mark_safe|Markup/.test(match[0]) || /["'][^"'\n]*<[a-z!]/i.test(line.slice(match.index)))
      && !isDjangoFormat(source, sourceOffset + match[0].length),
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'A value from the request is put into HTML without escaping, so a link can run script in the page.',
    fix: 'Use a template, or format_html() in Django, which escape the value',
  },

  // ── Template Injection ─────────────────────────────────────────────────────
  {
    rule: 'TEMPLATE_INJECTION_EJS',
    title: 'Server-Side Template Injection (EJS)',
    regex: /ejs\.render\s*\(\s*(?:req\.|request\.|ctx\.|body|query|params)/g,
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'A03:2021',
    description: 'Passing user input as an EJS template enables server-side template injection (SSTI).',
    fix: 'Render from template files, pass user data only as template variables',
  },
  {
    rule: 'TEMPLATE_INJECTION_UNESCAPED',
    title: 'Unescaped Template Output',
    regex: /<%[-=]?\s*(?:req\.|request\.|body|query|params)/g,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'A03:2021',
    description: 'Unescaped template output with user data enables XSS. Use escaped output.',
    fix: 'Use <%- sanitize(userInput) %> or escape before rendering',
  },

  // ── Header Injection ───────────────────────────────────────────────────────
  {
    rule: 'HEADER_INJECTION',
    title: 'HTTP Header Injection',
    regex: /(?:setHeader|writeHead|header)\s*\([^,]*,\s*(?:req\.|request\.|ctx\.|body|query|params)/g,
    severity: 'high',
    cwe: 'CWE-113',
    owasp: 'A03:2021',
    description: 'User input in HTTP headers enables header injection / response splitting.',
    fix: 'Validate and sanitize: strip newlines (\\r\\n) from header values',
  },

  // ── Open Redirect ──────────────────────────────────────────────────────────
  {
    rule: 'OPEN_REDIRECT',
    title: 'Open Redirect',
    regex: /(?:res\.redirect|redirect|location\.href|window\.location)\s*(?:\(|=)\s*(?:req\.|request\.|ctx\.|query|params)/g,
    severity: 'medium',
    cwe: 'CWE-601',
    owasp: 'A01:2021',
    description: 'Redirecting to user-supplied URL enables phishing via open redirect.',
    fix: 'Validate redirect URL is relative or matches an allowlist of trusted domains',
  },

  {
    rule: 'OPEN_REDIRECT',
    title: 'Open Redirect',
    langs: ['js', 'python'],
    // The same value under another name.
    regex: /\b(?:res(?:ponse)?|reply|c|ctx|NextResponse|Response)\.redirect\s*\(|(?<![\w.])(?:redirect|HttpResponseRedirect|RedirectResponse)\s*\((?!\s*\))/g,
    isCodeMatch: ({ line, match }) => !/\bdef\s+$|\bfunction\s+$/.test(line.slice(0, match.index)),
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'medium',
    cwe: 'CWE-601',
    owasp: 'A01:2021',
    description: 'A value from the request picks where the browser goes next, so a link to this site can lead to another one.',
    fix: 'Redirect only to paths on this site, or to a fixed list of addresses',
  },

  // ── Log Injection ──────────────────────────────────────────────────────────
  {
    rule: 'LOG_INJECTION',
    title: 'Log Injection',
    regex: /(?:console\.log|logger\.\w+|log\.\w+)\s*\(\s*`[^`]*\$\{(?:req\.|request\.|ctx\.|body|query|params)/g,
    severity: 'medium',
    cwe: 'CWE-117',
    owasp: 'A09:2021',
    description: 'Unsanitized user input in logs enables log forging and injection attacks.',
    fix: 'Sanitize user input before logging: strip control characters and newlines',
  },

  // ── Regex DoS ──────────────────────────────────────────────────────────────
  {
    rule: 'REDOS',
    title: 'Regular Expression DoS (ReDoS)',
    regex: /new\s+RegExp\s*\(\s*(?:req\.|request\.|ctx\.|body|query|params|input|user)/g,
    severity: 'high',
    cwe: 'CWE-1333',
    owasp: 'A03:2021',
    description: 'User-controlled regex can cause catastrophic backtracking (ReDoS). Validate or use RE2.',
    fix: 'Use the re2 package for user-supplied patterns, or validate regex complexity',
  },
  {
    rule: 'REDOS_NESTED_QUANTIFIER',
    // Slow only when one repeat can be split in many ways: `(a+)+`. A fixed
    // separator, as in `(-[a-z]+)*`, leaves one way to match.
    title: 'ReDoS: Nested Quantifiers in Regex',
    regex: /\/[^/\n]*\((?:\?:)?(?:\[(?:\\.|[^\]\\])+\]|\\[a-zA-Z.]|[\w.])[+*](?:(?:\[(?:\\.|[^\]\\])+\]|\\[a-zA-Z.]|[\w.])[*?])*\)[+*][^/\n]*\//g,
    severity: 'high',
    cwe: 'CWE-1333',
    owasp: 'A03:2021',
    description: 'Regex with nested quantifiers like (a+)+ or (\\w+)* causes catastrophic backtracking.',
    fix: 'Rewrite to avoid nested repetition or use a non-backtracking engine (re2 package).',
  },
  {
    rule: 'REDOS_DOT_STAR_LOOKAHEAD',
    title: 'ReDoS: .* with Lookahead',
    regex: /\/[^/]*\.\*[^/]*\(\?[!=][^/]*\//g,
    severity: 'medium',
    cwe: 'CWE-1333',
    owasp: 'A03:2021',
    description: 'Regex with .* followed by lookahead can cause catastrophic backtracking on non-matching input.',
    fix: 'Replace .* with a bounded class like [^\\n]{0,N} or use a non-backtracking engine (re2).',
  },

  // ── Command Injection with Secrets ────────────────────────────────────────
  {
    rule: 'CMD_INJECTION_SECRET_INTERPOLATION',
    title: 'Command Injection: Secret in Shell Command',
    regex: /\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{[^}]*(?:secret|password|token|apiKey|api_key|credential)[^}]*\}/gi,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'Secret or credential interpolated into shell command. Both a command injection and credential exposure risk.',
    fix: 'Use execFileSync(cmd, [args]) with argument arrays. Never interpolate secrets into shell strings.',
  },

  // ── Python-specific Injection ─────────────────────────────────────────────
  {
    rule: 'PYTHON_SQL_FSTRING',
    title: 'SQL Injection via Python f-string',
    argument: 'match',
    // Interpolation *with* bound parameters is the standard safe idiom for a
    // variable-length IN clause:
    //
    //   conn.execute(f"DELETE FROM messages WHERE id IN ({ph})", ids)
    //
    // where `ph` is "?,?,?" and the values ride in `ids`. Requiring that no
    // parameter argument follows the string keeps the real shape —
    // `execute(f"... WHERE name = {name}")` — and drops the idiom, which was
    // most of the 77 criticals on hermes-agent.
    // Same problem as the template-literal rule: `f"Select a model ({n}
    // available)"` is English, not SQL. Require clause structure as well as
    // interpolation.
    // Either quote may appear inside the other: "... WHERE name = '{name}'".
    regex: /\bf(?:"(?=[^"\n]*\b(?:SELECT\b[^"\n]*\bFROM\b|INSERT\s+INTO\b|UPDATE\b[^"\n]*\bSET\b|DELETE\s+FROM\b))[^"\n]*\{[^"\n]*"|'(?=[^'\n]*\b(?:SELECT\b[^'\n]*\bFROM\b|INSERT\s+INTO\b|UPDATE\b[^'\n]*\bSET\b|DELETE\s+FROM\b))[^'\n]*\{[^'\n]*')(?!\s*,)/gi,
    // A table or column name chosen by the code is how SQL is assembled when
    // the values are bound. Report an interpolation that stands where a value
    // or a condition goes, unless it is a constant or a row of placeholders.
    isCodeMatch: ({ match, line }) => {
      // Lower-case SQL counts at the start of a string. Elsewhere "update" and
      // "select" are English.
      if (!/\b(?:SELECT|INSERT|UPDATE|DELETE)\b/.test(match[0]) && !/^f["']\s*(?:select|insert|update|delete)\b/i.test(match[0])) return false;
      if (/\brequest\.(?:args|form|json|GET|POST|values|query_params)\b/.test(line)) return true;
      const values = [...match[0].matchAll(/\{([^{}]*)\}/g)];
      const value = values.some((m) => {
        const before = match[0].slice(0, m.index);
        if (!/(?:[=<>'"%]|\b(?:LIKE|LIMIT|OFFSET|BETWEEN|WHERE|AND|OR|BY)|\b(?:IN|VALUES)\s*\([^)]*)\s*$/i.test(before)) return false;
        return !/^\s*(?:[\w.]*\b)?(?:_*[A-Z][A-Z0-9_]*|\w*(?:placeholders?|table(?:_?name)?|columns?|cols?|fields?|schema|qmarks|marks))\s*$/.test(m[1])
          && !/^\s*(?:ph|["'],?\s*["']\.join\(\s*["']\?["'])/.test(m[1]);
      });
      // A table or column name is still an injection when the request picks it.
      // Keep the match for the tracer, which drops it unless that is so.
      if (!value) match.needsTrace = true;
      return value || values.length > 0;
    },
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    description: 'Python f-string used in SQL query enables SQL injection. Use parameterized queries.',
    fix: 'Use cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
  },
  {
    rule: 'PYTHON_SUBPROCESS_SHELL',
    title: 'Command Injection via subprocess shell=True',
    regex: /subprocess\.(?:run|call|check_call|check_output|Popen)\s*\([^)]*shell\s*=\s*True|^\s*[\w.]+\s*,\s*shell\s*=\s*True/g,
    severity: 'high',
    cwe: 'CWE-78',
    owasp: 'A03:2021',
    description: 'subprocess with shell=True enables command injection when using user input.',
    fix: 'Use subprocess.run([cmd, arg1, arg2], shell=False)',
  },

  // ── Prototype Pollution ────────────────────────────────────────────────────
  {
    rule: 'PROTOTYPE_POLLUTION',
    title: 'Prototype Pollution',
    // Prototype pollution is a JavaScript concept, so the rule says so. The
    // first version of this extension matched `d[ctx.session_key] = ...` in
    // Python, where dictionaries have no prototype and the finding is
    // meaningless. That is the same mistake language scoping exists to
    // prevent, caught by the corpus.
    langs: ['js'],
    // Two shapes were missing. A merge source arriving through a wrapper call,
    // `Object.assign(target, JSON.parse(req.body.raw))`, and computed key
    // assignment, `obj[req.body.key] = value`, which is the __proto__
    // injection path and involves no merge helper at all.
    //
    // `ctx.` and a bare `data` are deliberately not accepted: both matched
    // ordinary application state rather than request input.
    regex: /(?:Object\.assign|_\.merge|_\.extend|_\.defaultsDeep|lodash\.merge)\s*\(\s*(?:\{\}|[a-zA-Z]+)\s*,\s*[^)\n]{0,80}?(?:req\.|request\.|\bbody\b|\bquery\b|\bparams\b)|\[\s*(?:req|request)\.[\w.[\]'"]+\s*\]\s*=(?!=)/g,
    severity: 'high',
    cwe: 'CWE-1321',
    owasp: 'A03:2021',
    description: 'Merging user input into objects can pollute Object.prototype. Validate input keys.',
    fix: 'Validate keys against an allowlist, or use Object.create(null) as target',
  },

  // ── XXE ────────────────────────────────────────────────────────────────────
  {
    rule: 'XXE_PARSER',
    // The browser's DOMParser never loads external entities.
    title: 'XML External Entity (XXE) Injection',
    regex: /(?:xml2js|libxmljs|parseString|parseXML)\s*(?:\.\w+\s*)?\(/g,
    severity: 'high',
    cwe: 'CWE-611',
    owasp: 'A05:2017',
    confidence: 'medium',
    description: 'XML parsers with default settings may be vulnerable to XXE. Disable external entity processing.',
    fix: 'Disable DTDs and external entities in parser configuration',
  },

  // ── Insecure Deserialization ────────────────────────────────────────────────
  {
    rule: 'UNSAFE_DESERIALIZE_PICKLE',
    title: 'Unsafe Deserialization: pickle',
    regex: /\bpickle\.loads?\s*\(/g,
    // What this file itself packed a moment ago is not somebody else's data.
    isCodeMatch: ({ source, line, match }) => {
      const name = /^\s*([A-Za-z_]\w*)\s*\)/.exec(line.slice(match.index + match[0].length))?.[1];
      if (!name) return true;
      const set = [...source.matchAll(new RegExp(`(?:^|[\\s,(])${name}\\s*(?::[^=\\n]{1,60})?=(?!=)\\s*([^\\n]*)|\\bas\\s+${name}\\b|\\bdef\\s[^\\n]*\\b${name}\\b|\\bfor\\s[^\\n]*\\b${name}\\b`, 'gm'))];
      return !set.length || !set.every((m) => /^pickle\.dumps\s*\(/.test(m[1] ?? ''));
    },
    severity: 'critical',
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    description: 'pickle.loads() on untrusted data enables arbitrary code execution.',
    fix: 'Use JSON, msgpack, or protobuf for untrusted data serialization',
  },
  {
    rule: 'UNSAFE_DESERIALIZE_YAML',
    langs: ['python'],   // js-yaml's `load` builds plain data
    title: 'Unsafe Deserialization: yaml.load()',
    regex: /\byaml\.load\s*\((?!\s*\)|[^\n]*\b(?:C?SafeLoader|BaseLoader)\b)/g,
    skipComments: true,
    // ruamel's `YAML(typ="safe")` and its default loader build plain data. The
    // name `yaml` then holds a loader object, not the PyYAML module.
    isCodeMatch: ({ source, line, match }) => /^\s*(?:import\s+yaml\b|from\s+yaml\b|import\s+[\w, ]+,\s*yaml\b)/m.test(source)
      && !/``|^\s*["']/.test(line.slice(0, match.index)),
    severity: 'critical',   // when a request reaches it, high otherwise
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    description: 'yaml.load() without SafeLoader can execute arbitrary Python code.',
    fix: 'Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader)',
  },
  {
    rule: 'UNSAFE_DESERIALIZE_UNSERIALIZE',
    title: 'Unsafe Deserialization: PHP unserialize()',
    regex: /\bunserialize\s*\(\s*(?:(?:base64_decode|urldecode|rawurldecode|stripslashes|gzuncompress|gzinflate|hex2bin|trim)\s*\(\s*){0,3}\$(?![^\n]*allowed_classes['"]\s*=>\s*false)/g,
    severity: 'critical',
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    description: 'PHP unserialize() with user input enables object injection attacks.',
    fix: 'Use json_decode() instead, or validate input with allowed_classes option',
  },

  {
    rule: 'UNSAFE_DESERIALIZE_NODE',
    title: 'Unsafe Deserialization: request value turned into objects that can hold code',
    // node-serialize and its relatives rebuild functions from the text they are given.
    regex: /\b(?:unserialize|deserialize)\s*\([^\n)]{0,80}?\b(?:req|request|ctx)\s*\.\s*(?:body|query|params|files?|cookies|headers|get)\b/g,
    langs: ['js'],
    isCodeMatch: ({ source }) => /["'](?:node-serialize|serialize-to-js|funcster|cryo|serialize-javascript)["']/.test(source),
    severity: 'critical',
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    description: 'This library rebuilds functions from the text it is given, so whoever sends the request can run code on the server.',
    fix: 'Use JSON.parse(), and check the shape of what comes out.',
  },

  {
    rule: 'UNSAFE_DESERIALIZE_NODE',
    title: 'Unsafe Deserialization: request value turned into objects that can hold code',
    // The same, with the value read on an earlier line.
    regex: /\b(?:unserialize|deserialize)\s*\((?=\s*[A-Za-z_$][\w$.]*\s*[,)])(?!\s*(?:req|request|ctx)\s*\.)/g,
    langs: ['js'],
    isCodeMatch: ({ source }) => /["'](?:node-serialize|serialize-to-js|funcster|cryo)["']/.test(source),
    argument: 'first',
    needsTrace: true,
    skipComments: true,
    severity: 'critical',
    cwe: 'CWE-502',
    owasp: 'A08:2021',
    description: 'This library rebuilds functions from the text it is given, so whoever sends the request can run code on the server.',
    fix: 'Use JSON.parse(), and check the shape of what comes out.',
  },

  // ── Vibe Code Detection (AI-generated code with security gaps) ──────────
  // VIBE_TODO_AUTH and VIBE_TODO_VALIDATION used to be duplicated here. Both
  // are owned by vibe-coding-agent.js, which holds the VIBE_ prefix. Emitting
  // them from two agents gave one comment two findings under one rule ID, and
  // VIBE_TODO_VALIDATION arrived at two different severities depending on
  // which agent produced it, which makes the ID useless for suppression.
      {
    rule: 'VIBE_PLACEHOLDER_SECRET',
    title: 'Vibe Code: Placeholder Secret Left in Code',
    regex: /(?:api[_-]?key|secret|password|token)\s*[:=]\s*['"](?:your[_-]?(?:api[_-]?)?key[_-]?here|sk[_-]xxx|changeme|password123|test123|replace[_-]?me|insert[_-]?here|placeholder|example|CHANGE_ME|YOUR_SECRET)['"]/gi,
    severity: 'high',
    cwe: 'CWE-798',
    owasp: 'A07:2021',
    description: 'Placeholder secret left in code. AI-generated code often includes example credentials that developers forget to replace.',
    fix: 'Replace with environment variable: process.env.API_KEY. Never commit placeholder secrets.',
  },
  {
    rule: 'VIBE_CRUD_NO_AUTH',
    title: 'Vibe Code: CRUD Endpoints Without Auth Middleware',
    regex: /(?:router|app)\.(?:post|put|patch|delete)\s*\(\s*['"]\/(?:api\/)?(?:users?|posts?|items?|products?|orders?|comments?|messages?)(?:\/:[^'"]*)?['"]\s*,\s*(?:async\s+)?\(\s*(?:req|request)/g,
    severity: 'high',
    cwe: 'CWE-862',
    owasp: 'A01:2021',
    confidence: 'medium',
    description: 'Mutation endpoint (POST/PUT/PATCH/DELETE) with no visible auth middleware. Common in AI-generated CRUD boilerplate.',
    fix: 'Add authentication middleware before the route handler: router.post("/api/users", authMiddleware, handler)',
  },
];

// =============================================================================
// INJECTION TESTER AGENT
// =============================================================================

export class InjectionTester extends BaseAgent {
  constructor() {
    super('InjectionTester', 'Detect injection vulnerabilities across all classes', 'injection');
  }

  async analyze(context) {
    const { rootPath, files } = context;
    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.mjs', '.cjs',
              '.py', '.rb', '.php', '.go', '.java'].includes(ext);
    });

    let findings = [];

    for (const file of codeFiles) {
      const fileFindings = this.scanFileWithPatterns(file, PATTERNS);
      findings = findings.concat(fileFindings);
    }

    return findings;
  }
}

export default InjectionTester;
