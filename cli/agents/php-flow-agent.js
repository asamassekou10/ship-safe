/**
 * PhpFlowAgent
 * ============
 *
 * Follows a request value through one PHP file to a call that acts on it.
 *
 * PHP hands request data to a script through a few named arrays, so the start
 * of the path is always written down. From there this follows assignments, in
 * order, until the value is escaped, cast, or used, also into functions in the
 * same file. It does not follow values between files, and it reports nothing it
 * did not trace. Laravel and Symfony hand out the same data through an object,
 * so `$request->input('q')` is read as `$_REQUEST['q']`.
 */

import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';
import { closing, patternSettles, readIf, splitAt } from '../utils/value-guards.js';

// PHP itself picks the temporary name and the size of an upload.
const REQUEST = /\$_(?:GET|POST|REQUEST|COOKIE)\b|\$_FILES\b(?!\s*\[[^\]]*\]\s*\[\s*['"](?:tmp_name|size|error)['"])|\$_SERVER\s*\[\s*['"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)['"]/;
const ASSIGN = /^\s*(\$\w+)(?:\[[^\]]*\])?\s*(\.?)=(?!=)\s*(.*)$/;
/** Calls that return a number, a hash or yes/no, whatever they are given. */
const HARMLESS_CALL = /\b(?:intval|floatval|boolval|is_\w+|ctype_\w+|md5|sha1|hash|password_hash|count|strlen|isset|empty|in_array|array_key_exists)\s*\(/i;
const HARMLESS_FILTER = /\b(?:filter_var|filter_input)\s*\([^()]*FILTER_VALIDATE_(?:INT|FLOAT|BOOL(?:EAN)?)\b|\barray_map\s*\(\s*["'](?:intval|floatval)["']/i;

/** Request data by the names Laravel and Symfony give it. Methods that return a number or yes/no are not here. */
const REQUEST_OBJECT = String.raw`(?:\$request|\$this->request|(?<![\w$>:])request\(\s*\)|(?<![\w$>])(?:Request|Input|\\?Illuminate\\Support\\Facades\\Request)::)`;
const READS = String.raw`(?:input|get|query|post|all|string|str|header|cookie|json|route|only|except|getContent|url|fullUrl|path|collect)`;
const FRAMEWORK_KEY = new RegExp(String.raw`${REQUEST_OBJECT}(?:->)?(?:(?:query|request|cookies|headers|attributes)->)?${READS}\(\s*['"]([\w.-]+)['"]\s*(?:,\s*(?:[^()]|\([^()]*\))*)?\)|(?<![\w$>:])request\(\s*['"]([\w.-]+)['"]\s*(?:,\s*[^()]*)?\)|\$request\[\s*['"]([\w.-]+)['"]\s*\]|\$request->(?!query\b|request\b|headers\b|cookies\b|files\b|attributes\b|server\b)([a-z_]\w*)\b(?!\s*\(|->)`, 'g');
const FRAMEWORK_ALL = new RegExp(String.raw`${REQUEST_OBJECT}(?:->)?(?:(?:query|request)->)?(?:input|query|post|all|getContent|json|fullUrl|url|path)\(\s*\)`, 'g');
const UPLOAD_NAME = /->getClientOriginalName\(\s*\)/;
/** Validation rules that leave nothing to break out with. */
const SETTLING_RULE = /(?:^|\|)\s*(?:in:|integer\b|int\b|numeric\b|boolean\b|uuid\b|ulid\b|alpha_num\b|alpha_dash\b|alpha\b|digits(?:_between)?:|date\b)|\bRule::(?:in|enum)\s*\(/;

/** Whether a function's `$request` has a type that is not a web request. */
function isOtherObject(lines, i) {
  const signature = lines.slice(i, i + 15).join(' ').split(/[{;]/)[0];
  const type = /(\??[\w\\|]+)\s+&?\$request\b/.exec(signature)?.[1]?.replace(/^\?|\|?null\|?/gi, '');
  if (!type || /^(?:mixed|object|array|public|private|protected|readonly)$/i.test(type)) return false;
  const name = type.split('\\').pop();
  if (/^(?:Request|ServerRequest|ServerRequestInterface|RequestInterface|FormRequest)$/.test(name)) return false;
  const imported = lines.map((l) => new RegExp(`^\\s*use\\s+([\\w\\\\]+\\\\)?(?:${name}|\\w+\\s+as\\s+${name})\\s*;`).exec(l)?.[1]).find(Boolean) ?? (type.includes('\\') ? type : '');
  const namespace = imported || (lines.map((l) => /^\s*namespace\s+([\w\\]+)/.exec(l)?.[1]).find(Boolean) ?? '');
  return !/\bHttp\b|\bHttpFoundation\b|\bRequests?\b|\bControllers?\b|\bApi\b/.test(namespace);
}

/** The lines with framework reads written as `$_REQUEST['key']`, or null when there are none. */
function withoutFramework(lines) {
  if (!lines.some((l) => /\$request\b|(?<![\w$>:])request\(|(?<![\w$>])(?:Request|Input)::/.test(l))
    || !lines.some((l) => /\bIlluminate\\|\bSymfony\\|\bRequest\s+\$request\b|(?<![\w$>:])request\(|\bRoute::/.test(l))) return null;
  let settled = new Set();
  let other = false;
  return lines.map((line, i) => {
    if (/^\s*(?:(?:public|private|protected|static|final|abstract|readonly)\s+)*function\b/.test(line)) {
      settled = new Set();
      other = isOtherObject(lines, i);
    }
    // The project's own `SignRequest $request` is not what a browser sent.
    const own = other ? line.replace(/\$request\b/g, '$own_') : line;
    let out = own.replace(FRAMEWORK_KEY, (all, a, b, c, d) => (settled.has(a ?? b ?? c ?? d) ? '0' : `$_REQUEST['${a ?? b ?? c ?? d}']`))
      .replace(FRAMEWORK_ALL, '$_REQUEST');
    if (UPLOAD_NAME.test(out)) out = out.replace(/(?:\$_REQUEST(?:\[[^\]]*\])?|\$request->file\([^()]*\)|\$\w+)->getClientOriginalName\(\s*\)/g, "$_FILES['f']['name']");
    // `$request->validate(['sort' => 'in:name,date'])` stops the request when it does not match.
    if (/->validate(?:WithBag)?\s*\(|\bValidator::make\s*\(/.test(line)) {
      const block = lines.slice(i, i + 30).join('\n').split(/\)\s*;/)[0];
      for (const [, key, rule] of block.matchAll(/['"]([\w.]+)['"]\s*=>\s*(\[[^\]]*\]|'[^']*'|"[^"]*")/g)) {
        if (SETTLING_RULE.test(rule.replace(/^['"]|['"]$/g, '')) || /['"](?:in:|integer|numeric|boolean|uuid|alpha)/.test(rule)) settled.add(key);
      }
    }
    return out;
  });
}

const SINKS = [
  {
    rule: 'PHP_SQL_INJECTION', title: 'SQL Injection: Request Value in Query', severity: 'critical', cwe: 'CWE-89', owasp: 'A03:2021',
    // The string itself is the evidence, whichever driver runs it.
    re: /["']\s*(?:SELECT\b.{0,2000}?\bFROM\b|INSERT\s+INTO\b|UPDATE\b.{0,500}?\bSET\b|DELETE\s+FROM\b)/i,
    safe: /\b(?:mysqli_real_escape_string|real_escape_string|pg_escape_\w+|->quote)\s*\(/,
    what: 'is written into an SQL query', fix: 'Use a prepared statement and bind the value.',
  },
  {
    rule: 'PHP_SQL_INJECTION', title: 'SQL Injection: Request Value in Query', severity: 'critical', cwe: 'CWE-89', owasp: 'A03:2021',
    // The query text was built on earlier lines. A value beside it is bound.
    re: /\b(?:mysqli_query|mysqli_multi_query|mysqli_prepare|pg_query)\s*\(\s*\$\w+\s*,|\b(?:mysql_query|sqlite_query|pg_query)\s*\((?=\s*\$\w+\s*\))|->(?:query|multi_query|real_query|prepare|exec|execute_query|querySingle|get_results|get_row|get_var)\s*\((?=\s*\$)/,
    safe: /(?!)/, firstArgument: true,
    what: 'is written into an SQL query', fix: 'Use a prepared statement and bind the value.',
  },
  {
    rule: 'PHP_SQL_INJECTION', title: 'SQL Injection: Request Value in Query', severity: 'critical', cwe: 'CWE-89', owasp: 'A03:2021',
    // Laravel's raw calls take SQL text first, and values to bind after it.
    re: /(?:->|::)(?:(?:where|orWhere|having|orHaving|orderBy|groupBy|select|from)Raw)\s*\(|\bDB::(?:raw|select|selectOne|scalar|statement|unprepared|insert|update|delete)\s*\(/,
    safe: /(?!)/, firstArgument: true,
    what: 'is written into an SQL query', fix: 'Put ? in the text and pass the value in the second argument: whereRaw("name = ?", [$name]).',
  },
  {
    rule: 'PHP_PATH_TRAVERSAL', title: 'Path Traversal: Request Value Picks a File', severity: 'critical', cwe: 'CWE-22', owasp: 'A01:2021',
    re: /(?<![\w>:$])(?:file_get_contents|readfile|fopen|file|unlink|file_put_contents|copy|rename)\s*\((?!\s*['"](?:https?:|php:))|\bresponse\(\s*\)->(?:download|file)\s*\(/,
    safe: /\bbasename\s*\(/, firstArgument: true,
    what: 'picks which file is used', fix: 'Pass the name through basename(), or check realpath() against the folder you allow.',
  },
  {
    rule: 'PHP_SSRF', title: 'SSRF: Request Value Picks the Server', severity: 'critical', cwe: 'CWE-918', owasp: 'A10:2021',
    re: /\bcurl_init\s*\(|\bCURLOPT_URL\s*(?:,|=>)|\bHttp::(?:\w+\([^()]*\)->){0,6}(?:get|post|put|head|delete|patch)\s*\(|(?:\$\w*(?:client|guzzle|http)\w*|new\s+(?:\\?GuzzleHttp\\)?Client\([^()]*\)\)?)->(?:get|post|put|head)\s*\(/i,
    safe: /\burlencode\s*\(|\brawurlencode\s*\(/, firstArgument: true, picksHost: true,
    what: 'picks which server is called', fix: 'Allow only the hosts you expect, and refuse private and link-local addresses.',
  },
  {
    rule: 'PHP_OPEN_REDIRECT', title: 'Open Redirect: Request Value Picks the Address', severity: 'medium', cwe: 'CWE-601', owasp: 'A01:2021',
    re: /\bheader\s*\(\s*(?=['"]Location:)|(?<![\w$>:])redirect\s*\((?!\s*\))|\bredirect\(\s*\)->(?:to|away)\s*\(|\bRedirect::(?:to|away)\s*\(/i,
    safe: /(?!)/, firstArgument: true, picksHost: true,
    what: 'picks where the browser goes next', fix: 'Redirect only to paths on this site, or to a fixed list of addresses.',
  },
  {
    rule: 'PHP_UPLOAD_NAME', title: 'File Upload: Saved Under the Name the Sender Chose', severity: 'high', cwe: 'CWE-434', owasp: 'A04:2021',
    re: /\bmove_uploaded_file\s*\([^,]*,/,
    safe: /(?!)/,
    what: 'names the saved file', fix: 'Make your own name with bin2hex(random_bytes(16)) and allow only the file types you expect. A name ending in .php is run by the server.',
  },
  {
    rule: 'PHP_COMMAND_INJECTION', title: 'Command Injection: Request Value in Shell Command', severity: 'critical', cwe: 'CWE-78', owasp: 'A03:2021',
    re: /(?<![\w>:$])(?:shell_exec|exec|system|passthru|popen|proc_open)\s*\(/,
    safe: /\bescapeshell(?:arg|cmd)\s*\(/,
    what: 'reaches a shell command', fix: 'Avoid the shell. If it is needed, pass each value through escapeshellarg().',
  },
  {
    rule: 'PHP_FILE_INCLUSION', title: 'File Inclusion: Request Value in include', severity: 'critical', cwe: 'CWE-98', owasp: 'A03:2021',
    re: /(?<![\w>:$])(?:include|require)(?:_once)?\b/,
    safe: /\bbasename\s*\(/,
    what: 'chooses which file is run', fix: 'Map the request value to a fixed list of files.',
  },
  {
    rule: 'PHP_CODE_EXECUTION', title: 'Code Execution: Request Value in eval or unserialize', severity: 'critical', cwe: 'CWE-94', owasp: 'A03:2021',
    re: /(?<![\w>:$])(?:eval|assert|unserialize)\s*\(/,
    safe: /allowed_classes['"]\s*=>\s*false/,
    what: 'is run as code or turned into objects', fix: 'Use json_decode() for data, and never evaluate request values.',
  },
  {
    rule: 'PHP_REFLECTED_XSS', title: 'XSS: Request Value Printed Without Escaping', severity: 'high', cwe: 'CWE-79', owasp: 'A03:2021',
    re: /(?<![\w>:$])(?:echo|print)\b|<\?=|\{!!|(?<![\w>:$])(?:return|response\s*\()\s*(?=['"][^'"]*<[a-z!])/i,
    safe: /\b(?:e|htmlspecialchars|htmlentities|strip_tags|urlencode|rawurlencode|json_encode)\s*\(/,
    what: 'is printed into the page', fix: 'Escape it with htmlspecialchars($value, ENT_QUOTES).',
  },
];

/** The text up to the parenthesis that ends the call it starts in. */
function untilClosed(text) {
  const end = closing(`(${text}`, 0);
  return end === -1 ? text : text.slice(0, end - 1);
}

/** A quoted string and whatever is concatenated to it. */
const SQL_STRING = /^(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')(?:\s*\.\s*[^;,]*)?/;

const names = (text, name) => new RegExp(`${name.replace('$', '\\$')}(?!\\w)`).test(text);

export class PhpFlowAgent extends BaseAgent {
  constructor() {
    super('PhpFlowAgent', 'Follow PHP request values into queries, commands and includes', 'injection');
  }

  async analyze({ rootPath, files }) {
    const list = files || await this.discoverFiles(rootPath);
    return list.filter((f) => ['.php', '.phtml'].includes(path.extname(f).toLowerCase())).flatMap((f) => this._scan(f));
  }

  _scan(file) {
    const source = this.readFile(file);
    if (!source) return [];
    const written = source.split(/\r?\n/);
    const lines = withoutFramework(written) ?? written;
    this._written = written;
    if (!lines.some((l) => REQUEST.test(l))) return [];
    // The first pass learns which functions are handed a request value.
    const handed = new Map();
    const functions = new Map();
    lines.forEach((line, i) => {
      const made = FUNCTION.exec(line);
      if (made) functions.set(made[1], [...lines.slice(i, i + 15).join(' ').slice(line.indexOf('(')).split(/\)/)[0].matchAll(/\$\w+/g)].map((m) => m[0]));
    });
    if (functions.size) this._pass(file, lines, functions, handed, new Map());
    return this._pass(file, lines, functions, new Map(), handed);
  }

  /** `calls` is filled with what is passed on, `given` is what was. */
  _pass(file, lines, functions, calls, given) {
    const tainted = new Map();   // variable -> { line, cleaned: Set of rules }
    const findings = [];
    const checks = checksIn(lines);
    const paths = pathChecks(lines);
    let inside = null;

    lines.forEach((raw, i) => {
      const line = raw.replace(/(?:^|\s)(?:\/\/|#).*$/, '');
      if (/^\s*(?:\*|\/\*)/.test(line)) return;
      const named = FUNCTION.exec(line)?.[1];
      if (/^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\b/.test(line)) {
        tainted.clear();
        // `function no() { exit; }` is over on its own line.
        inside = /\{.*\}\s*$/.test(line) ? null : { indent: /^\s*/.exec(line)[0].length };
        for (const [k, origin] of given.get(named) ?? []) if (functions.get(named)[k]) tainted.set(functions.get(named)[k], { line: origin.line, cleaned: new Set(origin.cleaned) });
      } else if (inside && /^\s*\}/.test(line) && /^\s*/.exec(line)[0].length <= inside.indent) {
        tainted.clear();   // its names end with it
        inside = null;
      }
      // `if (!in_array($page, $pages)) exit;` settles what `$page` can be from there on.
      for (const check of checks) {
        if (check.from !== i || !check.to) continue;
        if (tainted.has(check.value)) { check.kept = tainted.get(check.value); tainted.delete(check.value); }
      }
      for (const check of checks) {
        if (check.to === i && check.kept && check.ends && !tainted.has(check.value)) { tainted.set(check.value, check.kept); check.kept = null; }
      }
      // `..` and a leading slash are refused: the file stays in its folder.
      for (const check of paths) if (check.to === i && tainted.has(check.value)) tainted.get(check.value).cleaned.add('PHP_PATH_TRAVERSAL');
      // Two statements on one line are two steps, not one.
      for (const statement of statements(line)) this._step(statement, { file, raw, i, lines, tainted, findings, checks, functions, calls });
    });
    return findings;
  }

  _step(statement, { file, raw, i, lines, tainted, findings, checks, functions, calls }) {
    let line = carried(settledChoice(withoutPlainText(statement)));
    // `$pages[$_GET['page'] ?? '']` is one of the values written in that list.
    line = line.replace(/(\$(?!_)\w+)\[\s*\$\w+(?:\[\s*(?:'[^']*'|"[^"]*")\s*\])?\s*(?:\?\?\s*(?:'[^']*'|"[^"$]*"|\d+|null)\s*)?\]/g, (all, list) => (fixedList(list, lines) ? '0' : all));
    // `$file = $_FILES['f']; $file['tmp_name']`: PHP picks that name, not the sender.
    if (lines.some((l) => l.includes('$_FILES'))) line = line.replace(/\$(?!_)\w+\[\s*['"](?:tmp_name|size|error)['"]\s*\]/g, '0');
    for (const check of checks) if (/^\$_|\[/.test(check.value) && i >= check.from && i < check.to) line = line.replaceAll(check.value, '0');
    const origin = this._origin(line, i + 1, tainted);
    const reported = new Set();
    if (origin) {
      for (const [, name] of line.matchAll(/(?<!function\s)(?<![\w$])([A-Za-z_]\w*)\s*\(/g)) {
        if (!functions.has(name) || FUNCTION.test(line)) continue;
        const open = line.search(new RegExp(`(?<![\\w$])${name}\\s*\\(`));
        const start = line.indexOf('(', open);
        const end = closing(line, start);
        splitAt(line.slice(start + 1, end === -1 ? undefined : end), [',']).forEach((argument, k) => {
          const from = this._origin(argument, i + 1, tainted);
          if (!from) return;
          const cleaned = new Set(from.cleaned);
          for (const sink of SINKS) if (sink.safe.test(argument)) cleaned.add(sink.rule);
          if (!calls.has(name)) calls.set(name, new Map());
          const before = calls.get(name).get(k);
          // Cleaned only when every caller cleans it.
          calls.get(name).set(k, before ? { line: before.line, cleaned: new Set([...before.cleaned].filter((r) => cleaned.has(r))) } : { line: from.line, cleaned });
        });
      }
      for (const sink of SINKS) {
        if (reported.has(sink.rule)) continue;
        // Escaping stops a value from leaving its quotes. Without quotes there is nothing to leave.
        const bare = sink.rule === 'PHP_SQL_INJECTION' && [...tainted.keys()].some((name) => new RegExp(`(?:=|<|>|\\bLIMIT|\\bOFFSET|\\bBY|\\bIN\\s*\\()\\s*\\{?\\${name}(?!\\w)`, 'i').test(line));
        if (!sink.re.test(line) || sink.safe.test(line) || (origin.cleaned.has(sink.rule) && !bare)) continue;
        // The request value has to come after the call, not decide whether it runs.
        const rest = line.slice(line.search(sink.re));
        // For SQL that means inside the string, or joined to it. A value in
        // the argument list after it is bound, which is the safe way.
        const opened = sink.firstArgument ? sink.re.exec(rest)[0] : '';
        const after = sink.firstArgument ? splitAt(untilClosed(rest.slice(opened.length)), [','])[0] || opened
          : sink.rule === 'PHP_UPLOAD_NAME' ? rest.slice(sink.re.exec(rest)[0].length)
            : sink.rule === 'PHP_SQL_INJECTION' ? (SQL_STRING.exec(rest)?.[0] ?? rest) : rest;
        // `"https://api.example.com/" . $id`: the server is already chosen.
        if (sink.picksHost && /^\s*(['"])(?:Location:\s*)?(?:https?:\/\/[^/'"$.{]+\.[^/'"${]+[/?#:]|\/(?!\/)[^'"]?)/i.test(after)) continue;
        if (!REQUEST.test(after) && ![...tainted.keys()].some((name) => names(after, name))) continue;
        // `$scheme->column()` on an object made from the request: the text is
        // whatever that method returns, and this has not read it.
        const viaMethod = sink.rule === 'PHP_SQL_INJECTION' && !REQUEST.test(after)
          && [...tainted].every(([name, { built }]) => !names(after, name) || built || onlyAsksFor(after, name));
        const finding = createFinding({
          file, line: i + 1, severity: viaMethod ? 'high' : sink.severity, category: this.category, rule: sink.rule, title: sink.title,
          description: `A request value read on line ${origin.line} ${sink.what} on line ${i + 1}, with no escaping in between.`,
          matched: (lines[i] === this._written[i] ? statement : this._written[i]).trim().slice(0, 160), confidence: 'high', cwe: sink.cwe, owasp: sink.owasp, fix: sink.fix,
        });
        if (viaMethod) Object.assign(finding, { viaMethod, severityNote: 'High, not critical: the text comes from a method that Ship Safe did not read.' });
        finding.codeContext = this._written.slice(Math.max(0, i - 3), i + 4).map((text, k) => {
          const n = Math.max(0, i - 3) + k + 1;
          return { line: n, text, highlight: n === i + 1 };
        });
        if (!this.isSuppressed(raw, sink.severity)) findings.push(finding);
        reported.add(sink.rule);
      }
    }

    const assigned = ASSIGN.exec(line);
    if (!assigned) return;
    const [, name, append, value] = assigned;
    if (name.startsWith('$_')) return;   // writing to $_SERVER is the script's own doing
    const from = this._origin(value, i + 1, tainted);
    if (from) {
      // The query is reported where its text is built, not again where it runs.
      const cleaned = new Set([...from.cleaned, ...reported]);
      if (append && tainted.has(name)) for (const rule of cleaned) if (!tainted.get(name).cleaned.has(rule) && !reported.has(rule)) cleaned.delete(rule);
      for (const sink of SINKS) if (sink.safe.test(value)) cleaned.add(sink.rule);
      const built = !append && !REQUEST.test(value) && [...tainted].every(([other, origin]) => !names(value, other) || origin.built || onlyAsksFor(value, other));
      tainted.set(name, { line: from.line, cleaned, built });
    } else if (!append) {
      tainted.delete(name);
    }
  }

  /** Where the request value in `text` was read, or null when there is none. */
  _origin(text, line, tainted) {
    if (REQUEST.test(text)) return { line, cleaned: new Set() };
    for (const [name, origin] of tainted) if (names(text, name)) return origin;
    return null;
  }
}

/** `$scheme->column()`: only a method of the project's own on this object, not one that hands back request text. */
const onlyAsksFor = (text, name) => !names(text.replace(new RegExp(`\\${name}->(?!(?:input|get|query|post|string|str|all|only|route|header|cookie|validated|safe|json|user|find|first|value|toArray)\\b)\\w+\\(`, 'g'), ''), name);

const FUNCTION = /^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?([A-Za-z_]\w*)\s*\(/;
const VALUE = String.raw`(\$\w+(?:\[\s*(?:'[^']*'|"[^"]*"|\w+)\s*\])*)`;
const KIND = new RegExp(String.raw`^(?:is_numeric|is_int|ctype_(?:digit|alnum|alpha|xdigit))\(\s*${VALUE}\s*\)$`);
const LISTED = new RegExp(String.raw`^(?:in_array|array_key_exists)\(\s*${VALUE}\s*,[\s\S]*\)$`);
const ENTRY = new RegExp(String.raw`^isset\(\s*\$\w+\[\s*${VALUE}\s*\]\s*\)$`);
const NUMBER = new RegExp(String.raw`^filter_var\(\s*${VALUE}\s*,\s*FILTER_VALIDATE_(?:INT|FLOAT|BOOL(?:EAN)?)\b[\s\S]*\)$`);
const SHAPE = new RegExp(String.raw`^preg_match\(\s*(['"])(.)([\s\S]*)\2([a-zA-Z]*)\1\s*,\s*${VALUE}\s*\)$`);
const EXACT = new RegExp(String.raw`^${VALUE}\s*(===?|!==?)\s*(?:'[^']+'|"[^"$]+"|\d+)$`);

/** The value a condition settles, and whether it does so when true. */
function settledBy(term) {
  let text = term.trim();
  let when = true;
  for (;;) {
    if (/^!(?!=)/.test(text)) { text = text.slice(1).trim(); when = !when; continue; }
    const compared = /^([\s\S]*?\))\s*(===?|!==?)\s*(false|true|0|1)$/i.exec(text);
    if (compared) { text = compared[1]; if (/!/.test(compared[2]) !== /false|0/i.test(compared[3])) when = !when; continue; }
    if (text.startsWith('(') && closing(text, 0) === text.length - 1) { text = text.slice(1, -1).trim(); continue; }
    break;
  }
  const exact = EXACT.exec(text);
  if (exact) return { value: exact[1], when: /!/.test(exact[2]) ? !when : when };
  const shape = SHAPE.exec(text);
  if (shape) return patternSettles(shape[3], shape[4], 'PHP_SQL_COMMAND') ? { value: shape[5], when } : null;
  const plain = KIND.exec(text) ?? LISTED.exec(text) ?? ENTRY.exec(text) ?? NUMBER.exec(text);
  return plain ? { value: plain[1], when } : null;
}

/**
 * Checks in the file that settle what a value can be, with the lines they
 * cover. A check that only writes to a log covers nothing.
 */
function checksIn(lines) {
  const found = [];
  lines.forEach((line, i) => {
    if (!/\bif\s*\(/.test(line)) return;
    const check = readIf(lines, i, 'php');
    if (!check) return;
    const either = splitAt(check.condition, ['||', ' or ']);
    const both = either.length > 1 ? [] : splitAt(check.condition, ['&&', ' and ']);
    // `$x = 'name';` in the body replaces what was not allowed.
    const replaced = (value) => lines.slice(Math.min(i, check.from), check.to).some((l) => new RegExp(`(?:^|[\\s;{)])${value.replace(/[$[\]'"]/g, '\\$&')}\\s*=\\s*(?:'[^']*'|"[^"$]*"|\\d+)\\s*;`).test(l));
    let end = lines.findIndex((l, k) => k > i && /^\s*(?:(?:public|private|protected|static)\s+)*function\b/.test(l));
    if (end === -1) end = lines.length;
    for (const term of either.length > 1 ? either : both) {
      const settled = settledBy(term);
      if (!settled) continue;
      const { value, when } = settled;
      // False for every part of `A || B` once the block has left.
      // `if (!preg_match(...)) { error } else { use it }`: settled in the else.
      const other = !when && (either.length > 1 || both.length === 1) ? elseBlock(lines, check.to - 1) : null;
      if (other) found.push({ value, from: other.from, to: other.to, ends: true });
      if (!when && (either.length > 1 || both.length === 1) && (check.exits || replaced(value))) found.push({ value, from: check.to - 1, to: end });
      else if (when && both.length) found.push({ value, from: i, to: check.to, ends: true });
    }
  });
  return found;
}

/** Where a value that holds `..` or starts with a slash has been turned away. */
function pathChecks(lines) {
  // Functions that never come back: `function notFound(): never`.
  const ends = lines.flatMap((l) => /\bfunction\s+(\w+)\s*\(.*\)\s*:\s*never\b/.exec(l)?.[1] ?? []);
  const found = [];
  lines.forEach((line, i) => {
    if (!/\bif\s*\(/.test(line) || !line.includes('..')) return;
    const check = readIf(lines, i, 'php');
    if (!check || /&&|\band\b/i.test(check.condition)) return;
    if (!check.exits && !ends.some((name) => new RegExp(`(?:^|[\\s;{])${name}\\s*\\(`).test(lines.slice(check.from, check.to).join('\n')))) return;
    const parts = splitAt(check.condition, ['||', ' or ']).map((p) => p.trim());
    for (const part of parts) {
      const value = /^(?:str_contains|strpos|strstr)\(\s*(\$\w+)\s*,\s*(['"])\.\.\/?\2\s*\)(?:\s*!==\s*false)?$/.exec(part)?.[1];
      if (value && parts.some((p) => new RegExp(`^(?:str_starts_with\\(\\s*\\${value}\\s*,\\s*(['"])/\\1\\s*\\)|\\${value}\\[0\\]\\s*===?\\s*(['"])/\\2|strpos\\(\\s*\\${value}\\s*,\\s*(['"])/\\3\\s*\\)\\s*===\\s*0)$`).test(p))) found.push({ value, to: check.to });
    }
  });
  return found;
}

/** The lines of the `else { ... }` that starts where an if-block ends. */
function elseBlock(lines, end) {
  const at = /\}\s*else\s*\{/.test(lines[end] ?? '') ? end : /^\s*else\s*\{?\s*$/.test(lines[end + 1] ?? '') ? end + 1 : -1;
  if (at === -1) return null;
  let depth = 0;
  for (let k = at; k < lines.length && k < at + 200; k++) {
    let text = lines[k].replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, '""');
    if (k === at) text = text.slice(text.search(/\belse\b/));
    for (const c of text) {
      if (c === '{') depth++;
      else if (c === '}' && --depth === 0) return { from: at, to: k };
    }
  }
  return null;
}

/** `in_array($page, $pages) ? $page : 'home'`: the first answer is one of the listed values. */
function settledChoice(text) {
  const re = /(!?\s*(?:in_array|array_key_exists|isset|preg_match|filter_var|is_numeric|is_int|ctype_\w+)\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))\s*\?(?![?>:-])((?:\?\?|::|[^?:;])*):/g;
  return text.replace(re, (all, condition, answer) => {
    const settled = settledBy(condition.replace(/\s*\?\?\s*(?:'[^']*'|"[^"$]*"|null|0)/g, ''));
    return settled?.when ? all.replace(answer, answer.replaceAll(settled.value, '0')) : all;
  });
}

/**
 * The statement with `$` taken out of single-quoted text, where PHP leaves it
 * as it is: `'$number'` is seven letters. Quotes inside double quotes are part
 * of that text. A line that starts in the middle of a string is left alone.
 */
function withoutPlainText(text) {
  if (!text.includes("'") || !text.includes('$')) return text;
  if (!/^\s*(?:\$|<\?|return\b|echo\b|print\b|if\b|\}|[A-Za-z_\\]+[\w\\]*\s*(?:\(|::))/.test(text)) return text;
  let out = '';
  let quote = null;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote && c === '\\') { out += c + (text[++i] ?? ''); continue; }
    if (!quote && (c === '"' || c === "'" || c === '`')) { quote = c; start = i; } else if (quote === c) quote = null;
    out += quote === "'" && c === '$' ? '_' : c;
  }
  return quote === "'" ? out.slice(0, start) + text.slice(start) : out;
}

/** Whether `$pages` is only ever a list of values written in the code. */
function fixedList(name, lines) {
  const text = lines.join('\n');
  const given = [...text.matchAll(new RegExp(`\\${name}\\s*(?:\\[(?:[^[\\]]|\\[[^\\]]*\\])*\\]\\s*)*(?:[.?+]{0,2})=(?![=>])\\s*`, 'g'))];
  const literal = String.raw`(?:'[^']*'|"[^"$]*"|\d+)`;
  const list = new RegExp(String.raw`^(?:\[|array\()\s*(?:${literal}\s*=>\s*)?${literal}(?:\s*,\s*(?:${literal}\s*=>\s*)?${literal})*\s*,?\s*(?:\]|\))\s*;`);
  // Handed to a function by reference or filled by a loop, it can be anything.
  if (new RegExp(`\\bas\\s+(?:\\$\\w+\\s*=>\\s*)?&?\\${name}\\b|&\\s*\\${name}\\b|\\b(?:extract|parse_str|array_push|array_unshift|array_splice)\\s*\\([^;]*\\${name}\\b|\\bfunction\\b[^{]*\\${name}\\b`).test(text)) return false;
  // Any other function may take it by reference and fill it.
  for (const [, callee] of text.matchAll(new RegExp(`(?<![\\w$])([A-Za-z_]\\w*)\\s*\\([^;(){}]*\\${name}\\b(?!\\s*\\[)`, 'g'))) {
    if (!/^(?:in_array|array_key_exists|isset|empty|count|sizeof|array_keys|array_values|array_search|implode|join|json_encode|print_r|var_dump|if|foreach|while|switch|return|echo)$/i.test(callee)) return false;
  }
  return given.length > 0 && given.every((g) => list.test(text.slice(g.index + g[0].length, g.index + g[0].length + 4000)));
}

/** Split a line at `;`, `{` and `}` outside quoted text. */
function statements(line) {
  const parts = [];
  let quote = null;
  let start = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) { if (c === '\\') i++; else if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'") quote = c;
    else if (c === ';' || c === '{' || c === '}') { parts.push(line.slice(start, i)); start = i + 1; }
  }
  parts.push(line.slice(start));
  return parts.filter((p) => p.trim());
}

/**
 * A statement with the parts removed that cannot carry the caller's text: a
 * cast, a call that returns a number, a comparison, the condition of a ternary
 * and the key of an array lookup.
 *
 * `min()` and `max()` stay: PHP compares a number with text as text, and hands
 * the text back.
 */
function carried(statement) {
  let text = statement.replace(/\bmatch\s*\([^{]*$/, '0');
  for (const re of [HARMLESS_FILTER, HARMLESS_CALL]) {
    for (let hit = re.exec(text), n = 0; hit && n < 50; hit = re.exec(text), n++) {
      let depth = 0;
      let end = text.indexOf('(', hit.index);
      for (; end < text.length; end++) {
        if (text[end] === '(') depth++;
        else if (text[end] === ')' && --depth === 0) break;
      }
      text = `${text.slice(0, hit.index)}0${text.slice(end + 1)}`;
    }
  }
  const variable = String.raw`\$\w+(?:\[[^\]\[]*\])*`;
  return text
    .replace(new RegExp(String.raw`\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*${variable}`, 'gi'), '0')
    .replace(new RegExp(String.raw`${variable}\s*[!=]==?\s*(?:'[^']*'|"[^"]*"|[\w$]+)`, 'g'), '0')
    .replace(new RegExp(String.raw`${variable}\s*\?(?![?>:-])`, 'g'), '0 ?')
    .replace(/(\$(?!_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b)\w+)\[\s*\$\w+(?:\[[^\]]*\])?\s*\]/g, '$1[0]');
}
