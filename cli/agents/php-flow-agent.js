/**
 * PhpFlowAgent
 * ============
 *
 * Follows a request value through one PHP file to a call that acts on it.
 *
 * PHP hands request data to a script through a few named arrays, so the start
 * of the path is always written down. From there this follows assignments, in
 * order, until the value is escaped, cast, or used. It does not follow values
 * between files or through functions, and it reports nothing it did not trace.
 */

import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';

const REQUEST = /\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\$_SERVER\s*\[\s*['"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)['"]/;
const ASSIGN = /^\s*(\$\w+)(?:\[[^\]]*\])?\s*(\.?)=(?!=)\s*(.*)$/;
/** Calls that return a number, a hash or yes/no, whatever they are given. */
const HARMLESS_CALL = /\b(?:intval|floatval|boolval|is_\w+|ctype_\w+|md5|sha1|hash|password_hash|count|strlen|isset|empty|in_array|array_key_exists)\s*\(/i;
const HARMLESS_FILTER = /\b(?:filter_var|filter_input)\s*\([^()]*FILTER_VALIDATE_(?:INT|FLOAT|BOOL(?:EAN)?)\b|\barray_map\s*\(\s*["'](?:intval|floatval)["']/i;

const SINKS = [
  {
    rule: 'PHP_SQL_INJECTION', title: 'SQL Injection: Request Value in Query', severity: 'critical', cwe: 'CWE-89', owasp: 'A03:2021',
    // The string itself is the evidence, whichever driver runs it.
    re: /["']\s*(?:SELECT\b.{0,2000}?\bFROM\b|INSERT\s+INTO\b|UPDATE\b.{0,500}?\bSET\b|DELETE\s+FROM\b)/i,
    safe: /\b(?:mysqli_real_escape_string|real_escape_string|pg_escape_\w+|->quote)\s*\(/,
    what: 'is written into an SQL query', fix: 'Use a prepared statement and bind the value.',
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
    re: /(?<![\w>:$])(?:echo|print)\b|<\?=/,
    safe: /\b(?:htmlspecialchars|htmlentities|strip_tags|urlencode|rawurlencode|json_encode)\s*\(/,
    what: 'is printed into the page', fix: 'Escape it with htmlspecialchars($value, ENT_QUOTES).',
  },
];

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
    if (!source || !REQUEST.test(source)) return [];
    const lines = source.split(/\r?\n/);
    const tainted = new Map();   // variable -> { line, cleaned: Set of rules }
    const findings = [];

    lines.forEach((raw, i) => {
      const line = raw.replace(/(?:^|\s)(?:\/\/|#).*$/, '');
      if (/^\s*(?:\*|\/\*)/.test(line)) return;
      if (/^\s*(?:(?:public|private|protected|static)\s+)*function\b/.test(line)) tainted.clear();
      // Two statements on one line are two steps, not one.
      for (const statement of statements(line)) this._step(statement, { file, raw, i, lines, tainted, findings });
    });
    return findings;
  }

  _step(statement, { file, raw, i, lines, tainted, findings }) {
    // `if (is_numeric($id))` and an allow list settle what the value can be.
    const guard = /\bif\s*\(.*\b(?:is_numeric|is_int|ctype_\w+|in_array|filter_var|array_key_exists)\s*\(/.test(statement);
    if (guard) for (const name of [...tainted.keys()]) if (names(statement, name)) tainted.delete(name);

    const line = carried(statement);
    const origin = this._origin(line, i + 1, tainted);
    if (origin) {
      for (const sink of SINKS) {
        if (!sink.re.test(line) || sink.safe.test(line) || origin.cleaned.has(sink.rule)) continue;
        // The request value has to come after the call, not decide whether it runs.
        const rest = line.slice(line.search(sink.re));
        // For SQL that means inside the string, or joined to it. A value in
        // the argument list after it is bound, which is the safe way.
        const after = sink.rule === 'PHP_SQL_INJECTION' ? (SQL_STRING.exec(rest)?.[0] ?? rest) : rest;
        if (!REQUEST.test(after) && ![...tainted.keys()].some((name) => names(after, name))) continue;
        const finding = createFinding({
          file, line: i + 1, severity: sink.severity, category: this.category, rule: sink.rule, title: sink.title,
          description: `A request value read on line ${origin.line} ${sink.what} on line ${i + 1}, with no escaping in between.`,
          matched: statement.trim().slice(0, 160), confidence: 'high', cwe: sink.cwe, owasp: sink.owasp, fix: sink.fix,
        });
        finding.codeContext = lines.slice(Math.max(0, i - 3), i + 4).map((text, k) => {
          const n = Math.max(0, i - 3) + k + 1;
          return { line: n, text, highlight: n === i + 1 };
        });
        if (!this.isSuppressed(raw, sink.severity)) findings.push(finding);
      }
    }

    const assigned = ASSIGN.exec(line);
    if (!assigned) return;
    const [, name, append, value] = assigned;
    if (name.startsWith('$_')) return;   // writing to $_SERVER is the script's own doing
    const from = this._origin(value, i + 1, tainted);
    if (from) {
      const cleaned = new Set(from.cleaned);
      for (const sink of SINKS) if (sink.safe.test(value)) cleaned.add(sink.rule);
      tainted.set(name, { line: from.line, cleaned });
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
  let text = statement;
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
