/**
 * Does a check in the code stop a bad value before it is used?
 * =============================================================
 *
 *   if (!ALLOWED.includes(sort)) return res.status(400).end();
 *
 * After that line `sort` is one of ours. A trace that does not know this calls
 * correct code a confirmed hole. The opposite mistake is as bad: a check that
 * only logs, looks at another value, or uses a pattern without `^` and `$`
 * stops nothing.
 *
 * So each check gets one of three answers:
 *
 *   settles   only values the code chose can get past it
 *   unknown   it stops something, but what it accepts is not visible here
 *   null      not a check on this value, or one that stops nothing
 */

const EXIT_JS = /^(?:return\b|throw\b|continue\b|break\b|process\.exit\s*\(|(?:reply|res|ctx)\.throw\s*\()/;
const EXIT_PHP = /^(?:return\b|throw\b|continue\b|break\b|exit\b|die\b|abort\s*\()/i;
const EXIT_PY = /^(?:return\b|raise\b|continue\b|break\b|abort\s*\(|flask\.abort\s*\(|sys\.exit\s*\(|exit\s*\()/;
const CHECK_NAME = /valid|assert|check|ensure|verif|safe|allow|sanit|permit|guard|require|legal|clean/i;

const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const indent = (line) => (/^[ \t]*/.exec(line)?.[0] ?? '').replace(/\t/g, '    ').length;

/** Index of the bracket that closes the one at `open`, skipping quoted text. */
export function closing(text, open) {
  let depth = 0;
  let quote = null;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (quote) { if (c === '\\') i++; else if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c) && --depth === 0) return i;
  }
  return -1;
}

/** Split at an operator that stands outside brackets and quotes. */
export function splitAt(text, operators) {
  const parts = [];
  let depth = 0;
  let quote = null;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) { if (c === '\\') i++; else if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    // A regular expression may hold any of these characters.
    if (c === '/' && /[(,=!&|?:]\s*$/.test(text.slice(0, i))) {
      const end = regexEnd(text, i);
      if (end > 0) { i = end; continue; }
    }
    if ('([{'.includes(c)) { depth++; continue; }
    if (')]}'.includes(c)) { depth--; continue; }
    if (depth > 0) continue;
    const hit = operators.find((op) => text.startsWith(op, i)
      // `or` is a word of its own. Written with its spaces it already is.
      && (!/^\w/.test(op) || !/[\w$]/.test(text[i - 1] ?? ' ')) && (!/\w$/.test(op) || !/[\w$]/.test(text[i + op.length] ?? ' ')));
    if (hit) { parts.push(text.slice(start, i).trim()); i += hit.length - 1; start = i + 1; }
  }
  parts.push(text.slice(start).trim());
  return parts;
}

function regexEnd(text, from) {
  let inClass = false;
  for (let i = from + 1; i < text.length && i < from + 500; i++) {
    if (text[i] === '\\') i++;
    else if (text[i] === '[') inClass = true;
    else if (text[i] === ']') inClass = false;
    else if (text[i] === '/' && !inClass) return i;
  }
  return -1;
}

const unwrap = (text) => {
  let t = text.trim();
  while (t.startsWith('(') && closing(t, 0) === t.length - 1) t = t.slice(1, -1).trim();
  return t;
};

/** What a pattern lets through. `full` says the call itself matches the whole value. */
export function patternSettles(source, flags, rule, full = false) {
  const start = /^\^|^\\A/.test(source);
  const end = /(?:^|[^\\])\$$|\\[zZ]$/.test(source);
  // `^https://api.example.com/` fixes the host, whatever follows.
  if (/^SSRF|REDIRECT/.test(rule) && (start || full) && /^(?:\^|\\A)?https\??:(?:\\?\/){2}(?:[\w-]|\\\.|\\-)+(?:\\?\/)/.test(source)) return true;
  if (!(full || (start && end)) || /m/.test(flags)) return false;
  // `^a|b$` anchors one side each.
  if (/\|/.test(source.replace(/\\.|\[(?:\\.|[^\]])*\]|\((?:\\.|[^()])*\)/g, ''))) return false;
  const open = source.replace(/\\\\/g, '').replace(/\\\./g, 'x');
  if (/\[\^|\\[SWD]/.test(open) || /\.(?![^[]*\])/.test(open)) return false;
  if (/^(?:CMD|PYTHON_SUB|COMMAND)/.test(rule) && /[;|&`$<>](?![?)]|$)/.test(open.replace(/\(\?[:=!<]/g, '').replace(/\|(?![^[]*\])/g, '').replace(/^\^|\$$/g, ''))) return false;
  if (/SQL/.test(rule) && /['"]/.test(open)) return false;
  if (/^PATH/.test(rule) && /\\?\/(?=[^\]]*\])/.test(open)) return false;
  return true;
}

/**
 * @param {object} ctx
 * @param {string[]} ctx.lines
 * @param {'js'|'py'} ctx.lang
 * @param {string} ctx.rule
 * @param {(name: string) => ({lines: string[], at: number, params: string[], lang: string} | null)} ctx.lookup
 *        finds a function of the project by name
 */
function judgeCondition(condition, subject, ctx, at, depth = 0) {
  return { exits: judge(condition, false), enters: judge(condition, true) };

  /** Whether the value is settled when the condition turned out `wanted`. */
  function judge(text, wanted) {
    const whole = unwrap(text);
    const any = splitAt(whole, ['||', ' or ', '\nor ']);
    const all = any.length > 1 ? [whole] : splitAt(whole, ['&&', ' and ', '\nand ']);
    const parts = any.length > 1 ? any : all;
    if (parts.length === 1) return term(whole, wanted);
    const verdicts = parts.map((p) => judge(p, wanted));
    // Known to hold for each part: `A && B` true, or `A || B` false.
    const everyHolds = (any.length > 1) !== wanted;
    if (everyHolds) return verdicts.find((v) => v === 'settles') ?? verdicts.find((v) => v === 'unknown') ?? null;
    // Only one of them is known to hold, so each has to be enough. An empty
    // value counts as settled: `v && !ALLOWED.has(v)`.
    const strict = parts.map((p, i) => verdicts[i] ?? (emptyWhen(p, wanted) ? 'settles' : null));
    if (strict.every((v) => v === 'settles')) return 'settles';
    return strict.every(Boolean) ? 'unknown' : null;
  }

  function emptyWhen(text, wanted) {
    const t = unwrap(text);
    const same = new RegExp(`^${subject}$`);
    if (same.test(t)) return !wanted;
    return new RegExp(`^(?:!|not\\s+)\\s*${subject}$`).test(t) ? wanted : false;
  }

  function term(raw, wanted) {
    let t = unwrap(raw);
    let want = wanted;
    for (;;) {
      const not = /^(?:!(?!=)|not\s+)\s*/.exec(t);
      if (not) { t = unwrap(t.slice(not[0].length)); want = !want; continue; }
      const bool = /^([\s\S]*?)\s*(===?|!==?|\bis\b(?:\s+not\b)?)\s*(true|false|True|False)$/.exec(t);
      if (bool) { t = unwrap(bool[1]); if (/!|not/.test(bool[2]) !== /false/i.test(bool[3])) want = !want; continue; }
      break;
    }
    const answer = test(t);
    if (answer === undefined) return 'unknown';
    if (!answer) return null;
    if (answer.verdict === 'unknown') return 'unknown';
    return answer.when === want ? 'settles' : null;
  }

  /** What one comparison or call proves about the value, and for which outcome. */
  function test(t) {
    const yes = { verdict: 'settles', when: true };
    const no = { verdict: 'settles', when: false };
    const is = (pattern) => new RegExp(pattern).test(t);
    // A signature made with the app's own secret: nobody else could have written this value.
    if (is(`^(?:[\\w$]+\\.)*(?:compare_digest|timingSafeEqual|hash_equals)\\s*\\([\\s\\S]*(?<![\\w$.])${subject}(?![\\w$])`)) return yes;
    const S = subject;
    const wrapped = String.raw`(?:String\(\s*|str\(\s*)?${S}(?:\s+as\s+[\w.<>[\] ]+)?(?:\.(?:toLowerCase|toUpperCase|trim|lower|upper|strip|toString)\(\))*\s*\)?`;

    // One of a fixed list. The list must not come from the request.
    const list = new RegExp(String.raw`^(.+?)\??\.(?:includes|has|hasOwnProperty|contains)\(\s*${wrapped}\s*(?:as\s+\w+\s*)?\)$`).exec(t)
      ?? new RegExp(String.raw`^(?:Object\.hasOwn|Object\.prototype\.hasOwnProperty\.call)\(\s*(.+?)\s*,\s*${wrapped}\s*\)$`).exec(t);
    if (list) return fixedList(list[1]) ? yes : null;
    const indexOf = new RegExp(String.raw`^(.+?)\.indexOf\(\s*${wrapped}\s*\)\s*(===?|!==?|<|>=?)\s*(-1|0)$`).exec(t);
    if (indexOf) return fixedList(indexOf[1]) ? (/^(?:===?|<)$/.test(indexOf[2]) ? no : yes) : null;
    const notIn = new RegExp(String.raw`^${wrapped}\s+not\s+in\s+([\s\S]+)$`).exec(t);
    if (notIn) return fixedList(notIn[1]) ? no : null;
    const within = new RegExp(String.raw`^${wrapped}\s+in\s+([\s\S]+)$`).exec(t);
    if (within) return fixedList(within[1]) ? yes : null;
    // `if (!TABLE[name])`
    const entry = new RegExp(String.raw`^([\w$.]+)\[\s*${wrapped}\s*\](?:\s*(===?|!==?)\s*undefined)?$`).exec(t);
    if (entry) return fixedList(entry[1]) ? (/^==/.test(entry[2] ?? '') ? no : yes) : null;

    // One exact value. Text only: `!== undefined` settles nothing.
    const literal = String.raw`(?:'[^']+'|"[^"]+"|-?\d+|[A-Z][A-Z0-9_]{2,}(?:\.\w+)?)`;
    if (is(String.raw`^${wrapped}\s*===?\s*${literal}$`) || is(String.raw`^${literal}\s*===?\s*${wrapped}$`)) return yes;
    if (is(String.raw`^${wrapped}\s*!==?\s*${literal}$`) || is(String.raw`^${literal}\s*!==?\s*${wrapped}$`)) return no;

    // The shape of the text.
    const js = /^\/([\s\S]+)\/([a-z]*)\.(?:test|exec)\(([\s\S]*)\)$/.exec(t);
    if (js && new RegExp(String.raw`^\s*${wrapped}\s*$`).test(js[3])) return patternSettles(js[1], js[2], ctx.rule) ? yes : null;
    const named = new RegExp(String.raw`^([\w$.]+)\.(test|exec|match|fullmatch|search)\(\s*${wrapped}\s*\)$`).exec(t);
    if (named && !/^re$/.test(named[1])) return namedPattern(named[1], named[2]);
    const jsMatch = new RegExp(String.raw`^${wrapped}\??\.match\(\s*(?:\/([\s\S]+)\/([a-z]*)|([\w$.]+))\s*\)$`).exec(t);
    if (jsMatch) return jsMatch[1] ? (patternSettles(jsMatch[1], jsMatch[2], ctx.rule) ? yes : null) : namedPattern(jsMatch[3], 'test');
    const py = new RegExp(String.raw`^re\.(match|fullmatch|search)\(\s*(?:[rbu]*(["'])([\s\S]*?)\2|([\w.]+))\s*,\s*${wrapped}\s*(?:,\s*[\w.| ]+)?\)$`).exec(t);
    if (py) {
      if (py[4]) return namedPattern(py[4], py[1]);
      const source = py[1] === 'match' && !py[3].startsWith('^') ? `^${py[3]}` : py[3];
      return patternSettles(source, /\bre\.M(?:ULTILINE)?\b/.test(t) ? 'm' : '', ctx.rule, py[1] === 'fullmatch') ? yes : null;
    }

    // A kind of value that cannot carry anything.
    if (is(String.raw`^${S}\.(?:isdigit|isnumeric|isdecimal|isalnum|isalpha|isidentifier)\(\)$`)) return yes;
    if (is(String.raw`^(?:Number\.)?isNaN\(\s*(?:Number\(\s*|parseInt\(\s*)?${S}[\s,\d]*\)*$`)) return no;
    if (is(String.raw`^(?:Number\.(?:isInteger|isSafeInteger|isFinite)|isFinite)\(\s*(?:Number\(\s*|parseInt\(\s*)?${S}[\s,\d]*\)*$`)) return yes;
    if (is(String.raw`^(?:validator\.)?(?:is_?UUID|uuid_?[vV]alidate|validate_?[uU]uid|isInt|isNumeric|isAlphanumeric|isAlpha|isMongoId|isHexadecimal)\(\s*${wrapped}[^()]*\)$`)) return yes;
    if (is(String.raw`^(?:mongoose\.|Types\.|mongoose\.Types\.)*ObjectId\.isValid\(\s*${S}\s*\)$`)) return yes;
    if (is(String.raw`^isinstance\(\s*${S}\s*,\s*(?:int|float|bool)\s*\)$`)) return yes;
    if (is(String.raw`^typeof\s+${S}\s*===?\s*['"](?:number|boolean)['"]$`)) return yes;
    if (is(String.raw`^typeof\s+${S}\s*!==?\s*['"](?:number|boolean)['"]$`)) return no;

    const place = location(t, yes, no);
    if (place !== undefined) return place;

    // `const ok = ALLOWED.includes(x); if (!ok) return`
    if (/^[A-Za-z_$][\w$]*$/.test(t) && !new RegExp(`^${S}$`).test(t) && depth < 2) {
      const value = assignedAbove(t, at);
      if (value && new RegExp(subjectWord(S)).test(value)) {
        const inner = judgeCondition(value, S, ctx, at, depth + 1);
        if (inner.enters === 'settles') return yes;
        if (inner.exits === 'settles') return no;
        return inner.enters || inner.exits ? { verdict: 'unknown' } : null;
      }
      return null;
    }

    // A function of the project, or one that is not visible.
    const call = new RegExp(String.raw`^(?:await\s+)?([\w$.]+)\(([\s\S]*)\)$`).exec(t);
    if (call && new RegExp(subjectWord(S)).test(call[2]) && depth < 2) return helper(call[1], call[2]);
    return new RegExp(subjectWord(S)).test(t) && !saysLittle(t) ? undefined : null;
  }

  /** Whether there is a value at all, what type it has, or how long it is. */
  function saysLittle(t) {
    const S = subjectWord(subject);
    return new RegExp(`^${S}(?:\\.trim\\(\\)|\\.strip\\(\\))?$|^typeof\\s|^isinstance\\(|^(?:Array\\.isArray|len|Boolean|bool)\\(|\\.length\\b`).test(t)
      || new RegExp(`${S}\\s*(?:[!=]==?|is(?:\\s+not)?)\\s*(?:null|undefined|None|''|"")`).test(t)
      || new RegExp(`${S}\\s*[<>]=?`).test(t);
  }

  function subjectWord(S) { return `(?<![\\w$.])${S}(?![\\w$])`; }

  function fixedList(text) {
    const owner = text.trim();
    if (new RegExp(subjectWord(subject)).test(owner)) return false;
    if (/\b(?:req|request|ctx|event)\b/.test(owner) || /^(['"`]).*\1$/.test(owner)) return false;
    if (/^[[{(]|^(?:new\s+Set|Object\.(?:keys|values)|set|frozenset|list|dict)\b/.test(owner)) return true;
    const name = /^[\w$]+/.exec(owner)?.[0];
    const value = name && assignedAbove(name, at, 4000);
    return !(value && /\b(?:req|request)\.\w/.test(value));
  }

  function namedPattern(name, method) {
    const short = name.split('.').at(-1);
    for (const line of ctx.lines) {
      if (!line.includes(short)) continue;
      const js = new RegExp(`(?<![\\w$])${escapeRe(short)}\\s*(?::[^=]+)?[=:]\\s*\\/(.+)\\/([a-z]*)\\s*[;,]?\\s*(?:\\/\\/.*)?$`).exec(line);
      if (js) return patternSettles(js[1], js[2], ctx.rule) ? { verdict: 'settles', when: true } : null;
      const py = new RegExp(`(?<!\\w)${escapeRe(short)}\\s*(?::[^=]+)?=\\s*re\\.compile\\(\\s*[rbu]*(["'])(.*)\\1\\s*(,[^)]*)?\\)`).exec(line);
      if (py) {
        const source = method === 'match' && !py[2].startsWith('^') ? `^${py[2]}` : py[2];
        return patternSettles(source, /\bre\.M(?:ULTILINE)?\b/.test(py[3] ?? '') ? 'm' : '', ctx.rule, method === 'fullmatch') ? { verdict: 'settles', when: true } : null;
      }
    }
    return { verdict: 'unknown' };
  }

  /** Checks on where a path or an address points. `undefined` when `t` is not one. */
  function location(t, yes, no) {
    const S = subject;
    const starts = new RegExp(String.raw`^(.+?)\.(?:startsWith|startswith)\(\s*([\s\S]+?)\s*\)$`).exec(t);
    const ends = new RegExp(String.raw`^(.+?)\.(?:endsWith|endswith)\(\s*([\s\S]+?)\s*\)$`).exec(t);
    const about = (text) => {
      const own = text.trim();
      if (new RegExp(`^${S}$`).test(own)) return { direct: true, own, built: assignedAbove(own.split('.')[0], at) ?? '' };
      const name = /^[\w$]+/.exec(own)?.[0];
      const built = name ? assignedAbove(name, at) : null;
      return built && new RegExp(subjectWord(S)).test(built) ? { direct: false, own, built } : null;
    };
    const pathRule = /^PATH|FILENAME/.test(ctx.rule);
    const urlRule = /^SSRF|REDIRECT/.test(ctx.rule);

    if (pathRule) {
      const resolved = (it) => /\b(?:resolve|realpath|realpathSync|abspath|normpath|normalize|join|safe_join)\b/.test(`${it.built} ${it.own}`);
      if (starts) {
        const it = about(starts[1].replace(/^(?:str|String)\((.*)\)$/, '$1'));
        if (!it) return undefined;
        if (/^['"]\.\.['"]/.test(starts[2])) return /\brelative|relpath/.test(it.built) ? no : { verdict: 'unknown' };
        return resolved(it) ? yes : null;
      }
      const relative = /^([\w$.]+)\.is_relative_to\(/.exec(t);
      if (relative && about(relative[1])) return yes;
      if (/\bcommon(?:path|prefix)\(/.test(t) && new RegExp(subjectWord(S)).test(t)) return /!=/.test(t) ? no : /==/.test(t) ? yes : { verdict: 'unknown' };
      const parents = /^[\w.$]+\s+(not\s+)?in\s+([\w$.]+)\.parents$/.exec(t);
      if (parents && about(parents[2])) return parents[1] ? no : yes;
      if (new RegExp(String.raw`^['"](?:\.\.\/?|\/|\\\\)['"]\s+in\s+${S}$|^${S}\.(?:includes|indexOf)\(\s*['"](?:\.\.|\/)`).test(t)) return { verdict: 'unknown' };
    }
    if (urlRule) {
      // `HOST in url` is also true for `https://evil.example/?HOST`.
      const text = /^([\w.$]+|'[^']*'|"[^"]*")\s+(?:not\s+)?in\s+([\s\S]+)$/.exec(t) ?? [...(/^([\s\S]+?)\.includes\(\s*([\s\S]+?)\s*\)$/.exec(t) ?? [])].map((v, i, a) => (i ? a[3 - i] : v));
      if (text.length && about(text[2])?.direct && !about(text[1])) return null;
      if (starts) {
        const it = about(starts[1]);
        if (!it) return undefined;
        // `https://api.example.com` is also the start of `https://api.example.com.evil`.
        return /^['"`]https?:\/\/[^/'"`$]+\/[^'"`]*['"`]$/.test(starts[2]) && it.direct ? yes : null;
      }
      const host = /^([\w$]+(?:\(\s*[\w$.]+\s*\))?)\.(?:hostname|host|origin|netloc)$/;
      const hostOf = (text) => {
        const text_ = text.trim().replace(/\.(?:toLowerCase|lower)\(\)$/, '');
        const it = host.exec(text_) ? about(text_) ?? (new RegExp(subjectWord(S)).test(text_) ? { built: text_ } : null) : null;
        if (it) return true;
        // `const host = new URL(url).hostname`
        const built = /^[\w$]+$/.test(text_) ? assignedAbove(text_, at) : null;
        if (!built || !/\.(?:hostname|host|origin|netloc)\b/.test(built)) return false;
        if (new RegExp(subjectWord(S)).test(built)) return true;
        const first = /^\(?\s*([\w$]+)\./.exec(built)?.[1];
        const before = first && assignedAbove(first, at);
        return Boolean(before && new RegExp(subjectWord(S)).test(before));
      };
      if (ends && hostOf(ends[1])) return /^['"`]\./.test(ends[2]) ? yes : null;
      const member = /^(.+?)\.(?:includes|has)\(\s*([\s\S]+?)\s*\)$/.exec(t);
      if (member && hostOf(member[2])) return fixedList(member[1]) ? yes : null;
      const inside = /^([\s\S]+?)\s+(not\s+)?in\s+([\s\S]+)$/.exec(t);
      if (inside && hostOf(inside[1])) return fixedList(inside[3]) ? (inside[2] ? no : yes) : null;
      const equal = /^([\w$.()]+)\s*(===?|!==?)\s*(['"][^'"]+['"]|[A-Z][A-Z0-9_]+|[\w$.]+)$/.exec(t);
      if (equal && hostOf(equal[1])) return /!/.test(equal[2]) ? no : yes;
      if (hostMention(t)) return { verdict: 'unknown' };
    }
    return undefined;

    function hostMention(text) {
      return CHECK_NAME.test(text) && [...text.matchAll(/[\w$]+/g)].some(([n]) => {
        const built = assignedAbove(n, at);
        return built && new RegExp(subjectWord(S)).test(built);
      });
    }
  }

  function assignedAbove(name, from, window = 60) {
    const re = new RegExp(`(?:^|[\\s;{(,])${escapeRe(name)}\\s*(?::[^=]+)?=(?![=>])\\s*(.+?);?\\s*$`);
    for (let i = Math.min(from, ctx.lines.length) - 1; i >= 0 && i >= from - window; i--) {
      const hit = ctx.lines[i].includes(name) && !/^\s*(?:\/\/|\*|\/\*|#)/.test(ctx.lines[i]) && re.exec(ctx.lines[i]);
      if (hit) return hit[1];
    }
    return null;
  }

  function helper(name, argumentText) {
    const short = name.split('.').at(-1);
    const found = ctx.lookup?.(short);
    const index = splitAt(argumentText, [',']).findIndex((a) => new RegExp(subjectWord(subject)).test(a));
    const param = found?.params[index];
    // Whether a file exists or a value is empty says nothing about its text.
    if (!found && /^(?:exists(?:Sync)?|access(?:Sync)?|stat(?:Sync)?|log|print|len|is_?(?:empty|array|string|file|dir|object|defined|nil|null)|String|Boolean|str|bool)$/i.test(short)) return null;
    if (!param) return !found || CHECK_NAME.test(short) ? { verdict: 'unknown' } : null;
    const inner = { ...ctx, lines: found.lines, lang: found.lang };
    const answers = [];
    const end = bodyEnd(found.lines, found.at, found.lang);
    for (let i = found.at; i < end; i++) {
      const value = /\breturn\s+(.+?);?\s*\}?\s*$/.exec(found.lines[i])?.[1] ?? /=>\s*(?!\{)(.+?);?\s*$/.exec(i === found.at ? found.lines[i] : '')?.[1];
      if (value && !/^(?:false|False|null|None)$/.test(value)) answers.push([value, i]);
    }
    if (answers.length === 0) return CHECK_NAME.test(short) ? { verdict: 'unknown' } : null;
    const settled = answers.every(([value, i]) => (
      judgeCondition(value, escapeRe(param), inner, i, depth + 1).enters === 'settles'
      || guardOn(escapeRe(param), inner, found.at, i + 1, depth + 1)?.effect === 'settles'));
    if (settled) return { verdict: 'settles', when: true };
    // `return true` and nothing else checks nothing.
    const decides = found.lines.slice(found.at, end).some((l) => /\b(?:if|every|some|includes|has|test|match|in)\b|===?|!==?/.test(l));
    return CHECK_NAME.test(short) && decides ? { verdict: 'unknown' } : null;
  }
}

export function bodyEnd(lines, at, lang) {
  if (lang === 'py') {
    const own = indent(lines[at]);
    let i = at + 1;
    while (i < lines.length && i < at + 80 && (!lines[i].trim() || indent(lines[i]) > own)) i++;
    return i;
  }
  let depth = 0;
  let opened = false;
  for (let i = at; i < lines.length && i < at + 80; i++) {
    for (const c of lines[i].replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, '""')) {
      if (c === '{') { depth++; opened = true; } else if (c === '}') depth--;
    }
    if (opened ? depth <= 0 : /;\s*$/.test(lines[i])) return i + 1;
  }
  return at + 1;
}

/** An `if` at line index `i`: its condition, and the lines of the block it guards. */
export function readIf(lines, i, lang) {
  const line = lines[i];
  if (lang === 'py') {
    const head = /^\s*(?:if|elif)\b\s*/.exec(line);
    if (!head) return null;
    let text = line.slice(head[0].length);
    let last = i;
    while (last < i + 8 && last + 1 < lines.length && !pyColon(text)) text += `\n${lines[++last]}`;
    const colon = pyColon(text);
    if (!colon) return null;
    const rest = text.slice(colon + 1).replace(/#.*$/, '').trim();
    const end = bodyEnd(lines.slice(0, last).concat(line.replace(/\S.*/, 'x'), lines.slice(last + 1)), last, 'py');
    const block = lines.slice(last + 1, end).filter((l) => l.trim());
    const own = block.length ? indent(block[0]) : 0;
    const exits = rest ? EXIT_PY.test(rest) : block.some((l) => indent(l) === own && EXIT_PY.test(l.trim()));
    return { condition: text.slice(0, colon).replace(/\s+/g, ' '), exits, from: last + 1, to: end };
  }
  const leaves = lang === 'php' ? EXIT_PHP : EXIT_JS;
  const head = /(?:^|[\s;}])(?:else)?if\s*\(/.exec(line);
  if (!head) return null;
  let text = line.slice(head.index + head[0].length - 1);
  let last = i;
  let close = closing(text, 0);
  while (close === -1 && last < i + 8 && last + 1 < lines.length) { text += `\n${lines[++last]}`; close = closing(text, 0); }
  if (close === -1) return null;
  const condition = text.slice(1, close).replace(/\s+/g, ' ');
  let rest = text.slice(close + 1).trim();
  if (!rest && last + 1 < lines.length) rest = lines[++last].trim();
  if (!rest.startsWith('{')) return { condition, exits: leaves.test(rest), from: last, to: last + 1 };
  // The block, as statements at its own level.
  let depth = 0;
  let exits = false;
  let end = last;
  for (let k = last, piece = rest; k < lines.length && k < last + 60; piece = lines[++k] ?? '') {
    const quiet = piece.replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`/g, '""');
    let start = depth;
    let word = '';
    for (const c of `${quiet}\n`) {
      if (c === '{' || c === ';' || c === '\n' || c === '}') {
        if (start === 1 && leaves.test(word.trim())) exits = true;
        if (c === '{') depth++;
        if (c === '}') depth--;
        start = depth;
        word = '';
        if (c === '}' && depth === 0) { end = k; break; }
      } else word += c;
    }
    if (depth === 0) { end = k; break; }
  }
  return { condition, exits, from: last, to: end + 1 };
}

/** The colon that ends a Python condition, or 0. */
function pyColon(text) {
  let depth = 0;
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) { if (c === '\\') i++; else if (c === quote) quote = null; continue; }
    if (c === '"' || c === "'") quote = c;
    else if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    else if (c === ':' && depth === 0) return i;
  }
  return 0;
}

/** The last line of a `catch` block that always leaves, or -1. */
function catchLeaves(lines, at) {
  let depth = 0;
  let leaves = false;
  for (let k = at; k < lines.length && k < at + 40; k++) {
    if (k > at && depth === 1 && EXIT_JS.test(lines[k].trim())) leaves = true;
    for (const c of (k === at ? lines[k].slice(lines[k].indexOf('catch')) : lines[k]).replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`$\\]|\\.)*`/g, '""')) {
      if (c === '{') depth++;
      else if (c === '}' && --depth === 0) return leaves ? k : -1;
    }
  }
  return -1;
}

/** Whether line index `at` runs on every way to line `use`: no block around it closed in between. */
function runsBefore(lines, at, use, lang) {
  if (lang === 'py') {
    const own = indent(lines[at]);
    for (let k = at + 1; k < use - 1; k++) {
      if (!lines[k].trim() || /^\s*(?:#|except\b|finally\b|else\b|elif\b)/.test(lines[k])) continue;
      if (indent(lines[k]) < own) return /^\s*(?:try)\b/.test(lines.slice(0, at).reverse().find((l) => l.trim() && indent(l) < own) ?? '');
    }
    return indent(lines[use - 1] ?? '') >= own || own === 0;
  }
  let depth = 0;
  for (let k = at; k < use - 1; k++) {
    // `try { if (!ok(x)) throw ...; } catch { return; }` leaves as well.
    if (depth === 0 && /^\s*\}\s*catch\b/.test(lines[k])) {
      const end = catchLeaves(lines, k);
      if (end === -1) return false;
      k = end;
      continue;
    }
    for (const c of lines[k].replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`$\\]|\\.)*`/g, '""')) {
      if (c === '{') depth++;
      else if (c === '}' && --depth < 0) return false;
    }
  }
  return true;
}

/** `h[0]`, `h[:1]`, `h.slice(0, 3)`, `len(h)`: less than the whole value. */
export const ONLY_A_PIECE = /\[\s*-?\d*\s*:\s*-?\d*\s*\]|\[\s*-?\d+\s*\]|\.(?:slice|substr|substring|charAt|at|split|rsplit|partition|pop|length)\b|\blen\(/;

/** A condition that only looks for `..` or a leading slash. */
const ONLY_ABOUT_PATHS = /!?\s*[\w$.?]+\.(?:includes|indexOf|startsWith|find)\(\s*(['"])(?:\.\.?[/\\]*|[/\\]+)\1\s*\)|(['"])(?:\.\.?[/\\]*|[/\\]+)\2\s+(?:not\s+)?in\s+[\w.]+/g;

/**
 * The check on a value between two lines, if there is one.
 *
 * `subject` is a pattern for the value as written, `from` the index of the line
 * after it was read, and `use` the 1-based line where it is used.
 */
export function guardOn(subject, ctx, from, use, depth = 0) {
  const { lines, lang } = ctx;
  let unknown = null;
  const word = new RegExp(`(?<![\\w$.])${subject}(?![\\w$])`);
  // Names made from the value: `const parsed = new URL(url)`.
  const related = new Set();
  // Names that hold a piece of it: `const first = host[0]`. A check on a piece
  // says nothing certain about the rest.
  const pieces = new Set();
  for (let i = Math.max(0, from); i < use; i++) {
    const made = /(?:^|\s|\()([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=(?![=>])\s*(.+)$/.exec(lines[i] ?? '');
    if (made && (word.test(made[2]) || [...related].some((r) => new RegExp(`(?<![\\w$.])${escapeRe(r)}(?![\\w$])`).test(made[2])))) (ONLY_A_PIECE.test(made[2]) ? pieces : related).add(made[1]);
  }
  const mentions = (text) => word.test(text) || [...related].some((r) => new RegExp(`(?<![\\w$.])${escapeRe(r)}(?![\\w$])`).test(text));

  const aboutPiece = (text) => [...pieces].some((r) => new RegExp(`(?<![\\w$.])${escapeRe(r)}(?![\\w$])`).test(text));

  for (let i = Math.max(0, from); i < use; i++) {
    const line = lines[i] ?? '';
    if (/^\s*(?:\/\/|\*|\/\*|#)/.test(line)) continue;
    const check = /\b(?:el)?if\b/.test(line) ? readIf(lines, i, lang) : null;
    if (check) {
      if (!mentions(check.condition)) {
        if (aboutPiece(check.condition) && check.exits && runsBefore(lines, i, use, lang)) unknown ??= { effect: 'unknown', line: i + 1 };
        continue;
      }
      // Refusing `..` keeps a path in its folder. It does nothing for a command or a query.
      if (!/^(?:PATH|API_PATH|SSRF|OPEN_REDIRECT)/.test(ctx.rule ?? '') && !mentions(check.condition.replace(ONLY_ABOUT_PATHS, ' '))) continue;
      const verdict = judgeCondition(check.condition, subject, ctx, i, depth);
      const inside = use - 1 >= check.from && use - 1 < check.to;
      const replaced = new RegExp(`(?:^|[\\s;{)])${subject}\\s*=(?![=>])\\s*(?:'[^']*'|"[^"]*"|-?\\d+|[A-Z][A-Z0-9_]+(?:\\[[^\\]]*\\]|\\.\\w+)?|None|null|undefined)\\s*(?:;|$|\\})`);
      const leaves = check.exits || lines.slice(Math.min(check.from, i), check.to).some((l) => replaced.test(l));
      const answer = inside ? verdict.enters : leaves && runsBefore(lines, i, use, lang) ? verdict.exits : null;
      if (answer === 'settles') return { effect: 'settles', line: i + 1 };
      if (answer === 'unknown') unknown ??= { effect: 'unknown', line: i + 1 };
      continue;
    }
    // `target.hostname = API_HOST` puts our own host in place of theirs.
    if (/^SSRF|REDIRECT/.test(ctx.rule)) {
      const host = new RegExp(`^\\s*${subject}\\.(?:hostname|host)\\s*=(?!=)\\s*(.+)$`).exec(line);
      if (host && !word.test(host[1]) && !/\b(?:req|request)\b/.test(host[1])) return { effect: 'settles', line: i + 1 };
    }
    // `assertAllowed(host)` on its own line, or `target.relative_to(BASE)`.
    if (/^PATH/.test(ctx.rule) && /\.relative_to\(/.test(line) && mentions(line)) return { effect: 'settles', line: i + 1 };
    const call = /^\s*(?:await\s+)?([\w$.]+)\(([\s\S]*)\);?\s*$/.exec(line);
    if (!call || i === use - 1 || !mentions(call[2]) || !runsBefore(lines, i, use, lang)) continue;
    const short = call[1].split('.').at(-1);
    const found = depth < 2 ? ctx.lookup?.(short) : null;
    const param = found?.params[splitAt(call[2], [',']).findIndex((a) => word.test(a))];
    if (param) {
      const end = bodyEnd(found.lines, found.at, found.lang);
      const inner = guardOn(escapeRe(param), { ...ctx, lines: found.lines, lang: found.lang, throws: true }, found.at + 1, end, depth + 1);
      const throws = found.lines.slice(found.at, end).some((l) => /\b(?:throw|raise|abort)\b/.test(l));
      if (inner && throws) { if (inner.effect === 'settles') return { effect: 'settles', line: i + 1 }; unknown ??= { effect: 'unknown', line: i + 1 }; }
    } else if (CHECK_NAME.test(short) && !/^(?:console|log|logger|logging)\b/.test(call[1])) {
      unknown ??= { effect: 'unknown', line: i + 1 };
    }
  }
  return unknown;
}

/** Drop the arm of `ok ? value : other` whose condition settles that value. */
export function settledChoice(expr, ctx, at) {
  const text = expr.replace(/;\s*$/, '');
  const parts = ctx.lang === 'py'
    ? /^\(?\s*([\s\S]+?)\s+if\s+([\s\S]+?)\s+else\s+([\s\S]+?)\s*\)?$/.exec(text)?.slice(1)
    : (() => {
      const [head, ...tail] = splitAt(text.replace(/\?\?|\?\./g, (m) => (m === '??' ? '\uE001\uE001' : '\uE002.')), ['?']);
      if (tail.length !== 1) return null;
      const arms = splitAt(tail[0], [':']);
      const back = (t) => t.replace(/\uE001\uE001/g, '??').replace(/\uE002\./g, '?.');
      return arms.length === 2 ? [back(arms[0]), back(head), back(arms[1])] : null;
    })();
  if (!parts) return null;
  const [yes, condition, no] = parts.map((p) => p.trim());
  const settled = (arm, key) => judgeCondition(condition, escapeRe(arm.replace(/\s+as\s+\w+$/, '')), ctx, at)[key] === 'settles';
  const single = (arm) => !/\s[+|&?]+\s|[{}]/.test(arm);
  const kept = [single(yes) && settled(yes, 'enters') ? "'fixed'" : yes, single(no) && settled(no, 'exits') ? "'fixed'" : no];
  return kept[0] === yes && kept[1] === no ? null : `[${kept.join(', ')}]`;
}
