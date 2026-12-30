/**
 * DataflowInvestigator — trace the value, not the neighbourhood
 * ==============================================================
 *
 * VerifierAgent asks whether the words "req.query" and "sanitize" appear within
 * a few lines of a finding. That is cheap and it is why it settles two of the
 * twelve corpus findings: proximity is not a data path. A validator three lines
 * above the sink may guard a different variable entirely, and the value that
 * reaches the sink may have been assigned six lines earlier from a constant.
 *
 * This pass follows the actual value. From the sink it takes the identifiers
 * that feed it, walks backwards through assignments, destructurings, and
 * parameters, and asks what each one resolves to — an untrusted source, a
 * literal, a sanitizer's return value, or nothing it can determine. Every hop
 * it takes becomes a citation, so the claim it files can be checked line by
 * line rather than believed.
 *
 * It ranks above the LLM pass deliberately. A traced path is a stronger fact
 * than a model's reading of the same file, and when the two disagree the trace
 * should win.
 *
 * Deliberate limits, because a tracer that guesses is worse than one that
 * abstains:
 *
 *   - JavaScript and TypeScript only. Python and Go get no claim at all rather
 *     than a JS-shaped guess about their syntax.
 *   - One function boundary. When the value arrives as a parameter — the
 *     dominant case in real handler code — the pass looks for calls to the
 *     enclosing function and continues the trace in the caller, including
 *     across files. It stops there rather than walking a whole call tree,
 *     because each hop multiplies the chance of following the wrong `handler`.
 *   - Taint-shaped rules only. A hardcoded secret is *proven* by its value
 *     being a literal; concluding "refuted, it is a constant" there would
 *     invert the finding. Categories where a literal is the vulnerability are
 *     skipped outright.
 *
 * When the trace dies, the pass files nothing. Silence keeps the verdict at
 * whatever a better-informed pass concluded, which is the correct outcome for a
 * pass that learned nothing.
 */

import fs from 'fs';
import path from 'path';
import { attachEvidence, createClaim } from '../utils/evidence.js';
import { isAbsenceRule } from './absence-investigator.js';
import { commentMask } from '../utils/source-context.js';

// =============================================================================
// VOCABULARY
// =============================================================================

/**
 * Per-language vocabulary.
 *
 * The walk itself is the same in every language: from the sink, take the
 * identifiers that feed it, follow assignments backwards, and ask what each one
 * resolves to. What changes is what an assignment looks like, what counts as a
 * source, how a string interpolates, and — the part that is not cosmetic — how a
 * language says where a function ends. JavaScript closes a scope with a brace
 * and Python closes it by dedenting, so containment cannot be shared.
 *
 * Adding a language means filling in this table, not touching the algorithm.
 */
/**
 * Why a traced flow stops short of confirmed. A ceiling without a reason reads
 * as hedging, and the two reasons here are not interchangeable: one says the
 * source belongs to the operator, the other says the source is real but its
 * contents came from somewhere this pass cannot see.
 */
export const OPERATOR_CONTROLLED = 'Whoever controls that already runs this process, so the flow is real but not reachable by a remote caller.';
const FROM_ELSEWHERE = 'Whether the value is attacker-shaped depends on what produced it, which is not visible from here.';

export const LANGUAGES = {
  js: {
    id: 'js',
    extensions: ['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts'],
    comment: /^\s*(?:\/\/|\/\*|\*)/,
    scope: 'braces',

    /**
     * A source carries a ceiling when whoever controls it already has more
     * authority than the finding would grant. The environment and the command
     * line belong to the operator running the process: an attacker who can set
     * PYTHONSTARTUP can already run code, so calling the flow "confirmed"
     * describes a threat model in which the finding is moot.
     *
     * Flask's own `flask shell` reads PYTHONSTARTUP and evals it, exactly as
     * the CPython REPL documents. Confirming that against a project with no
     * known vulnerabilities is the kind of claim that costs a reader their
     * trust in every other confirmation.
     */
    sources: [
      { re: /\breq(?:uest)?\.(?:body|query|params|headers|cookies|url|originalUrl)\b/, what: 'the HTTP request' },
      { re: /\breq(?:uest)?\s*\[\s*['"](?:body|query|params|headers|cookies|url)['"]\s*\]/, what: 'the HTTP request' },
      { re: /\bc\.req\.(?:valid|query|param|header|json|text|parseBody)\s*\(/, what: 'the HTTP request' },
      { re: /\bctx\.(?:request|query|params|body|headers)\b/,                          what: 'the HTTP request' },
      { re: /\bevent\.(?:body|queryStringParameters|pathParameters|headers)\b/,        what: 'the invocation event' },
      { re: /\b(?:searchParams|URLSearchParams)\b/,                                    what: 'the URL query string', serverOnly: true },
      { re: /\bformData\.(?!append\b|set\b|delete\b)\w+|\bObject\.fromEntries\s*\(\s*formData\b/, what: 'submitted form data' },
      { re: /\bprocess\.argv\b/,          what: 'the command line',  ceiling: 'likely', because: OPERATOR_CONTROLLED },
      { re: /\bprocess\.env\b/,           what: 'the environment',   ceiling: 'likely', because: OPERATOR_CONTROLLED },
      { re: /\bawait\s+(?:req|request)\.(?:json|text|formData)\s*\(/,                  what: 'the HTTP request body' },
      { re: /\bawait\s+(?:\w+\.)*(?:llm|openai|anthropic|gemini|chatModel)\b[\w.]*\s*\(/i, what: 'model output' },
      { re: /\b(?:completion|response|message|choice)s?\.(?:content|text|message|output)\b/, what: 'model output' },
      { re: /\b(?:window\.)?location\.(?:hash|search|href|pathname)\b|\bdocument\.(?:URL|referrer|documentURI)\b/, what: 'the page URL, which the person following a link controls', browser: true },
      { re: /\bdocument\.cookie\b|\bwindow\.name\b/,                                  what: 'browser state a same-site page can set', browser: true },
      { re: /\bevent\.data\b|\b(?:message|msg)Event\.data\b/,                          what: 'a postMessage payload, which any window holding a reference can send', browser: true },

      // Data from elsewhere rather than from an attacker directly. It is the
      // classic stored-XSS path and it is also how most applications legitimately
      // move their own data around, so it is reported without being called
      // confirmed: whether the far end sanitises is not visible from here.
      { re: /\.responseText\b|\bXMLHttpRequest\b/,                                      what: 'an XHR response', ceiling: 'likely', because: FROM_ELSEWHERE },
      { re: /\bawait\s+\w+\.json\s*\(\s*\)|\.then\s*\(\s*\w*\s*=>\s*\w+\.json\s*\(/, what: 'a fetch response', ceiling: 'likely', because: FROM_ELSEWHERE },
      { re: /\b(?:local|session)Storage\.getItem\s*\(/,                                 what: 'browser storage', ceiling: 'likely', because: FROM_ELSEWHERE },
    ],

    sanitizers: [
      { re: /\b(?:parseInt|parseFloat|Number|BigInt)\s*\(/,        what: 'numeric coercion' },
      { re: /\bencodeURIComponent\s*\(/,                           what: 'URI encoding', fits: /XSS|HTML|SSRF|URL|REDIRECT|PATH/ },
      { re: /\bpath\.basename\s*\(/,                             what: 'path.basename', fits: /PATH|FILENAME/ },
      { re: /\b(?:escapeHtml|DOMPurify\.sanitize|sanitizeHtml)\s*\(/i, what: 'HTML escaping', fits: /XSS|HTML/ },
      { re: /\b(?:escape|sanitize(?!Html)\w*|purify)\s*\(/i,     what: 'escaping or sanitization' },
      { re: /\b\w*(?:[sS]chema|validator)\w*\.(?:parse|validate|assert)\s*\(/,      what: 'schema validation' },
      { re: /\bz\.[\w.]+\.parse\s*\(/,                             what: 'zod validation' },
      { re: /\b(?:validate|assertValid|checkAllowed|isAllowed)\w*\s*\(/i,           what: 'an explicit validation call' },
      { re: /\bALLOW(?:ED|LIST)\w*\.(?:includes|has)\s*\(/i,       what: 'an allowlist membership test' },
      { re: /\.(?:includes|indexOf)\s*\(\s*\w+\s*\)\s*\?/,         what: 'an allowlist ternary' },
    ],

    literal: /^\s*(?:'[^']*'|"[^"]*"|`[^`$]*`|-?\d+(?:\.\d+)?|true|false|null)\s*$/,
    interpolation: /\$\{([^}]*)\}/g,

    functionDefs: [
      /(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/,
      /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/,
      /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\*?\s*\(([^)]*)\)/,
      /this\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/,
      /this\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\(([^)]*)\)/,
      /^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{/,
    ],
  },

  py: {
    id: 'py',
    extensions: ['.py', '.pyi'],
    comment: /^\s*#/,
    scope: 'indent',

    sources: [
      { re: /\brequest\.(?:args|form|json|data|values|files|cookies|headers|get_json|get_data|query_string|view_args|stream|query_params|path_params)\b/, what: 'the Flask request' },
      { re: /\brequest\.(?:GET|POST|FILES|COOKIES|META|body)\b/,                          what: 'the Django request' },
      { re: /\bsys\.argv\b/,              what: 'the command line', ceiling: 'likely', because: OPERATOR_CONTROLLED },
      { re: /\b(?:input|raw_input)\s*\(/,  what: 'standard input',   ceiling: 'likely', because: OPERATOR_CONTROLLED },
      { re: /\bos\.environ(?:\.get)?\b/,   what: 'the environment',  ceiling: 'likely', because: OPERATOR_CONTROLLED },
      { re: /\b(?:completion|response|message|choice)s?\.(?:content|text|message|output)\b/, what: 'model output' },
      { re: /\bawait\s+request\.(?:json|body|form)\s*\(/,                                what: 'the HTTP request body' },
    ],

    sanitizers: [
      { re: /\b(?:int|float|bool)\s*\(/,                       what: 'numeric coercion' },
      { re: /\bshlex\.quote\s*\(/,                            what: 'shell quoting', fits: /CMD|COMMAND|SHELL|SUBPROCESS|EXEC/ },
      { re: /\b(?:urllib\.parse\.quote|quote_plus)\s*\(/,     what: 'URL quoting', fits: /XSS|HTML|SSRF|URL|REDIRECT|PATH/ },
      { re: /\b(?:os\.path\.basename|secure_filename)\s*\(/,  what: 'a file name without folders', fits: /PATH|FILENAME/ },
      { re: /\b(?:bleach\.clean|html\.escape|markupsafe\.escape)\s*\(/i, what: 'HTML escaping', fits: /XSS|HTML/ },
      { re: /(?<!html\.)(?<!re\.)(?<!markupsafe\.)\b(?:escape|sanitize\w*)\s*\(/i, what: 'escaping or sanitization' },
      { re: /\b\w*(?:Schema|Model)\w*\.(?:parse_obj|model_validate|validate)\s*\(/, what: 'schema validation' },
      { re: /\b(?:validate|assert_valid|is_allowed|check_allowed)\w*\s*\(/i, what: 'an explicit validation call' },
      { re: /\bALLOW(?:ED|LIST)\w*\s*(?:\.__contains__|\bin\b)/i,  what: 'an allowlist membership test' },
    ],

    // Python has no template-literal backtick; f-strings use the same quotes.
    literal: /^\s*(?:'[^']*'|"[^"]*"|-?\d+(?:\.\d+)?|True|False|None)\s*$/,
    interpolation: /\{([^{}]+)\}/g,

    functionDefs: [
      /^\s*(?:async\s+)?def\s+([A-Za-z_][\w]*)\s*\(([^)]*)\)/,
    ],
  },
};

const BY_EXTENSION = new Map(
  Object.values(LANGUAGES).flatMap((lang) => lang.extensions.map((ext) => [ext, lang])),
);

/** The language table entry for a path, or null when it is not one we trace. */
function languageFor(file) {
  return BY_EXTENSION.get(path.extname(String(file)).toLowerCase()) || null;
}

/**
 * Categories where the value reaching the sink is what makes the finding real.
 * Everything else — secrets, supply chain, configuration, licensing — is about
 * the value being present, not about where it came from.
 */
const TAINT_CATEGORIES = new Set(['vulnerability', 'api', 'injection', 'auth', 'llm', 'ssrf']);

/**
 * Some detectors point at a dangerous-looking data shape, not a complete
 * security boundary. A request-body spread proves that caller-controlled
 * properties reach a function or persistence call; it does not prove which
 * properties that callee accepts or writes. Keep these findings at `likely`
 * until the model/schema and the downstream write semantics are analyzed.
 */
const VERDICT_CEILINGS = new Map([
  ['API_SPREAD_BODY', {
    verdict: 'likely',
    rationale: 'The request body is spread into an operation, but this trace cannot establish which fields the callee accepts or persists. Treat this as a likely mass-assignment risk, not a confirmed exploit.',
  }],
  ['MASS_ASSIGNMENT', {
    verdict: 'likely',
    rationale: 'The request body reaches a create/update call, but this trace cannot establish which fields the model accepts or persists. Treat this as a likely mass-assignment risk, not a confirmed exploit.',
  }],
]);

const MAX_HOPS = 12;
const MAX_SEEDS = 4;

/** Assignments looked up for one value before the trace gives up. */
const MAX_STEPS = 60;

/** Call sites examined per function before the pass gives up on distinguishing them. */
const MAX_CALL_SITES = 12;

/**
 * Array methods that call a function with an element of their receiver.
 *
 * `users.forEach(updateTable)` is a call site, and one that a search for
 * `updateTable(` never finds. It is how most real JavaScript hands data to a
 * function, and without it the trace ends at the parameter list — which is what
 * left twenty innerHTML findings unresolved in DVWA, where the elements come
 * from an XHR response two lines above.
 */
const ITERATION_CALL = /([\w$.[\]'"]+)\s*\.\s*(?:forEach|map|flatMap|filter|find|some|every|sort|reduce)\s*\(\s*([A-Za-z_$][\w$]*)\s*[),]/g;

/** Files scanned when looking for callers. Beyond this the index is not worth its cost. */
const MAX_INDEXED_FILES = 4000;

/**
 * Names too common to resolve by name alone. A call to `handler(x)` somewhere in
 * the repo is not evidence about *this* handler, so a match on one of these is
 * only accepted when the caller demonstrably imports the defining file.
 */
const AMBIGUOUS_NAME = new Set([
  'handler', 'handle', 'run', 'main', 'execute', 'process', 'callback', 'cb',
  'init', 'start', 'get', 'post', 'put', 'update', 'create', 'remove', 'send',
  'query', 'find', 'load', 'save', 'render', 'next', 'done', 'fn', 'apply',
]);

// =============================================================================
// PASS
// =============================================================================

export class DataflowInvestigator {
  constructor() {
    this.name = 'DataflowInvestigator';
    this.description = 'Traces a finding\'s value back to its origin and files a cited claim';
  }

  /**
   * Investigate findings in place. Returns the same array so this composes with
   * the other passes in the orchestrator.
   */
  investigate(findings, { rootPath = process.cwd(), files = null } = {}) {
    const fileCache = new Map();

    // Built once per run and only when something actually needs a caller, so a
    // scan whose findings all resolve locally never pays for the index.
    this._rootPath = rootPath;
    this._fileList = files;
    this._callIndex = null;
    this._fileCache = fileCache;

    for (const finding of findings) {
      if (!this._traceable(finding)) continue;

      const lines = this._read(finding.file, fileCache);
      if (!lines) continue;

      let trace = this._trace(finding, lines, languageFor(finding.file));
      const check = finding.needsTrace && finding.traceText && trace?.verdict === 'confirmed' ? checkedOnTheWay(trace, lines, finding) : null;
      if (check) trace = { ...trace, verdict: 'likely', rationale: `${trace.rationale} Line ${check} looks like a check on it, which Ship Safe did not judge.` };
      if (!trace) continue;

      const ceiling = VERDICT_CEILINGS.get(finding.rule);
      if (ceiling && trace.verdict === 'confirmed') {
        trace.verdict = ceiling.verdict;
        trace.rationale = `${trace.rationale} ${ceiling.rationale}`;
      }

      attachEvidence(finding, createClaim({
        source: 'dataflow',
        verdict: trace.verdict,
        rationale: trace.rationale,
        // A hop names the file it was read in. Once the trace crosses a
        // function boundary those differ, and citing the sink's file for a line
        // in the caller produces a citation that resolves — to the wrong code.
        citations: trace.hops.map((hop) => ({
          file: path.resolve(rootPath, hop.file || finding.file),
          line: hop.line,
          excerpt: hop.excerpt,
        })),
        attackPath: trace.hops.map((hop) => hop.text),
      }));
    }

    return findings;
  }

  _traceable(finding) {
    if (!finding.file || !finding.line) return false;
    if (!languageFor(finding.file)) return false;

    // A rule asserting a control is missing is not answered by where a value
    // came from. AbsenceInvestigator owns those, and answering them here means
    // confirming "model output reaches this line" as though it settled whether
    // the output is filtered.
    if (isAbsenceRule(finding.rule)) return false;

    return TAINT_CATEGORIES.has(finding.category);
  }

  _read(file, cache) {
    if (cache.has(file)) return cache.get(file);
    let lines;
    try {
      lines = fs.readFileSync(file, 'utf-8').split('\n');
    } catch { lines = null; }
    cache.set(file, lines);
    return lines;
  }

  // ── The trace ────────────────────────────────────────────────────────────

  _trace(finding, lines, lang) {
    this._rule = finding.rule;
    if (lines[finding.line - 1] === undefined) return null;
    // Some rules name the one argument that matters. A request value in the
    // body of a `fetch` does not choose where it goes.
    const sinkLine = finding.traceText ? this._carried(finding.traceText, lang) : lines[finding.line - 1];

    // A comment is not code that runs. Tracing one confirmed `eval(req.body.x)`
    // written as an example in this project's own documentation — three
    // critical findings against a doc comment, in the tool's own repository.
    const prose = commentMask(lines, { upto: finding.line, file: finding.file });
    if (prose[finding.line - 1]) return null;

    const hops = [{
      line: finding.line,
      excerpt: lines[finding.line - 1].trim().slice(0, 120),
      text: `value reaches ${finding.rule} here`,
      file: finding.file,
    }];

    // A source written directly into the sink needs no walk, unless it is
    // cleaned on the way in: `LIMIT ${Number(req.query.limit)}` carries a number.
    const live = liveInput(sinkLine, finding.file, finding.rule);
    const direct = this._source(live, lang, lines);
    if (direct) {
      return {
        verdict: direct.ceiling || 'confirmed',
        rationale: `The value passed to the sink comes directly from ${direct.what}, with no intervening assignment to validate it.${ceilingNote(direct)}`,
        hops,
      };
    }
    if (this._source(sinkLine, lang, lines) && remainingInputs(live, lang).length === 0) {
      return {
        verdict: 'refuted',
        rationale: 'The request value is turned into a number, escaped, or only used to choose between fixed values before it reaches the sink.',
        hops,
      };
    }

    // The sanitiser's own name is not an input. `DOMPurify.sanitize(m.v)` has
    // `DOMPurify` on the line, and treating it as a value to trace leaves one
    // seed permanently unresolvable — which blocks refutation, because
    // refuting requires *every* seed to be accounted for. The result was that
    // wrapping a value in the tool's own recommended sanitiser moved the
    // finding from "likely" to "unresolved" instead of clearing it.
    const escapers = localEscapers(lines, lang);
    const seeds = identifiersIn(sinkLine, lang)
      .filter((id) => !isSanitizerCallee(id, sinkLine, lang, escapers))
      .slice(0, MAX_SEEDS);
    if (!seeds.length) return null;

    const traces = seeds.map((seed) => {
      this._steps = MAX_STEPS;
      // A sanitiser wrapped around the value *at the sink* is the ordinary way
      // this is fixed, and the backward walk cannot see it: it only inspects
      // assignment right-hand sides, so `innerHTML = `${esc(m.v)}`` looks
      // identical to `innerHTML = `${m.v}`` once you are walking `m`.
      //
      // That made the tool's own remediation not clear its own finding —
      // `DOMPurify.sanitize` is in the list below and is what the fix text
      // recommends, and wrapping the value in it left the finding untouched.
      const wrapped = sanitizedAtSink(seed, sinkLine, lang, escapers, finding.rule);
      if (wrapped) {
        return {
          verdict: 'refuted',
          rationale: `Every use of ${seed} at the sink is wrapped in ${wrapped.what}, so the value reaching it is not the caller's to shape.`,
          hops: hops.slice(),
        };
      }
      return this._walk(seed, finding.line, lines, hops.slice(), 0, finding.file, lang);
    });

    // One tainted input is enough to confirm: the sink receives a value the
    // caller shaped, whatever else it also receives.
    const tainted = traces.find((t) => t && (t.verdict === 'confirmed' || t.verdict === 'likely'));
    if (tainted) return tainted;

    // Refutation is the opposite — it requires *every* value reaching the sink
    // to be accounted for. Returning on the first safe seed is how a tracer
    // refutes `${coercedId} ... '${rawThreshold}'` by looking only at the half
    // that was coerced, which is a live injection reported as handled.
    const refuted = traces.filter((t) => t && t.verdict === 'refuted');
    if (refuted.length === seeds.length) {
      return {
        verdict: 'refuted',
        rationale: seeds.length === 1
          ? refuted[0].rationale
          : `Every value reaching the sink is accounted for: ${refuted.map((r) => r.rationale.replace(/\.$/, '')).join('; ')}.`,
        hops: dedupeHops(refuted.flatMap((r) => r.hops)),
      };
    }

    // Some input could not be resolved. Saying nothing is the only honest
    // outcome; a partial trace is not a mitigation.
    return null;
  }

  /**
   * Walk one identifier backwards through the file.
   *
   * The nearest assignment is not always the one that ran. In
   *
   *   let host = req.query.host;
   *   if (!host) host = 'localhost';
   *
   * the value is the caller's whenever they send one. So an assignment inside
   * a branch the sink is not in never settles the question: the search goes on,
   * a tainted answer wins, and "safe" needs every one of them to be safe.
   */
  /**
   * The untrusted source a piece of code reads, if any. A page's own address
   * means nothing for a server's files or requests, and `searchParams` may be
   * either, so there it counts only in a file that handles requests.
   */
  _source(text, lang, lines) {
    const onServer = /^(?:SSRF|PATH_TRAVERSAL)/.test(this._rule);
    return lang.sources.find((s) => s.re.test(text)
      && !(onServer && (s.browser || (s.serverOnly && !readsRequestUrl(text, lines))))) ?? null;
  }

  /** For a request address, only the part that picks the host. */
  _carried(expr, lang) {
    return /^SSRF/.test(this._rule) ? addressHead(expr, lang) : expr;
  }

  _walk(name, fromLine, lines, hops, depth, file, lang, useLine = fromLine) {
    if (depth >= MAX_HOPS) return null;
    // Every branch can split the search in two. Past the budget the answer is
    // "not known", which neither confirms a finding nor clears it.
    if ((this._steps -= 1) < 0) return null;

    for (let i = fromLine - 2; i >= 0; i--) {
      const line = lines[i];
      const assigned = assignmentTo(name, line, lang) ?? destructuredAcrossLines(lines, i, name);
      if (assigned === null || assigned === undefined) continue;

      const here = this._resolve(name, assigned, i, lines, hops, depth, file, lang);
      if (here && here.verdict !== 'refuted') return here;
      if (!isConditional(lines, i, useLine, lang)) return here;
      const earlier = this._walk(name, i + 1, lines, hops, depth, file, lang, useLine);
      if (earlier && earlier.verdict !== 'refuted') return earlier;
      return here && earlier ? here : null;
    }

    return this._beyondFile(name, fromLine, lines, hops, depth, file, lang);
  }

  /** What one assignment says about `name`, or null when it says nothing. */
  _resolve(name, assigned, i, lines, hops, depth, file, lang) {
    const line = lines[i];
    // `x ? 'a' : 'b'` and `TABLE[x]` pick a value. They do not carry x.
    const kept = this._carried(carriedValue(assigned, lang), lang);

    const hop = {
      line: i + 1,
      excerpt: line.trim().slice(0, 120),
      text: `${name} is assigned here`,
      file,
    };
    const path_ = [...hops, hop];

    // Cleaning one part says nothing about the rest: `Number(a) + b` still
    // carries b.
    const sanitizer = matchAny(sanitizersFor(lang, this._rule), kept) || allowlisted(assigned, lang);
    const rhs = sanitizer ? withoutCleaned(kept, lang, this._rule) : kept;
    if (sanitizer && (allowlisted(assigned, lang) || (!this._source(rhs, lang, lines) && remainingInputs(rhs, lang).length === 0))) {
      return {
        verdict: 'refuted',
        rationale: `${name} is the result of ${sanitizer.what} on the path to the sink, so the value reaching it is not the caller's to shape.`,
        hops: path_,
      };
    }

    // A call's return value is not its arguments. `const rows = await
    // db.query(sql, req.params.id)` assigns what the database gave back, and
    // reading the request inside the parentheses as the origin of `rows`
    // confirms a finding about data the caller never controlled. That shape
    // -- `const x = await something(req...)` -- is one of the most common
    // lines in any web application.
    //
    // Transforms are the exception: JSON.parse and its neighbours return
    // their input in another form, so taint really does pass through them.
    const source = this._source(rhs, lang, lines);
    if (source && sourceOnlyInsideOpaqueCall(rhs, source.re)) {
      return null;
    }
    if (source) {
      return {
        verdict: source.ceiling || 'confirmed',
        rationale: `${name} is assigned from ${source.what} and reaches the sink without validation on that path.${ceilingNote(source)}`,
        hops: path_,
      };
    }

    if (lang.literal.test(rhs)) {
      return {
        verdict: 'refuted',
        rationale: `${name} resolves to a literal written into the source, so no caller controls the value reaching the sink.`,
        hops: path_,
      };
    }

    // `x === 'desc' ? 'DESC' : 'ASC'`: only fixed values are left, and no call.
    if (rhs !== assigned && !/[\w$\])]\s*\(/.test(stripStrings(rhs)) && !this._source(rhs, lang, lines) && remainingInputs(rhs, lang).length === 0) {
      return {
        verdict: 'refuted',
        rationale: `${name} is one of the fixed values written on that line, so the caller can only choose between them.`,
        hops: path_,
      };
    }

    // `x = x.slice(0, 200)` or `x = ok ? x : ''` keeps the value it had, so
    // the answer is further up. Other values mixed in can taint it, and
    // while they are unread it cannot be called safe.
    const ids = identifiersIn(rhs, lang);
    if (ids.includes(name)) {
      const others = ids.filter((id) => id !== name && !new RegExp(`\\.${id.replace(/\$/g, '\\$')}\\b`).test(rhs)).slice(0, 2);
      for (const other of others) {
        const mixed = this._walk(other, i + 1, lines, path_, depth + 1, file, lang);
        if (mixed && mixed.verdict !== 'refuted') return mixed;
      }
      const earlier = this._walk(name, i + 1, lines, path_, depth + 1, file, lang);
      return others.length && earlier?.verdict === 'refuted' ? null : earlier;
    }

    // The value came from another identifier — keep walking that one. In
    // `base64.b64decode(data)` that is the argument, not the module.
    const callee = rhs.match(/^\s*(?:await\s+)?([\w$.]+)\s*\(/)?.[1];
    const owner = callee && PASSTHROUGH_CALL.test(callee) ? callee.split('.')[0] : null;
    const next = ids.find((id) => id !== name && id !== owner);
    if (next) return this._walk(next, i + 1, lines, path_, depth + 1, file, lang);

    return null;
  }

  /** `name` has no assignment above: a parameter, or something not visible. */
  _beyondFile(name, fromLine, lines, hops, depth, file, lang) {
    if (lang.id === 'py' && typedAsNumber(lines, fromLine, name)) {
      return { verdict: 'refuted', rationale: `${name} is declared as a number, and the framework rejects anything else.`, hops };
    }
    const route = routeParameter(lines, fromLine, name, lang);
    if (route) {
      return {
        verdict: 'confirmed',
        rationale: `${name} is ${route.what} and reaches the sink without validation.`,
        hops: [...hops, { line: route.line, excerpt: (lines[route.line - 1] || '').trim().slice(0, 120), text: `${name} arrives from outside here`, file }],
      };
    }

    // An inline arrow handed straight to an iterator is not a function
    // boundary worth spending the one hop on. `arr.forEach(x => f(x))` and
    // `arr.forEach(f)` describe the same flow, and one of them was traceable
    // while the other was not purely because of how it was written.
    const shimmed = iteratorArrowReceiver(lines, fromLine, name, lang);
    if (shimmed) {
      const hop = {
        line: shimmed.line,
        excerpt: (lines[shimmed.line - 1] || '').trim().slice(0, 120),
        text: `${name} is each ${truncate(shimmed.receiver, 40)} in turn`,
        file,
      };
      const [next] = identifiersIn(shimmed.receiver, lang);
      if (next && next !== name) {
        return this._walk(next, shimmed.line, lines, [...hops, hop], depth, file, lang);
      }
    }

    // Not defined in this file. If it is a parameter of the enclosing function,
    // the value was handed in from somewhere, and that somewhere is knowable.
    return this._walkIntoCallers(name, fromLine, lines, hops, depth, file, lang);
  }

  // ── Across the function boundary ─────────────────────────────────────────

  /**
   * Continue the trace in whoever called the function this value is a parameter
   * of. This is where real handler code lives: `req.query.threshold` is passed
   * into a DAO three files away, and a tracer that stops at the parameter list
   * abstains on the majority of genuine findings.
   */
  _walkIntoCallers(name, fromLine, lines, hops, depth, file, lang) {
    if (depth > 0) return null;                       // one boundary, not a call tree

    // Innermost first, so the closest function that actually declares this
    // parameter wins when nested scopes share a name.
    const scopes = enclosingFunctions(lines, fromLine, file, lang);
    const enclosing = scopes.find((scope) => scope.name && scope.params.includes(name));
    if (!enclosing) return null;                      // not a parameter; genuinely unknown

    const index = enclosing.params.indexOf(name);
    const sites = this._callSites(enclosing.name, enclosing.file);
    if (!sites.length) return null;

    const verdicts = [];

    for (const site of sites) {
      const argument = site.args[index];
      if (argument === undefined) return null;        // arity mismatch: not the same function

      const callerLines = this._read(site.file, this._fileCache);
      if (!callerLines) return null;

      // A caller may be in another language entirely — a Python worker invoked
      // from a Node script shares a name and nothing else. Read the caller with
      // its own vocabulary rather than the callee's.
      const callerLang = languageFor(site.file);
      if (!callerLang) return null;

      const hop = {
        line: site.line,
        excerpt: (callerLines[site.line - 1] || '').trim().slice(0, 120),
        text: `${enclosing.name} is called here with ${truncate(argument, 40)}`,
        file: site.file,
      };

      // Sanitizer before source, and not the other way round: an argument like
      // `parseInt(req.query.threshold, 10)` contains an untrusted source and is
      // still not attacker-shaped. Checking the source first reports every
      // sanitized call site as tainted.
      if (matchAny(sanitizersFor(lang, this._rule), argument) || lang.literal.test(argument)) {
        verdicts.push({
          verdict: 'refuted',
          rationale: `${name} is the ${ordinal(index + 1)} argument to ${enclosing.name}, and every call site passes a value the caller does not control.`,
          hops: [...hops, hop],
        });
        continue;
      }

      const source = this._source(argument, lang, callerLines);
      if (source) {
        verdicts.push({
          verdict: source.ceiling || 'confirmed',
          rationale: `${name} is the ${ordinal(index + 1)} argument to ${enclosing.name}, passed from ${source.what} at the call site, and reaches the sink without validation.${ceilingNote(source)}`,
          hops: [...hops, hop],
        });
        continue;
      }

      // The argument is itself an identifier — resolve it in the caller.
      const [argName] = identifiersIn(argument, callerLang);
      if (!argName) return null;

      const traced = this._walk(argName, site.line, callerLines, [...hops, hop], depth + 1, site.file, callerLang);
      if (!traced) return null;                       // one unresolved caller ends it
      verdicts.push(traced);
    }

    if (!verdicts.length) return null;

    // Same rule as a sink with several inputs: one tainted caller is enough to
    // confirm, and refutation requires every call site to be safe.
    const tainted = verdicts.find((v) => v.verdict === 'confirmed' || v.verdict === 'likely');
    if (tainted) return tainted;
    if (verdicts.every((v) => v.verdict === 'refuted')) return verdicts[0];
    return null;
  }

  /** Call sites of a function, excluding its own definition. */
  _callSites(name, definedIn) {
    if (!this._callIndex) this._callIndex = buildCallIndex(this._fileList, this._rootPath, this._fileCache);

    const sites = (this._callIndex.get(name) || []).filter((site) => site.line !== undefined);
    if (!sites.length || sites.length > MAX_CALL_SITES) return [];

    // A common name matched by name alone says nothing about *this* function.
    // Require the caller to import the file that defines it.
    if (AMBIGUOUS_NAME.has(name)) {
      return sites.filter((site) => site.file === definedIn || importsFrom(this._read(site.file, this._fileCache), definedIn));
    }
    return sites;
  }
}

// =============================================================================
// SYNTAX HELPERS
// =============================================================================

/**
 * Whether the assignment on line index `at` may not have run by `useLine`: it
 * is guarded on its own line, or sits in a block that closed before the use.
 */
function isConditional(lines, at, useLine, lang) {
  const line = lines[at] || '';
  if (lang.scope === 'indent') {
    if (/^\s*(?:if|elif|else|except|for|while|with|try)\b.*:\s*\S/.test(line)) return true;
    const own = indentOf(line);
    for (let k = at + 1; k < useLine; k++) {
      const next = lines[k] || '';
      if (next.trim() && !lang.comment.test(next) && indentOf(next) < own) return true;
    }
    return false;
  }
  if (/\b(?:if|else|catch|case|for|while)\b[^;]*[\s){][\w$.]+\s*=(?!=)|&&\s*\(?\s*[\w$]+\s*=(?!=)/.test(line)) return true;
  let depth = 0;
  for (let k = at + 1; k < useLine; k++) {
    for (const c of stripStrings(lines[k] || '')) {
      if (c === '{') depth++;
      else if (c === '}' && --depth < 0) return true;
    }
  }
  return false;
}

/**
 * The part of an expression whose value is kept. A condition decides between
 * values and a key looks one up, so a request value there is not passed on.
 */
function carriedValue(expr, lang) {
  // One `?` for each value: `ids.map(() => '?')`, `",".join("?" for _ in ids)`,
  // `"?" * len(ids)`. How many there are is the caller's, what they say is not.
  let text = String(expr)
    .replace(/[\w$.]+\.map\(\s*\([^()]*\)\s*=>\s*(?:'(?:\?|%s)'|"(?:\?|%s)"|`[$:]\$\{\s*\w+\s*(?:\+\s*\w+\s*)?\}`)\s*\)/g, '0')
    .replace(/(["'])[,\s]*(?:\?|%s)[,\s]*\1\s*(?:for\s+\w+\s+in\s+[\w.]+|\*\s*len\([\w.]+\))/g, '0')
    .replace(/\[\s*(["'])(?:\?|%s)\1\s*\]\s*\*\s*len\([\w.]+\)/g, '0');
  if (lang.id === 'py') {
    text = text.replace(/\bif\b(?:(?!\bif\b).)*?\belse\b/g, ',');
  } else {
    text = dropConditions(text);
  }
  const compared = /[\w$.]+(?:\[[^\]]*\]|\([^()]*\))?\s*(?:===?|!==?)\s*(?:'[^']*'|"[^"]*"|[\w$.]+)/g;
  text = text.replace(compared, 'true');
  // `TABLE[req.query.x]`, but not `req.query['x']`, whose value is the caller's.
  return text.replace(/(?<![\w$.])([A-Za-z_$][\w$]*)\[([^\][]*(?:\[[^\]]*\])?[^\][]*)\]/g, (all, owner, key) => (
    // An upper-case name is a table written in the code: only its values come out.
    /^[A-Z][A-Z0-9_]+$/.test(owner) && !/^(?:ENV|ARGV)$/.test(owner) ? '0'
      : /^(?:req|request|event|ctx)$/.test(owner) || !lang.sources.some((s) => s.re.test(key)) ? all : `${owner}[0]`))
    .replace(/(?<![\w$.])(?!(?:req|request|event|ctx)\.)([A-Za-z_$][\w$]*(?:\.[\w$]+)+)\[([^\][]*)\]/g, (all, owner, key) => (
      lang.sources.some((s) => s.re.test(key)) ? `${owner}[0]` : all))
    .replace(/(?<![\w$.])[A-Z][A-Z0-9_]+\.get\s*\([^()]*\)/g, (all) => (/^(?:ENV|ARGV|GET|POST|COOKIES|META|FILES|REQUEST)\./.test(all) ? all : '0'));
}

/** The cleaning steps that mean something for this rule. HTML escaping does not make a shell command safe. */
function sanitizersFor(lang, rule) {
  return (lang.sanitizers || []).filter((s) => !s.fits || !rule || s.fits.test(rule));
}

/**
 * The part of a URL expression that picks the host. In `${BASE}/u/${id}` that
 * is BASE, and in `https://api.example.com/${id}` nothing does.
 */
function addressHead(expr, lang) {
  let text = String(expr).trim().replace(/^(?:await\s+)?new\s+URL\s*\(\s*([\s\S]*)\)(?:\.\w+(?:\(\))?)?;?$/, (all, args) => {
    const parts = args.split(/,(?![^([{]*[)\]}])/);
    return parts.length > 1 && parts[1].trim() ? parts[1] : parts[0];
  });
  const quoted = text.match(/^[rbuf]*(["'`])([\s\S]*)$/i);
  if (quoted) {
    // Text up to the first value. A scheme alone leaves the host open.
    const interpolates = quoted[1] === '`' || /^[rbu]*f/i.test(text) ? (lang.id === 'py' ? '{' : '${') : null;
    const end = quoted[2].indexOf(quoted[1]);
    const hole = interpolates ? quoted[2].indexOf(interpolates) : -1;
    const fixed = quoted[2].slice(0, hole >= 0 && (end < 0 || hole < end) ? hole : end < 0 ? undefined : end);
    if (!/^(?:[a-z][a-z0-9+.-]*:\/\/)?[^/?#]*$/i.test(fixed) || /^\w+:\/\/[^/]+:\d+$/.test(fixed)) return "'fixed'";
    if (hole >= 0 && (end < 0 || hole < end)) {
      const close = quoted[2].indexOf('}', hole);
      return quoted[2].slice(hole + interpolates.length, close < 0 ? undefined : close);
    }
    text = quoted[2].slice(end + 1).replace(/^\s*\+/, '');
    return text.trim() ? addressHead(text, lang) : "'fixed'";
  }
  return text.split(/\s\+\s/)[0];
}

const CHECK_RE = /valid|allow|safe|check|verif|assert|sanit|startswith|is_?relative|relpath|commonpath|['"]\.\.|\.(?:test|match|includes|has|get)\s*\(|\bre\.(?:match|fullmatch)|\bnot\s+in\b|\bin\s+[A-Z_]{3,}|===|!==|==|!=/i;

/** The line, if any, between the request and the call that looks like a check on the value. */
function checkedOnTheWay(trace, lines, finding) {
  const names = [...new Set([
    ...trace.hops.map((h) => h.text.match(/^([\w$]+) (?:is|arrives)/)?.[1]),
    ...(finding.traceText.match(/[A-Za-z_$][\w$]*/g) || []),
  ].filter((n) => n && !/^(?:path|os|fs|join|resolve|req|res|request|str|String|URL|new)$/.test(n)))];
  if (!names.length) return null;
  const word = new RegExp(`(?<![\\w$])(?:${names.map((n) => n.replaceAll('$', '\\$')).join('|')})(?![\\w$])`);
  const here = trace.hops.filter((h) => h.file === finding.file).map((h) => h.line);
  const from = trace.hops.some((h) => h.file !== finding.file) ? finding.line - 40 : Math.min(...here);
  const code = (l) => l.replace(/(?:\/\/|(?<=\s)#).*$/, '').replace(/typeof\s+[\w$.]+\s*[!=]==?\s*['"]\w+['"]/g, '')
    .replace(/[\w$.]+\s*[!=]==?\s*(?:null|undefined|None|''|"")/g, '').replace(/\b(?:query|args|params|form|headers|searchParams|environ)\.get\s*\(/g, '(');
  for (let i = Math.max(from, 1); i < finding.line; i++) {
    const line = code(lines[i - 1] || '');
    if (word.test(line) && CHECK_RE.test(line)) return i;
  }
  return null;
}

/** A check against a fixed list, which decides the value without wrapping it. */
function allowlisted(expr, lang) {
  return lang.sanitizers.find((s) => /allowlist/.test(s.what) && s.re.test(expr)) || null;
}

/** An expression with every cleaned call replaced by a plain value. */
function withoutCleaned(expr, lang, rule) {
  let text = String(expr);
  for (const { re, what } of sanitizersFor(lang, rule)) {
    if (/allowlist/.test(what)) continue;
    for (let guard = 0; guard < 20; guard++) {
      const hit = re.exec(text);
      const open = hit ? text.indexOf('(', hit.index) : -1;
      const close = open === -1 ? -1 : matchingParen(text, open);
      if (close === -1) break;
      const start = hit.index - /[\w$.]*$/.exec(text.slice(0, hit.index))[0].length;
      text = `${text.slice(0, start)}0${text.slice(close + 1)}`;
    }
  }
  return text;
}

/** Names an expression still reads, without property names or string contents. */
function remainingInputs(expr, lang) {
  return identifiersIn(expr, lang).filter((id) => new RegExp(`(?<![.\\w$])${id.replaceAll('$', '\\$')}(?![\\w$])`).test(stripStrings(expr)
    + [...expr.matchAll(/\$?\{([^{}]*)\}/g)].map((m) => ` ${stripStrings(m[1])}`).join('')));
}

/**
 * A line of code with the parts removed that carry nothing of the caller's:
 * values that are cleaned, conditions, and keys that look something up.
 */
export function liveInput(line, file, rule) {
  const lang = languageFor(file);
  if (!lang) return line;
  // `ALLOWED.has(x) ? x : 'a'` is a fixed choice when both x are the same.
  const text = String(line).replace(/\bALLOW(?:ED|LIST)?\w*\.(?:includes|has)\s*\(\s*([^()]+?)\s*\)\s*\?\s*\1(?=\s*:)/gi, '0');
  return withoutCleaned(carriedValue(text, lang), lang, rule);
}

/** Remove `cond ?` from each ternary, leaving both results. */
function dropConditions(text) {
  const starts = [0];
  const stack = [];          // open quote or bracket
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const top = stack.at(-1);
    if (top === '"' || top === "'" || top === '`') {
      out += c;
      if (c === '\\') out += text[++i] ?? '';
      else if (c === top) stack.pop();
      else if (top === '`' && c === '$' && text[i + 1] === '{') { out += text[++i]; stack.push('{'); starts.push(out.length); }
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { stack.push(c); out += c; continue; }
    if ('([{'.includes(c)) { stack.push(c); out += c; starts.push(out.length); continue; }
    if (')]}'.includes(c)) { stack.pop(); if (starts.length > 1) starts.pop(); out += c; continue; }
    if (c === ',') { out += c; starts[starts.length - 1] = out.length; continue; }
    if (c === '?' && text[i + 1] === '?') { out += '??'; i++; continue; }
    if (c === '?' && text[i + 1] !== '.') { out = out.slice(0, starts.at(-1)); continue; }
    out += c;
  }
  return out;
}

const HANDLES_REQUESTS = /\b(?:req|request)\.(?:url|nextUrl)\b|\bcreateServer\s*\(|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|loader|action)\b/;

/** `u.searchParams` is the caller's when `u` was built from the request. */
function readsRequestUrl(text, lines) {
  if (!lines.some((l) => HANDLES_REQUESTS.test(l))) return false;
  const name = text.match(/([A-Za-z_$][\w$]*)\.searchParams\b/)?.[1];
  if (!name || /^(?:req|request|nextUrl)$/.test(name)) return true;
  const built = lines.map((l) => l.split(`${name} = new URL(`)[1]).filter(Boolean);
  return built.length === 0 || built.some((l) => /\b(?:req|request)\b/.test(l));
}

/** Whether a Python route declares `name: int`. FastAPI turns away other values. */
function typedAsNumber(lines, fromLine, name) {
  const typed = new RegExp(`(?:^|[(,\\s])${name}\\s*:\\s*(?:int|float|bool)\\b`);
  for (let i = fromLine - 1; i >= 0 && i > fromLine - 60; i--) {
    if (!/^\s*(?:async\s+)?def\s/.test(lines[i])) continue;
    const signature = lines.slice(i, i + 15).join('\n').split(/\)\s*(?:->[^:]*)?:/)[0];
    return typed.test(signature) && lines.slice(Math.max(0, i - 6), i).some((l) => ROUTE_DECORATOR.test(l));
  }
  return false;
}

/** Python route decorators: Flask, FastAPI, Starlette, Sanic and similar. */
const ROUTE_DECORATOR = /^\s*@[\w.]+\.(?:get|post|put|patch|delete|route|websocket|api_route)\s*\(/;

/**
 * Whether `name` is a parameter a framework fills from the request: a Python
 * route function, a Next.js route handler, or a socket message handler.
 */
function routeParameter(lines, fromLine, name, lang) {
  const word = new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}(?![\\w$])`);
  if (lang.id === 'py') {
    let inner = indentOf(lines[fromLine - 1] || '');
    for (let i = fromLine - 2; i >= 0; i--) {
      if (!/^\s*(?:async\s+)?def\s/.test(lines[i] || '') || indentOf(lines[i]) >= inner) continue;
      inner = indentOf(lines[i]);
      const head = lines.slice(i, i + 20).join('\n').match(/\(([\s\S]*?)\)\s*(?:->[^:\n]+)?:/)?.[1] ?? '';
      const param = splitTopLevel(head).find((p) => word.test(p.split(/[:=]/)[0]));
      // The framework's own objects. `request.args` is a source, `request.user` is not.
      if (!param || /^\s*(?:self|cls|request|response|websocket|background_tasks)\b/.test(param)) { if (param) return null; continue; }
      const decorators = [];
      for (let k = i - 1; k >= 0 && k >= i - 10 && (lines[k] || '').trim(); k--) decorators.push(lines[k]);
      const route = decorators.find((d) => ROUTE_DECORATOR.test(d));
      // A number, an id or an injected dependency is not text the caller wrote.
      if (!route || /:\s*(?:Optional\[)?(?:int|float|bool|UUID|date|datetime)\b|\bDepends\s*\(|\bSession\b/.test(param)
        || new RegExp(`<(?:int|float|uuid):${name}>`).test(route)) return null;
      return { line: i + 1, what: 'a parameter of a route, filled from the request' };
    }
    return null;
  }
  for (const scope of openers(lines, fromLine)) {
    const line = lines[scope];
    const handler = line.match(/export\s+(?:async\s+)?(?:function\s+|const\s+)(?:GET|POST|PUT|PATCH|DELETE)\b[^(]*\(([^)]*)\)/);
    if (handler && word.test(handler[1])) return { line: scope + 1, what: 'a route handler parameter, filled from the request' };
    const sockets = line.matchAll(/\b(?:socket|ws|io|client|conn|connection|s)\.on\s*\(\s*['"`][\w:.-]+['"`]\s*,\s*(?:async\s*)?\(?([^)=]*)\)?\s*=>/g);
    if ([...sockets].some((m) => word.test(m[1])) && lines.some((l) => /socket\.io|\bio\.on\s*\(|WebSocketServer/.test(l))) {
      return { line: scope + 1, what: 'a message sent by a connected client' };
    }
  }
  return null;
}

/** Indexes of the lines above whose block still holds `lineNum`, and that line. */
function openers(lines, lineNum) {
  const found = [lineNum - 1];
  let depth = 0;
  for (let i = lineNum - 2; i >= 0; i--) {
    depth += bracketDelta(stripStrings(lines[i] || ''));
    if (depth > 0) { found.push(i); depth = 0; }
  }
  return found;
}

/**
 * An inline arrow passed to an iterator, whose parameter list contains `name`.
 *
 * The receiver stands in for the parameter: each element of it is what the
 * arrow is called with. Only JavaScript has this shape; Python's comprehensions
 * and lambdas are a separate question and get no answer here rather than a
 * JavaScript-shaped guess.
 *
 * The search window is deliberately short. An arrow more than a few lines above
 * the value is as likely to be a sibling callback as an enclosing one, and a
 * wrong receiver is a trace into unrelated code.
 */
const ITERATOR_ARROW = /([\w$.[\]'"]+)\s*\.\s*(?:forEach|map|flatMap|filter|find|some|every|sort|reduce)\s*\(\s*(?:async\s*)?\(?\s*([^)=]*?)\s*\)?\s*=>/;

const ARROW_WINDOW = 10;

function iteratorArrowReceiver(lines, fromLine, name, lang) {
  if (lang.id !== 'js') return null;

  for (let i = fromLine - 1; i >= 0 && i >= fromLine - 1 - ARROW_WINDOW; i--) {
    const match = (lines[i] || '').match(ITERATOR_ARROW);
    if (!match) continue;
    if (!splitParams(match[2], lang).includes(name)) continue;
    return { receiver: match[1], line: i + 1 };
  }
  return null;
}

/**
 * Ways a one-line escaper gets a name. Deliberately looser than
 * `lang.functionDefs`, which requires parenthesised parameters — `const esc =
 * s => …` has none, and that is the common shape.
 */
const ESCAPER_DEFS = [
  /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/,
  /function\s+([A-Za-z_$][\w$]*)\s*\(/,
  /^\s*([A-Za-z_$][\w$]*)\s*[:(]/,
];

/**
 * Escaping helpers defined in this file, found by shape rather than by name.
 *
 * Projects write their own one-line escaper and call it `esc`, `e`, `h` or
 * anything else, so a name list cannot find them. What they have in common is a
 * `.replace()` over a character class holding the HTML metacharacters. That is
 * specific enough to be safe: a replace over `[&<>"\']` is an escaper or it is
 * nothing.
 *
 * Without this, a project that fixed an XSS with its own helper kept seeing the
 * finding, which teaches people to ignore the tool.
 */
function localEscapers(lines, lang = LANGUAGES.js) {
  const found = [];
  const seen = new Set();
  for (const line of lines || []) {
    if (!/\.replace\s*\(/.test(line)) continue;
    // At least two HTML metacharacters inside a character class.
    const cls = line.match(/\[([^\]]*)\]/);
    if (!cls) continue;
    const metas = ['&', '<', '>', '"', "'"].filter((c) => cls[1].includes(c));
    if (metas.length < 2) continue;

    // Not `lang.functionDefs`: those require parenthesised parameters, and the
    // single most common way to write one of these is `const esc = s => …`.
    for (const def of ESCAPER_DEFS) {
      const m = line.match(def);
      if (!m || !m[1] || seen.has(m[1])) continue;
      seen.add(m[1]);
      found.push({
        re: new RegExp(`\\b${m[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`),
        what: `${m[1]}(), an escaping helper defined in this file`,
      });
    }
  }
  return found;
}

/**
 * Is every occurrence of `name` on the sink line inside a sanitiser call?
 *
 * "Every" is the whole point. In `` `${esc(m.a)} ${m.b}` `` the identifier `m`
 * appears twice and only one is wrapped, so the line is still a finding —
 * returning true on the first safe occurrence is how a tracer refutes a live
 * injection by looking at the half that was handled.
 *
 * Returns the matched sanitiser, or null.
 */
function sanitizedAtSink(name, sinkLine, lang = LANGUAGES.js, extra = [], rule = '') {
  if (!sinkLine || !name) return null;

  const spans = [];
  let matched = null;
  for (const sanitizer of [...sanitizersFor(lang, rule), ...extra]) {
    const re = new RegExp(sanitizer.re.source, sanitizer.re.flags.includes('g')
      ? sanitizer.re.flags
      : `${sanitizer.re.flags}g`);
    let hit;
    while ((hit = re.exec(sinkLine)) !== null) {
      const open = sinkLine.indexOf('(', hit.index);
      if (open === -1) break;
      const close = matchingParen(sinkLine, open);
      if (close === -1) break;
      spans.push([open + 1, close]);
      matched = matched || sanitizer;
      if (re.lastIndex <= hit.index) re.lastIndex = hit.index + 1;
    }
  }
  if (!spans.length) return null;

  const occurrences = [];
  const word = new RegExp(`\\b${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'g');
  let found;
  while ((found = word.exec(sinkLine)) !== null) occurrences.push(found.index);
  if (!occurrences.length) return null;

  const covered = occurrences.every((at) => spans.some(([from, to]) => at >= from && at < to));
  return covered ? matched : null;
}

/**
 * Is `name` only ever the thing *doing* the sanitising on this line, rather
 * than a value being sanitised?
 */
function isSanitizerCallee(name, sinkLine, lang = LANGUAGES.js, extra = []) {
  const callee = [];
  for (const sanitizer of [...(lang.sanitizers || []), ...extra]) {
    const re = new RegExp(sanitizer.re.source, sanitizer.re.flags.includes('g')
      ? sanitizer.re.flags
      : `${sanitizer.re.flags}g`);
    let hit;
    while ((hit = re.exec(sinkLine)) !== null) {
      callee.push([hit.index, hit.index + hit[0].length]);
      if (re.lastIndex <= hit.index) re.lastIndex = hit.index + 1;
    }
  }
  if (!callee.length) return false;

  const word = new RegExp(`\\b${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'g');
  const occurrences = [];
  let found;
  while ((found = word.exec(sinkLine)) !== null) occurrences.push(found.index);
  if (!occurrences.length) return false;

  return occurrences.every((at) => callee.some(([from, to]) => at >= from && at < to));
}

/** Index of the `)` closing the `(` at `open`, or -1. Skips quoted text. */
function matchingParen(text, open) {
  let depth = 0;
  let quote = null;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\\') { i++; continue; }
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    if (c === '(') depth++;
    else if (c === ')') { depth--; if (depth === 0) return i; }
  }
  return -1;
}

/** Merge hop lists from several seeds, keeping each line once and in order. */
/** Say why a traced flow stops short of confirmed. */
function ceilingNote(source) {
  return source.ceiling && source.because ? ` ${source.because}` : '';
}

function dedupeHops(hops) {
  const seen = new Set();
  return hops
    .filter((hop) => (seen.has(hop.line) ? false : seen.add(hop.line)))
    .sort((a, b) => a.line - b.line);
}

/**
 * Calls whose return value derives from their arguments. Everything else is a
 * barrier this pass cannot see through, and a barrier it cannot see through is
 * not a path it may confirm.
 */
const PASSTHROUGH_CALL = /\b(?:JSON\.parse|Object\.fromEntries|decodeURI(?:Component)?|unescape|atob|Buffer\.from|String|toString|trim|slice|substring|substr|split|join|concat|replace|toLowerCase|toUpperCase|normalize|json|loads|str|b64decode|unquote(?:_plus)?|bytes|strip|encode|decode|path\.(?:resolve|abspath|realpath|normpath|expanduser)|Path)\s*$/;

/**
 * True when the only place an untrusted source appears is inside the arguments
 * of a call whose return value is what gets assigned.
 *
 * The source in `req.query.get('id')` is the receiver, and the call returns
 * part of it, so that still counts as a path. The source in
 * `db.query(sql, req.params.id)` is an argument, and what comes back is the
 * database's answer.
 */
function sourceOnlyInsideOpaqueCall(rhs, sourceRe) {
  const call = String(rhs).match(/^\s*(?:await\s+)?([\w$.[\]'"]+)\s*\(/);
  if (!call) return false;

  const callee = call[1];
  // The source is part of what is being called, not what is passed to it.
  if (sourceRe.test(callee)) return false;
  // A transform hands its argument back in another shape.
  if (PASSTHROUGH_CALL.test(callee)) return false;

  return true;
}

function matchAny(patterns, text) {
  return patterns.find((p) => p.re.test(text)) || null;
}

const KEYWORD = new Set([
  'const', 'let', 'var', 'function', 'return', 'await', 'async', 'new', 'typeof',
  'if', 'else', 'for', 'while', 'true', 'false', 'null', 'undefined', 'this',
  'try', 'catch', 'throw', 'class', 'extends', 'import', 'from', 'export', 'default',
]);

/**
 * Identifiers a line reads, in the order they matter.
 *
 * Order is the whole trick. In `db.raw(`SELECT ... ${userId}`)` the only
 * identifier worth walking is the one inside the interpolation; the words
 * SELECT and FROM are prose inside a string, and seeding from them wastes the
 * walk and returns nothing. So: interpolations first, then call arguments, and
 * string contents never.
 */
function identifiersIn(line, lang = LANGUAGES.js) {
  // Everything left of the assignment is where the value lands, not where it
  // came from. `document.body.innerHTML = "<b>" + user` has one input and three
  // words that only name the sink; seeding from those costs nothing when
  // confirming, because one tainted seed is enough, and silently blocks every
  // refutation, because that requires all of them to resolve. An assignment
  // sink could therefore never be refuted.
  const body = line.replace(ASSIGNMENT_TARGET, '');

  // Only an f-string interpolates in Python. Reading `{...}` out of a plain
  // string would turn a dict literal or a format placeholder into an
  // identifier to chase.
  const interpolates = lang.id !== 'py' || /\bf['"]/.test(body);
  const interpolated = interpolates
    ? [...body.matchAll(new RegExp(lang.interpolation.source, 'g'))].map((m) => stripStrings(m[1])).join(' ')
    : '';
  const scope = interpolated || stripStrings(body);

  const names = [];
  for (const match of scope.matchAll(/\b([A-Za-z_$][\w$]*)\b(?!\s*\()/g)) {
    const name = match[1];
    if (KEYWORD.has(name) || names.includes(name)) continue;
    names.push(name);
  }
  return names;
}

/**
 * A leading assignment target, including a declaration keyword and compound
 * operators. Deliberately does not match `==`, `===`, `=>`, or `!=`.
 */
const ASSIGNMENT_TARGET = /^\s*(?:(?:const|let|var)\s+)?[\w$.[\]'"]+(?:\s*[+\-*/|&?]{1,2})?\s*=(?!=|>)\s*/;

/** Remove quoted text so words inside a message are never mistaken for values. */
function stripStrings(text) {
  return text
    // In one pass, so the quotes in "id = '" + id + "'" do not pair up wrongly.
    .replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`$\\]|\\.|\$(?!\{))*`/g, (s) => s[0] + s[0]);
}

/**
 * The right-hand side when `name` sits alone on a line inside a destructuring
 * that spans several lines:
 *
 *   const {
 *     threshold
 *   } = req.query;
 *
 * Formatters produce this constantly, and a single-line matcher walks straight
 * past it — which is how a trace loses the tainted half of a NodeGoat handler
 * and reports nothing at all.
 */
function destructuredAcrossLines(lines, index, name) {
  const bare = new RegExp(`^\\s*${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*,?\\s*$`);
  if (!bare.test(lines[index] || '')) return null;

  // The opener must be a declaration, not an object literal being built.
  let opened = false;
  for (let i = index - 1; i >= 0 && i >= index - 6; i--) {
    const line = lines[i] || '';
    if (/(?:const|let|var)\s*\{\s*$/.test(line)) { opened = true; break; }
    if (line.trim() && !/^[\s\w$,]*$/.test(line.trim())) return null;
  }
  if (!opened) return null;

  for (let i = index + 1; i < lines.length && i <= index + 10; i++) {
    const closing = (lines[i] || '').match(/^\s*\}\s*=\s*(.+?);?\s*$/);
    if (closing) return closing[1];
    if (/[^\s\w$,]/.test(lines[i] || '')) return null;
  }
  return null;
}

/**
 * The right-hand side if this line assigns to `name`, otherwise null.
 * Handles declarations, bare reassignment, and object destructuring.
 */
function assignmentTo(name, line, lang = LANGUAGES.js) {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  if (lang.id === 'py') {
    // `name = expr`, with an optional annotation. Python has no declaration
    // keyword, so the bare form is the only form.
    const assigned = line.match(new RegExp(`^\\s*${escaped}\\s*(?::[^=]+)?=\\s*(.+?)\\s*$`));
    if (assigned && !assigned[1].startsWith('=')) return assigned[1];

    // Tuple unpacking: `a, b = expr`. The whole right-hand side is returned,
    // which is imprecise but never claims more than it saw.
    const unpacked = line.match(new RegExp(`^\\s*(?=[^=]*\\b${escaped}\\b)[\\w\\s,()*]+=\\s*(.+?)\\s*$`));
    if (unpacked) return unpacked[1];

    // `for name in expr:` binds too.
    const loop = line.match(new RegExp(`\\bfor\\s+(?=[^:]*\\b${escaped}\\b)[\\w\\s,]+\\s+in\\s+(.+?):\\s*$`));
    if (loop) return loop[1];

    return null;
  }

  const declaration = line.match(new RegExp(`(?:const|let|var)\\s+${escaped}\\s*(?::[^=]+)?=\\s*(.+?);?\\s*$`));
  if (declaration) return declaration[1];

  // Also inside `if (...) x = y;`, `try { x = y; }` and `x += y`.
  const reassignment = line.match(new RegExp(`(?:^|[;{)&|(]|\\belse\\b)\\s*${escaped}\\s*(\\+|\\|\\||\\?\\?|&&)?=(?![=>])\\s*([^;]+?)\\s*(?:;.*|\\}.*)?$`));
  if (reassignment) return reassignment[1] ? `${name} ${reassignment[1]} ${reassignment[2]}` : reassignment[2];

  // const { name } = expr  /  const { other: name } = expr
  const destructured = line.match(new RegExp(`(?:const|let|var)\\s*\\{[^}]*\\b${escaped}\\b[^}]*\\}\\s*=\\s*(.+?);?\\s*$`));
  if (destructured) return destructured[1];

  return null;
}

// =============================================================================
// FUNCTION AND CALL-SITE RESOLUTION
// =============================================================================

/** Statement keywords whose parenthesised head is not a parameter list. */
const CONTROL_FLOW = new Set(['if', 'for', 'while', 'switch', 'catch', 'with', 'do', 'else']);

/** Ways a function acquires a name and a parameter list. */
const FUNCTION_DEF = [
  /(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/,
  /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/,
  /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\*?\s*\(([^)]*)\)/,
  /this\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/,
  /this\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\(([^)]*)\)/,
  /^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{/,
];

/**
 * Every function definition above `lineNum` whose body still contains it,
 * innermost first.
 *
 * All of them, not just the nearest: a value is often a parameter of an outer
 * function while the sink sits inside a nested arrow that takes none. Returning
 * only the innermost scope is why an earlier version abstained on NodeGoat's
 * `getByUserIdAndThreshold` — the sink lives in a nested `searchCriteria = () =>`,
 * and the tainted `threshold` belongs to the method wrapping it.
 *
 * Containment is checked by brace balance rather than indentation, because
 * indentation is a style and braces are the language. A definition whose braces
 * close before the target line is a sibling, not a parent, and treating one as
 * a parent is how a trace ends up in the wrong function's caller.
 */
export function enclosingFunctions(lines, lineNum, file = null, lang = LANGUAGES.js) {
  const found = [];
  const targetIndent = lang.scope === 'indent' ? indentOf(lines[lineNum - 1] || '') : 0;

  for (let i = lineNum - 1; i >= 0; i--) {
    const line = lines[i];
    if (!line) continue;

    const match = lang.functionDefs.reduce((hit, re) => hit || line.match(re), null);
    if (!match) continue;

    // `if (threshold) {` has the shape of a method shorthand. Reading it as a
    // function named "if" makes its condition look like a parameter list, and
    // the trace then goes looking for callers of `if`.
    if (KEYWORD.has(match[1]) || CONTROL_FLOW.has(match[1])) continue;

    if (!contains(lines, i, lineNum, lang, targetIndent)) continue;

    found.push({ name: match[1], params: splitParams(match[2], lang), line: i + 1, file });
  }

  return found;
}

/**
 * Does the function defined at `defIndex` still contain `lineNum`?
 *
 * Braces answer this by balance and indentation answers it by depth, and the
 * two cannot share an implementation. In Python a `def` owns every following
 * line indented further than itself, and the scope ends at the first line that
 * is not — so a target indented no further than the `def` is outside it, which
 * is what separates a parent from a sibling defined just above.
 */
function contains(lines, defIndex, lineNum, lang, targetIndent) {
  if (lang.scope === 'indent') {
    const defIndent = indentOf(lines[defIndex]);
    if (targetIndent <= defIndent) return false;

    for (let j = defIndex + 1; j < lineNum - 1; j++) {
      const line = lines[j];
      if (!line.trim() || lang.comment.test(line)) continue;
      // A line back at or above the def's own indent closed the body.
      if (indentOf(line) <= defIndent) return false;
    }
    return true;
  }

  let depth = 0;
  for (let j = defIndex; j < lineNum - 1; j++) {
    depth += bracketDelta(lines[j] || '');
    if (j > defIndex && depth <= 0) return false;
  }
  return depth > 0;
}

function indentOf(line) {
  const match = String(line).match(/^[ \t]*/);
  return match ? match[0].replace(/\t/g, '    ').length : 0;
}

function bracketDelta(line) {
  let depth = 0;
  for (const char of line) {
    if (char === '{') depth += 1;
    else if (char === '}') depth -= 1;
  }
  return depth;
}

/**
 * Parameter names in order. A destructured or rest parameter yields an empty
 * slot: the position still counts, so later parameters keep their index, but
 * nothing is claimed about what the value inside it is.
 */
function splitParams(text, lang = LANGUAGES.js) {
  const params = splitTopLevel(text);

  // `self` and `cls` are the receiver, not an argument any caller passes.
  // Dropping them rather than blanking them keeps every later parameter at the
  // index a call site will actually use: `obj.method(threshold)` puts threshold
  // at 0, while the definition lists it second.
  const positional = lang.id === 'py'
    ? params.filter((param) => !/^\s*(?:self|cls)\s*$/.test(param))
    : params;

  return positional.map((param) => {
    const cleaned = param.replace(/=[\s\S]*$/, '').replace(/:[\s\S]*$/, '').trim();
    return /^[A-Za-z_$][\w$]*$/.test(cleaned) ? cleaned : '';
  });
}

/** Split on commas that are not inside brackets, braces, parens, or quotes. */
function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let quote = null;
  let current = '';

  for (const char of String(text)) {
    if (quote) {
      current += char;
      if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"' || char === '`') { quote = char; current += char; continue; }
    if ('([{'.includes(char)) depth += 1;
    if (')]}'.includes(char)) depth -= 1;
    if (char === ',' && depth === 0) { parts.push(current.trim()); current = ''; continue; }
    current += char;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

/**
 * Where every function name is called, across the files given.
 *
 * Built from the file list the orchestrator already discovered. When none was
 * passed the index is empty rather than crawling the disk: a pass that silently
 * walks a filesystem is not a pass whose cost anyone can predict.
 */
function buildCallIndex(files, rootPath, cache) {
  const index = new Map();
  const list = (files || []).filter((f) => languageFor(f));
  if (!list.length) return index;

  for (const file of list.slice(0, MAX_INDEXED_FILES)) {
    let lines;
    if (cache.has(file)) lines = cache.get(file);
    else {
      try { lines = fs.readFileSync(file, 'utf-8').split('\n'); } catch { lines = null; }
      cache.set(file, lines);
    }
    if (!lines) continue;

    lines.forEach((line, i) => {
      // A function handed to an iterator is called with an element of what it
      // iterates, so the receiver stands in for the argument.
      for (const match of line.matchAll(ITERATION_CALL)) {
        const name = match[2];
        if (KEYWORD.has(name)) continue;
        if (!index.has(name)) index.set(name, []);
        index.get(name).push({ file, line: i + 1, args: [match[1]] });
      }

      for (const match of line.matchAll(/(?:\b|\.)([A-Za-z_$][\w$]*)\s*\(/g)) {
        const name = match[1];
        if (KEYWORD.has(name)) continue;

        // A definition is not a call. `function f(a)` and `f(a)` look alike to a
        // regex, and counting the definition as its own caller traces a
        // parameter to itself.
        const before = line.slice(0, match.index).trimEnd();
        if (/\b(?:function|class|def)$/.test(before) || /(?:const|let|var)\s+[\w$.]*\s*=?\s*$/.test(before)) continue;

        const args = splitTopLevel(argumentText(line, match.index + match[0].length));
        if (!index.has(name)) index.set(name, []);
        index.get(name).push({ file, line: i + 1, args });
      }
    });
  }

  return index;
}

/** The text between a call's parentheses, as far as this line goes. */
function argumentText(line, start) {
  let depth = 1;
  let out = '';
  for (let i = start; i < line.length; i++) {
    const char = line[i];
    if ('([{'.includes(char)) depth += 1;
    if (')]}'.includes(char)) { depth -= 1; if (depth === 0) break; }
    out += char;
  }
  return out;
}

/**
 * Whether a caller file imports the file a function is defined in.
 *
 * This is the only thing standing between a common name and a wrong trace, so
 * it has to understand the import syntax of every language traced. A
 * JavaScript-shaped test silently answers "no" for every Python caller, which
 * makes the ambiguous-name guard reject the very call sites it exists to
 * qualify — `from dao import UserDAO` begins with `from`, not `import`.
 */
const IMPORT_FORMS = [
  // import x from './dao.js'  /  const x = require('./dao')
  /^\s*(?:import\b|const\s|let\s|var\s).*(?:from\s*['"`]|require\s*\(\s*['"`])/,
  // from dao import UserDAO  /  import dao  /  from app.data.dao import X
  /^\s*(?:from\s+[\w.]+\s+import\b|import\s+[\w.]+)/,
];

function importsFrom(callerLines, definedIn) {
  if (!callerLines || !definedIn) return false;
  const base = path.basename(definedIn).replace(/\.[^.]+$/, '');
  return callerLines.some((line) =>
    IMPORT_FORMS.some((form) => form.test(line)) && line.includes(base));
}

function truncate(value, max = 60) {
  const str = String(value).trim();
  return str.length > max ? `${str.slice(0, max - 1)}…` : str;
}

function ordinal(n) {
  return ['first', 'second', 'third', 'fourth', 'fifth'][n - 1] || `${n}th`;
}
