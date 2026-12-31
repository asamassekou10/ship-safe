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

import { onlyForAdmins } from '../utils/admin-gate.js';
import fs from 'fs';
import { bodyEnd, guardOn, ONLY_A_PIECE, patternSettles, settledChoice, splitAt } from '../utils/value-guards.js';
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
      { re: /\bString\s*\(/,                                       what: 'text, which cannot hold a query operator', fits: /^NOSQL_INJECTION_DYNAMIC/ },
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
      /(?:this|exports)\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/,
      /(?:(?:const|let|var)\s+|(?:this|exports)\.)([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*=>/,
      /(?:this|exports)\.([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\s*\w*\s*\(([^)]*)\)/,
      /^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{/,
      // In a class: `private async find(term: string): Promise<User[]> {`
      /^\s*(?:\}\s*)?(?:@\w+\s+)*(?:(?:public|private|protected|static|override|readonly|async)\s+)*\*?#?([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*(?::\s*[\w$.<>[\]|&,\s{}:;'"]{1,200}?)?\s*\{/,
    ],
  },

  py: {
    id: 'py',
    extensions: ['.py', '.pyi'],
    comment: /^\s*#/,
    scope: 'indent',

    sources: [
      { re: /\brequest\.(?:args|form|json|data|values|files|cookies|headers|get_json|get_data|query_string|view_args|stream|query_params|path_params)\b/, what: 'the Flask request' },
      { re: /\brequest\.(?:match_info|rel_url|query)\b/,                                 what: 'the aiohttp request' },
      { re: /\brequest\.(?:GET|POST|FILES|COOKIES|META|body)\b/,                          what: 'the Django request' },
      { re: /\bsys\.argv\b/,              what: 'the command line', ceiling: 'likely', because: OPERATOR_CONTROLLED },
      { re: /\b(?:input|raw_input)\s*\(/,  what: 'standard input',   ceiling: 'likely', because: OPERATOR_CONTROLLED },
      { re: /\bos\.environ(?:\.get)?\b/,   what: 'the environment',  ceiling: 'likely', because: OPERATOR_CONTROLLED },
      { re: /\b(?:completion|response|message|choice)s?\.(?:content|text|message|output)\b/, what: 'model output' },
      { re: /\bawait\s+request\.(?:json|body|form|post|text|read|multipart)\s*\(/,                                what: 'the HTTP request body' },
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
/** How many callers up a value is followed. */
const MAX_BOUNDARIES = 3;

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

      const trace = this._trace({ ...finding, line: stepOf(lines, finding) }, lines, languageFor(finding.file));
      // What is left of the line once the project's own checks are read.
      if (this._opened) finding.traceText = this._opened;
      if (!trace) continue;
      if (trace.check) finding.uncheckedGuard = { line: trace.check, through: trace.through ?? null };
      // Where the value comes in decides who can send it.
      const entry = trace.hops.at(-1);
      if (/^SSRF/.test(finding.rule) && entry && onlyForAdmins(this._read(entry.file || finding.file, fileCache) ?? [], entry.line)) finding.adminOnly = true;
      for (const hop of trace.hops) hop.line = (this._read(hop.file || finding.file, fileCache)?.origin?.[hop.line - 1] ?? hop.line);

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
      lines = oneStepPerLine(fs.readFileSync(file, 'utf-8').split('\n'), languageFor(file));
    } catch { lines = null; }
    cache.set(file, lines);
    return lines;
  }

  // ── The trace ────────────────────────────────────────────────────────────

  _trace(finding, lines, lang) {
    this._rule = finding.rule;
    this._opened = null;
    if (lines[finding.line - 1] === undefined) return null;
    // Some rules name the one argument that matters. A request value in the
    // body of a `fetch` does not choose where it goes.
    const use = withoutFixedFields(finding.traceText ? this._carried(finding.traceText, lang) : lines[finding.line - 1], lines, finding.line - 1, lang);
    // `${ALLOWED.includes(sort) ? sort : 'name'}` written into the call.
    const context = { lines, lang: lang.id, rule: finding.rule };
    let sinkLine = use.replace(/\$?\{([^{}]*(?:\?|\bif\b)[^{}]*)\}/g, (all, inner) => {
      const kept = settledChoice(inner, context, finding.line - 1);
      return kept ? all.replace(inner, kept) : all;
    });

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
    const written = liveInput(sinkLine, finding.file, finding.rule);
    const { text: live, open } = this._openCalls(written, lines, lang, finding.file);
    if (live !== written) {
      // From here on only what those functions let through is on the line.
      this._opened = live;
      sinkLine = live;
    }
    const direct = this._source(live, lang, lines);
    if (direct) {
      return this._checked({
        verdict: direct.ceiling || 'confirmed',
        rationale: `The value passed to the sink comes directly from ${direct.what}, with no intervening assignment to validate it.${ceilingNote(direct)}`,
        hops,
      }, sourceExpressions(live, direct.re), functionStart(lines, finding.line, lang), finding.line, lines, lang, finding.file);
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
    const escapers = localEscapers(lines);
    const seeds = valueNames(sinkLine, lang)
      .filter((id) => !isSanitizerCallee(id, sinkLine, lang, escapers) && !isImported(lines, id, lang) && !isOwnObject(id, sinkLine))
      .slice(0, MAX_SEEDS);
    const passed = open && {
      verdict: 'likely', check: lines.origin?.[finding.line - 1] ?? finding.line, through: open.callee,
      rationale: `The value passed to the sink comes from ${open.source.what} through ${open.callee}(). Ship Safe cannot tell from here what that lets through.${ceilingNote(open.source)}`,
      hops,
    };
    if (!seeds.length && this._opened) {
      return passed || {
        verdict: 'refuted',
        rationale: 'The request value goes through a function that only lets allowed values past before it reaches the sink.',
        hops,
      };
    }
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
      const walked = this._walk(seed, finding.line, lines, hops.slice(), 0, finding.file, lang);
      // `loads(verify(payload))`: what arrives is what `verify` hands back.
      if (walked && walked.verdict !== 'refuted' && this._stopsHere(seed, sinkLine, lines, lang, finding.file)) return null;
      return walked;
    });

    // One tainted input is enough to confirm: the sink receives a value the
    // caller shaped, whatever else it also receives.
    const tainted = traces.find((t) => t && (t.verdict === 'confirmed' || t.verdict === 'likely'));
    if (tainted) return tainted;
    if (passed) return passed;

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
    // A path segment or a header is always text. Only a body or a query can
    // hold the object a MongoDB filter would read as an operator. `$where` runs
    // text as code, so there text is enough.
    if (/^NOSQL_INJECTION_DYNAMIC/.test(this._rule)) text = text.replace(/\b(?:req|request|ctx)\.(?:params|headers|cookies)\b/g, '0');
    const onServer = /^(?:SSRF|PATH_TRAVERSAL|OPEN_REDIRECT)/.test(this._rule);
    return lang.sources.find((s) => s.re.test(text)
      && !(onServer && (s.browser || (s.serverOnly && !readsRequestUrl(text, lines))))) ?? null;
  }

  /** For a request address, only the part that picks the host. */
  _carried(expr, lang) {
    if (/^SSRF|REDIRECT/.test(this._rule)) return addressHead(expr, lang);
    return /^PATH/.test(this._rule) ? withoutFolders(expr) : expr;
  }

  _walk(name, fromLine, lines, hops, depth, file, lang, useLine = fromLine) {
    if (depth >= MAX_HOPS) return null;
    // Every branch can split the search in two. Past the budget the answer is
    // "not known", which neither confirms a finding nor clears it.
    if ((this._steps -= 1) < 0) return null;

    const around = new Set(openers(lines, useLine));
    const checked = (trace, from) => this._checked(trace, usedAs(name, lines[useLine - 1] || ''), from, useLine, lines, lang, file);

    for (let i = fromLine - 2; i >= 0; i--) {
      const line = lines[i];
      // `name` is a parameter from here on. The same name further up is
      // another variable, in another function.
      if (declaresParameter(line, name, lang) && (lang.id === 'py' ? contains(lines, i, useLine, lang, indentOf(lines[useLine - 1] || '')) : around.has(i))) {
        return checked(this._beyondFile(name, fromLine, lines, hops, depth, file, lang), i + 1);
      }
      if (!line.includes(name)) continue;
      const assigned = assignmentTo(name, wholeStatement(lines, i, lang), lang) ?? destructuredAcrossLines(lines, i, name);
      if (assigned === null || assigned === undefined) continue;
      if (outOfScope(lines, i, useLine, lang) || insideCall(lines, i, lang)) continue;

      const here = checked(this._resolve(name, assigned, i, lines, hops, depth, file, lang, useLine), i + 1);
      if (here && here.verdict !== 'refuted') return here;
      if (!isConditional(lines, i, useLine, lang)) return here;
      const earlier = this._walk(name, i + 1, lines, hops, depth, file, lang, useLine);
      if (earlier && earlier.verdict !== 'refuted') return earlier;
      return here && earlier ? here : null;
    }

    return checked(this._beyondFile(name, fromLine, lines, hops, depth, file, lang), functionStart(lines, useLine, lang));
  }

  /**
   * A tainted value is not a hole when the code checks it first. `subjects` are
   * the ways the value is written where it is used: `sort`, or `body.sort`.
   */
  _checked(trace, subjects, from, use, lines, lang, file) {
    if (!trace || !['confirmed', 'likely'].includes(trace.verdict) || trace.check) return trace;
    const context = { lines, lang: lang.id, rule: this._rule, lookup: (name) => this._function(name, lines, lang, file) };
    const guards = subjects.map((subject) => guardOn(subject.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), context, from, use));
    if (!guards.length || guards.some((g) => !g)) return trace;
    const open = guards.find((g) => g.effect !== 'settles');
    const step = (open || guards[0]).line;
    const at = lines.origin?.[step - 1] ?? step;
    const hops = [...trace.hops, { line: step, excerpt: (lines[step - 1] || '').trim().slice(0, 120), text: `${truncate(subjects[0], 40)} is checked here`, file }];
    if (open) {
      return { ...trace, verdict: 'likely', check: at, hops, rationale: `${trace.rationale.replace(/ and reaches the sink without validation[^.]*/, '')} Line ${at} checks it. Ship Safe cannot tell from here what that check lets through.` };
    }
    return { verdict: 'refuted', rationale: `${truncate(subjects[0], 40)} is checked on line ${at}, and only values the code allows get past that line.`, hops };
  }

  /** The definition of a function, in this file or in one it imports from. */
  _function(name, lines, lang, file, owner = name) {
    const key = `${file}\0${owner}\0${name}`;
    this._functions ??= new Map();
    if (this._functions.has(key)) return this._functions.get(key);
    const search = (text, language, where) => {
      for (let at = 0; at < text.length; at++) {
        if (!text[at].includes(name)) continue;
        // The parameters can stand on the lines below.
        const open = /(?:\bdef|\bfunction\s*\*?|=\s*(?:async\s*)?)\s*[\w$]*\s*\([^)]*$/.test(text[at]) ? text.slice(at, at + 25).join(' ') : text[at];
        const plain = withoutDecorators(open, language);
        const match = language.functionDefs.reduce((hit, re) => hit || plain.match(re), null);
        if (match?.[1] === name && !CONTROL_FLOW.has(name)) return { lines: text, at, params: splitParams(match[2], language), lang: language.id, file: where };
      }
      return null;
    };
    let found = owner === name ? search(lines, lang, file) : null;
    if (!found) {
      const imports = lines.filter((l) => IMPORT_FORMS.some((form) => form.test(l)) && new RegExp(`(?<![\\w$])${owner.replaceAll('$', '\\$')}(?![\\w$])`).test(l));
      for (const other of imports.length ? this._fileList || [] : []) {
        const base = path.basename(other).replace(/\.[^.]+$/, '');
        const language = languageFor(other);
        if (!language || !imports.some((l) => l.includes(base === 'index' ? path.basename(path.dirname(other)) : base))) continue;
        found = search(this._read(other, this._fileCache) || [], language, other);
        if (found) break;
      }
    }
    this._functions.set(key, found);
    return found;
  }

  /** What one assignment says about `name`, or null when it says nothing. */
  _resolve(name, assigned, i, lines, hops, depth, file, lang, useLine = i + 2) {
    const line = lines[i];
    // `ALLOWED.has(x) ? x : 'a'` is one of ours either way.
    const written = assigned;
    assigned = withoutFixedFields(assigned, lines, i, lang);
    assigned = settledChoice(assigned, { lines, lang: lang.id, rule: this._rule, lookup: (n) => this._function(n, lines, lang, file) }, i) ?? assigned;
    // `x ? 'a' : 'b'` and `TABLE[x]` pick a value. They do not carry x.
    const arms = depth < MAX_HOPS && !/^\s*\[/.test(assigned) ? bothArms(assigned, lang) : null;
    if (arms) {
      const answers = arms.map((arm) => this._resolve(name, arm, i, lines, hops, depth + 1, file, lang, useLine));
      const open = answers.find((a) => a && a.verdict !== 'refuted');
      return open ?? (answers.every(Boolean) ? answers[0] : null);
    }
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
    const zod = lang.id === 'js' ? zodField(assigned, name, lines[useLine - 1] || '', lines) : null;
    const judged = zod?.shape ? (patternSettles(zod.shape[1], zod.shape[2], this._rule) ? 'settles' : 'open') : zod;
    if (judged === 'settles') return { verdict: 'refuted', rationale: `${name} went through a schema that only lets fixed kinds of values past.`, hops: path_ };
    if (judged) {
      const input = this._source(kept.replace(/\bz\.object\b/g, ''), lang, lines);
      if (!input) return null;
      const line_ = lines.origin?.[i] ?? i + 1;
      return judged === 'open'
        ? { verdict: input.ceiling || 'confirmed', rationale: `${name} comes from ${input.what}. The schema on line ${line_} checks that it is text, and lets any text through.`, hops: path_ }
        : { verdict: 'likely', check: line_, rationale: `${name} comes from ${input.what}. Line ${line_} checks it. Ship Safe cannot tell from here what that check lets through.`, hops: path_ };
    }
    // `const esc = (s) => s.replace(/[&<>"']/g, ...)` counts where the value ends up in a page.
    const own_ = lang.id === 'js' && /XSS|HTML/.test(this._rule ?? '') ? escapersOf(lines) : [];
    const sanitizer = matchAny([...sanitizersFor(lang, this._rule), ...own_], kept) || allowlisted(assigned, lang);
    const rhs = sanitizer ? withoutCleaned(kept, lang, this._rule, own_) : kept;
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
      const own = this._projectCall(rhs, lines, lang, file);
      return own ? this._throughFunction(own, rhs, name, i, lines, path_, depth, file, lang) : null;
    }
    if (source) {
      return this._checked({
        verdict: source.ceiling || 'confirmed',
        rationale: `${name} is assigned from ${source.what} and reaches the sink without validation on that path.${ceilingNote(source)}`,
        hops: path_,
      }, sourceExpressions(rhs, source.re), functionStart(lines, i + 1, lang), i + 1, lines, lang, file);
    }

    if (lang.literal.test(rhs)) {
      return {
        verdict: 'refuted',
        rationale: `${name} resolves to a literal written into the source, so no caller controls the value reaching the sink.`,
        hops: path_,
      };
    }

    // `x === 'desc' ? 'DESC' : 'ASC'`: only fixed values are left, and no call.
    if (rhs !== written && !/[\w$\])]\s*\(/.test(stripStrings(rhs)) && !this._source(rhs, lang, lines) && remainingInputs(rhs, lang).length === 0) {
      return {
        verdict: 'refuted',
        rationale: `${name} is one of the fixed values written on that line, so the caller can only choose between them.`,
        hops: path_,
      };
    }

    // `const file = findFile(id)`: what comes back depends on the function.
    const own = this._projectCall(rhs, lines, lang, file);
    if (own) {
      return this._throughFunction(own, rhs, name, i, lines, path_, depth, file, lang);
    }

    // `x = x.slice(0, 200)` or `x = ok ? x : ''` keeps the value it had, so
    // the answer is further up. Other values mixed in can taint it, and
    // while they are unread it cannot be called safe.
    const ids = valueNames(rhs, lang);
    if (ids.includes(name)) {
      // `stmt = stmt.where(User.name == q)` is the library's own object.
      const method = rhs.match(/^\s*(?:await\s+)?([\w$]+(?:\.[\w$]+)+)\s*\(/)?.[1];
      const opaque = method && method.split('.')[0] === name && !PASSTHROUGH_CALL.test(method) && !/\.(?:format|padEnd|padStart|replaceAll)$/.test(method);
      const others = opaque ? [] : ids.filter((id) => id !== name && !isImported(lines, id, lang)).slice(0, MAX_SEEDS);
      let unread = false;
      for (const other of others) {
        const mixed = this._walk(other, i + 1, lines, path_, depth + 1, file, lang);
        if (mixed && mixed.verdict !== 'refuted') return mixed;
        if (!mixed) unread = true;
      }
      // Text grown over many lines is one step, however many lines it takes.
      const earlier = this._walk(name, i + 1, lines, path_, depth, file, lang);
      return unread && earlier?.verdict === 'refuted' ? null : earlier;
    }

    // The value came from other identifiers, so keep walking those. In
    // `base64.b64decode(data)` that is the argument, not the module. A call on
    // an object answers with its own data, so there only the object counts.
    const callee = rhs.match(/^\s*(?:await\s+)?([\w$.]+)\s*\(/)?.[1];
    const through = callee && PASSTHROUGH_CALL.test(callee);
    const first = through ? callee.split('.')[0] : '';
    const owner = /^(?:JSON|Object|Buffer|path|os|base64|urllib|json|String|Path)$/.test(first) ? first : null;
    let next = ids.filter((id) => id !== owner && !isImported(lines, id, lang) && !isOwnObject(id, ''));
    // `path.resolve(__dirname, 'files')` is made of the code's own parts.
    if (through && ids.length && !next.length) return { verdict: 'refuted', rationale: `${name} is built from fixed text and the program's own folder.`, hops: path_ };
    if (callee?.includes('.') && !through) next = ids.slice(0, 1);
    let safe = null;
    for (const id of next.slice(0, MAX_SEEDS)) {
      const found = this._walk(id, i + 1, lines, path_, depth + 1, file, lang);
      if (found && found.verdict !== 'refuted') return found;
      safe = found && safe !== false ? safe ?? found : false;
    }
    if (safe) return safe;

    return null;
  }

  /**
   * The call an assignment gets its value from, when the function belongs to
   * the project: `find(id)`, `utils.trunc(id)`, `asyncio.to_thread(find, id)`.
   */
  _projectCall(rhs, lines, lang, file) {
    const call = /^\s*(?:await\s+)?((?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*)\s*\(/.exec(rhs);
    if (!call) return null;
    const open = call[0].length - 1;
    const close = matchingParen(rhs, open);
    let args = splitTopLevel(rhs.slice(open + 1, close === -1 ? undefined : close));
    let name = call[1];
    if (/(?:^|\.)(?:to_thread|run_in_threadpool|run_in_executor|run_sync|sync_to_async)$/.test(name)) {
      if (/executor$/.test(name)) args = args.slice(1);
      name = args[0]?.trim() || '';
      args = args.slice(1);
    }
    const [, owner, callee] = /^(?:([\w$.]+)\.)?([A-Za-z_$][\w$]*)$/.exec(name) || [];
    if (!callee || /^(?:require|new|function|super)$/.test(callee)) return null;
    if (!owner || owner === 'this' || owner === 'self') {
      return PASSTHROUGH_CALL.test(callee) ? null : { callee, args, found: this._function(callee, lines, lang, file) };
    }
    if (owner.includes('.') || !this._fromProject(owner, lines, lang)) return null;
    return { callee, args, found: this._function(callee, lines, lang, file, owner) };
  }

  /** Whether an imported name comes from the project and not from a package. */
  _fromProject(owner, lines, lang) {
    const n = new RegExp(`(?<![\\w$])${owner.replaceAll('$', '\\$')}(?![\\w$])`);
    return lines.some((l) => {
      if (!n.test(l)) return false;
      if (lang.id !== 'py') return /^\s*(?:import|(?:const|let|var))\b.*(?:from|require\s*\()\s*['"](?:\.{1,2}\/|[@~#]\/|src\/)/.test(l);
      const from = /^\s*(?:from\s+(\S+)\s+)?import\s/.exec(l);
      if (!from?.[1]) return false;
      const place = from[1].replaceAll('.', '/');
      return from[1].startsWith('.') || (this._fileList || []).some((f) => f.includes(`/${place}/`) || f.endsWith(`/${place}.py`));
    });
  }

  /**
   * The value of `name` came out of a function call. When the function is in
   * the project its body says whether the argument comes back out. When it is
   * not, the trail goes on but nothing after it is certain.
   */
  _throughFunction({ callee, args, found }, rhs, name, i, lines, hops, depth, file, lang) {
    for (const [k, written] of args.entries()) {
      const keyword = lang.id === 'py' ? /^(\w+)\s*=(?!=)\s*([\s\S]+)$/.exec(written) : null;
      const argument = keyword ? keyword[2] : written;
      const param = keyword ? keyword[1] : found?.params[k];
      if (found && !(param && this._returnsParameter(found, param))) continue;
      const source = this._source(argument, lang, lines);
      let trace = null;
      if (source) {
        trace = this._checked({
          verdict: source.ceiling || 'confirmed',
          rationale: `${name} comes from ${source.what} through ${callee}() and reaches the sink without validation.${ceilingNote(source)}`,
          hops,
        }, sourceExpressions(argument, source.re), functionStart(lines, i + 1, lang), i + 1, lines, lang, file);
      } else {
        for (const id of valueNames(argument, lang).filter((n) => !isImported(lines, n, lang)).slice(0, 2)) {
          trace = this._walk(id, i + 1, lines, hops, depth + 1, file, lang);
          if (trace && trace.verdict !== 'refuted') break;
        }
      }
      if (!trace || trace.verdict === 'refuted') continue;
      if (found || trace.check) return trace;
      const line = lines.origin?.[i] ?? i + 1;
      return { ...trace, verdict: 'likely', check: line, through: callee,
        rationale: `${trace.rationale.replace(/ and reaches the sink without validation[^.]*/, '')} Line ${line} passes it through ${callee}(), which Ship Safe could not read.` };
    }
    return null;
  }

  /**
   * The sink with each call to one of the project's own functions read, when it
   * is given a request value: `exec('host ' + clean(req.query.h))`. One that
   * lets only allowed values past leaves nothing of the caller's. One that
   * cannot be read, or whose check cannot be judged, is `open`.
   */
  _openCalls(text, lines, lang, file) {
    let open = null;
    let from = 0;
    for (let n = 0; n < 20; n++) {
      const call = /(?<![\w$.])(?:(?:this|self|[A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)\s*\(/g;
      call.lastIndex = from;
      const m = call.exec(text);
      if (!m) break;
      from = m.index + m[0].length;
      const close = matchingParen(text, from - 1);
      const source = close === -1 || SINK_NAME.test(m[1]) ? null : this._source(text.slice(from, close), lang, lines);
      const own = source ? this._projectCall(text.slice(m.index, close + 1), lines, lang, file) : null;
      if (!own || (!own.found && !this._fromProject(own.callee, lines, lang))) continue;
      const fates = own.args.flatMap((argument, k) => {
        if (!this._source(argument, lang, lines)) return [];
        const keyword = lang.id === 'py' ? /^(\w+)\s*=(?!=)/.exec(argument)?.[1] : null;
        const param = keyword ?? own.found?.params[k];
        return [own.found && param ? this._fateOf(own.found, param) : 'unread'];
      });
      if (!fates.length || fates.includes('returned')) continue;
      if (fates.some((fate) => fate !== 'settled')) open ??= { callee: own.callee, source };
      text = `${text.slice(0, m.index)}0${text.slice(close + 1)}`;
      from = m.index + 1;
    }
    return { text, open };
  }

  /** Whether every use of `name` on this line goes into a function of the project that does not hand it back. */
  _stopsHere(name, line, lines, lang, file) {
    const uses = [...line.matchAll(new RegExp(`(?<![\\w$.])${name.replaceAll('$', '\\$')}(?![\\w$])`, 'g'))];
    if (!uses.length) return false;
    const calls = [...line.matchAll(/(?<![\w$.])(?:[A-Za-z_$][\w$]*\.){0,2}[A-Za-z_$][\w$]*\s*\(/g)].slice(0, 20).flatMap((m) => {
      const close = matchingParen(line, m.index + m[0].length - 1);
      const own = close === -1 ? null : this._projectCall(line.slice(m.index, close + 1), lines, lang, file);
      return own?.found ? [{ from: m.index, to: close, own }] : [];
    });
    return calls.length > 0 && uses.every((u) => calls.some(({ from, to, own }) => {
      if (u.index <= from || u.index >= to) return false;
      const k = own.args.findIndex((a) => new RegExp(`(?<![\\w$.])${name.replaceAll('$', '\\$')}(?![\\w$])`).test(a));
      return Boolean(own.found.params[k]) && !this._returnsParameter(own.found, own.found.params[k]);
    }));
  }

  /** Whether a function hands the text of a parameter back to its caller. */
  _returnsParameter(fn, param) {
    return this._fateOf(fn, param) === 'returned';
  }

  /**
   * What a function does with the text of a parameter: `returned` as it came,
   * `settled` by a check that lets only allowed values past, `checked` by one
   * this cannot judge, or `unread` when no return of it was seen.
   */
  _fateOf(fn, param) {
    let fate = 'unread';
    const lang = LANGUAGES[fn.lang];
    const carries = new Set([param]);
    // A check on the first letter says nothing about the text that is returned.
    const pieces = new Set();
    const names = (expr, name) => new RegExp(`(?<![\\w$.])${name.replaceAll('$', '\\$')}(?![\\w$])`).test(expr);
    const context = { lines: fn.lines, lang: fn.lang, rule: this._rule };
    const reads = (expr) => {
      const text = withoutCleaned(carriedValue(expr, lang), lang, this._rule);
      const call = text.match(/^\s*(?:await\s+)?([\w$.]+)\s*\(/)?.[1];
      // Only the function's own data comes out of a call it makes.
      if (call && !PASSTHROUGH_CALL.test(call) && !carries.has(call.split('.')[0])) return false;
      return remainingInputs(text, lang).some((id) => carries.has(id));
    };
    const end = bodyEnd(fn.lines, fn.at, fn.lang);
    for (let i = fn.at; i < end; i++) {
      const line = fn.lines[i];
      if (lang.comment.test(line)) continue;
      const made = /^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=]+)?\+?=(?![=>])\s*(.+?);?\s*$/.exec(wholeStatement(fn.lines, i, lang));
      if (made && i > fn.at && reads(made[2])) {
        carries.add(made[1]);
        if (ONLY_A_PIECE.test(made[2]) && !names(made[2], made[1])) pieces.add(made[1]);
      }
      const value = /\breturn\s+(.+?);?\s*\}?\s*$/.exec(line)?.[1] ?? (i === fn.at ? /=>\s*(?!\{)(.+?);?\s*$/.exec(line)?.[1] : null);
      const choice = value && settledChoice(value, context, i);
      if (!value || !reads(choice ?? value)) continue;
      const guards = [...carries].filter((n) => !pieces.has(n) || names(value, n)).map((n) => guardOn(n.replaceAll('$', '\\$'), context, fn.at + 1, i + 1));
      if (!guards.some(Boolean)) return 'returned';
      if (!guards.some((g) => g?.effect === 'settles')) fate = 'checked';
      else if (fate === 'unread') fate = 'settled';
    }
    return fate;
  }

  /** `name` has no assignment above: a parameter, or something not visible. */
  _beyondFile(name, fromLine, lines, hops, depth, file, lang) {
    if (lang.id === 'py' && typedAsFixed(lines, fromLine, name, (type) => this._isEnum(type, lines))) {
      return { verdict: 'refuted', rationale: `${name} is declared as a number, an id or a fixed list, and the framework rejects anything else.`, hops };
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

    const view = this._viewParameter(name, fromLine, lines, hops, file, lang);
    if (view) return view;

    // Not defined in this file. If it is a parameter of the enclosing function,
    // the value was handed in from somewhere, and that somewhere is knowable.
    return this._walkIntoCallers(name, fromLine, lines, hops, depth, file, lang);
  }

  /** Whether a class is an enum, in this file or in a file it can be imported from. */
  _isEnum(type, lines) {
    const own = new RegExp(`^class\\s+${type}\\s*\\(.*\\b(?:Str|Int)?Enum\\b`);
    if (lines.some((l) => own.test(l))) return true;
    const from = lines.map((l) => /^\s*from\s+(\S+)\s+import\b/.exec(l)?.[1] && new RegExp(`\\b${type}\\b`).test(l) ? /^\s*from\s+(\S+)/.exec(l)[1] : null).find(Boolean);
    const base = from?.split('.').pop();
    if (!base) return false;
    return (this._fileList || []).some((f) => (path.basename(f) === `${base}.py` || (path.basename(f) === '__init__.py' && path.basename(path.dirname(f)) === base))
      && (this._read(f, this._fileCache) || []).some((l) => own.test(l)));
  }

  /**
   * A Django view gets the rest of its parameters from the address. Which ones
   * are numbers is written in urls.py, not beside the function.
   */
  _viewParameter(name, fromLine, lines, hops, file, lang) {
    if (lang.id !== 'py' || !lines.some((l) => /^\s*(?:from|import)\s+django\b/.test(l))) return null;
    const fn = enclosingFunctions(lines, fromLine, file, lang).find((s) => s.name && s.params.includes(name));
    if (!fn || !fn.params.includes('request') || fn.params.indexOf('request') > 1 || name === 'request' || name === 'self') return null;
    const method = fn.params[0] === 'self';
    if (method && !/^(?:get|post|put|patch|delete)$/.test(fn.name)) return null;
    // `subprocess.run(...)` is not a call of a view named `run`.
    const called = this._callSites(fn.name, file).some((s) => new RegExp(`(?<![\\w.])${fn.name}\\s*\\(`).test(this._read(s.file, this._fileCache)?.[s.line - 1] ?? ''));
    if (!method && called) return null;
    const routes = (this._fileList || []).filter((f) => path.basename(f) === 'urls.py')
      .flatMap((f) => this._read(f, this._fileCache) ?? []);
    const own = routes.filter((l) => new RegExp(`<(?:\\w+:)?${name}>`).test(l) && (method || new RegExp(`\\b${fn.name}\\b`).test(l)));
    const settled = (l) => new RegExp(`<(?:int|uuid|slug):${name}>|\\(\\?P<${name}>(?:\\\\d|\\[[\\w-]+\\]|\\\\w)[+*]?(?:\\{[\\d,]+\\})?\\)`).test(l);
    if (own.length && own.every(settled)) {
      return { verdict: 'refuted', rationale: `${name} comes from the address, and the route in urls.py only lets a number, an id or a plain word through.`, hops };
    }
    const line = lines.findIndex((l) => new RegExp(`^\\s*(?:async\\s+)?def\\s+${fn.name}\\s*\\(`).test(l)) + 1;
    return {
      // Without the route, nothing shows that this function is a view.
      verdict: own.length ? 'confirmed' : 'likely',
      rationale: `${name} is part of the address a Django view is called with, and reaches the sink without validation.`,
      hops: [...hops, { line, excerpt: (lines[line - 1] || '').trim().slice(0, 120), text: `${name} arrives from the address here`, file }],
    };
  }

  // ── Across the function boundary ─────────────────────────────────────────

  /**
   * Continue the trace in whoever called the function this value is a parameter
   * of. This is where real handler code lives: `req.query.threshold` is passed
   * into a DAO three files away, and a tracer that stops at the parameter list
   * abstains on the majority of genuine findings.
   */
  _walkIntoCallers(name, fromLine, lines, hops, depth, file, lang) {
    // A route, a service and a helper: three boundaries, not a whole call tree.
    if (hops.filter((h) => h.crossed).length >= MAX_BOUNDARIES) return null;

    // Innermost first, so the closest function that actually declares this
    // parameter wins when nested scopes share a name.
    const scopes = enclosingFunctions(lines, fromLine, file, lang);
    const enclosing = scopes.find((scope) => scope.name && (scope.params.includes(name) || scope.params.fields?.has(name)));
    if (!enclosing) return null;                      // not a parameter; genuinely unknown

    const field = enclosing.params.includes(name) ? null : enclosing.params.fields.get(name);
    const index = field ? field.index : enclosing.params.indexOf(name);
    const sites = this._callSites(enclosing.name, enclosing.file);
    if (!sites.length) return null;

    const verdicts = [];
    // One caller that could not be read keeps the rest from clearing the value.
    let unread = false;

    for (const site of sites) {
      // A function that calls itself says nothing new.
      if (hops.some((h) => h.crossed && h.file === site.file && h.line === site.line)) continue;
      let argument = site.args[index];
      if (argument === undefined) return null;        // arity mismatch: not the same function
      if (field) argument = fieldOf(argument, field.key);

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
        crossed: true,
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
        verdicts.push(this._checked({
          verdict: source.ceiling || 'confirmed',
          rationale: `${name} is the ${ordinal(index + 1)} argument to ${enclosing.name}, passed from ${source.what} at the call site, and reaches the sink without validation.${ceilingNote(source)}`,
          hops: [...hops, hop],
        }, sourceExpressions(argument, source.re), functionStart(callerLines, site.line, callerLang), site.line, callerLines, callerLang, site.file));
        continue;
      }

      // `show(await find(id))`: what is passed on is what `find` answers.
      const own = this._projectCall(argument, callerLines, callerLang, site.file);
      if (own) {
        const through = this._throughFunction(own, argument, name, site.line - 1, callerLines, [...hops, hop], depth + 1, site.file, callerLang);
        if (through) verdicts.push(through); else unread = true;
        continue;
      }

      // Every name in the argument counts: `f"log {repo_id} {ref}"` carries two.
      const names = valueNames(argument, callerLang).filter((id) => !isImported(callerLines, id, callerLang)).slice(0, MAX_SEEDS);
      if (!names.length) { unread = true; continue; }
      const traces = names.map((id) => this._walk(id, site.line, callerLines, [...hops, hop], depth + 1, site.file, callerLang));
      const open = traces.find((t) => t && t.verdict !== 'refuted');
      if (open) verdicts.push(open);
      else if (traces.every(Boolean)) verdicts.push(traces[0]);
      else unread = true;
    }

    // Same rule as a sink with several inputs: one tainted caller is enough to
    // confirm, and refutation requires every call site to be safe.
    const tainted = verdicts.find((v) => v.verdict === 'confirmed' || v.verdict === 'likely');
    if (tainted) return tainted;
    return verdicts.length && !unread ? verdicts[0] : null;
  }

  /** Call sites of a function, excluding its own definition. */
  _callSites(name, definedIn) {
    if (!this._callIndex) this._callIndex = buildCallIndex(this._fileList, this._rootPath, this._fileCache);

    // `writeJson(x)` in a file with its own `writeJson` calls that one.
    const makes = new RegExp(`(?:\\bfunction\\s*\\*?\\s*|\\bdef\\s+|\\b(?:const|let|var)\\s+)${name.replaceAll('$', '\\$')}(?![\\w$])`);
    const bare = new RegExp(`(?<![\\w$.])${name.replaceAll('$', '\\$')}\\s*\\(`);
    const sites = (this._callIndex.get(name) || []).filter((site) => site.line !== undefined).filter((site) => {
      if (site.file === definedIn) return true;
      const lines = this._read(site.file, this._fileCache) ?? [];
      return !bare.test(lines[site.line - 1] ?? '') || !lines.some((l) => l.includes(name) && makes.test(l) && !/\b(?:require|import)\s*\(/.test(l));
    });
    // `Student.create(...)` says which `create` it means, however common the name.
    const owner = ownerClass(this._read(definedIn, this._fileCache) ?? [], name);
    if (owner) {
      const named = new RegExp(`(?<![\\w$.])${owner}\\.${name.replaceAll('$', '\\$')}\\s*\\(`);
      const own = sites.filter((site) => named.test(this._read(site.file, this._fileCache)?.[site.line - 1] ?? ''));
      if (own.length && own.length <= MAX_CALL_SITES) return own;
    }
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

/** The class a static method belongs to, when the file defines that name once. */
function ownerClass(lines, name) {
  const n = name.replaceAll('$', '\\$');
  const defined = new RegExp(`^\\s+(?:(?:public|private|protected|async)\\s+)*(?:static\\s+(?:async\\s+)?${n}\\s*[(<]|(?:async\\s+)?def\\s+${n}\\s*\\()`);
  const at = lines.map((l, i) => (defined.test(l) ? i : -1)).filter((i) => i !== -1);
  if (at.length !== 1 || (/\bdef\b/.test(lines[at[0]]) && !/^\s*@staticmethod\b/.test(lines[at[0] - 1] ?? ''))) return null;
  for (let i = at[0]; i >= 0; i--) {
    const made = /^(\s*)(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_]\w*)/.exec(lines[i]);
    if (made && made[1].length < /^\s*/.exec(lines[at[0]])[0].length) return made[2];
  }
  return null;
}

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
    .replace(/\[\s*(["'])(?:\?|%s)\1\s*\]\s*\*\s*len\([\w.]+\)/g, '0')
    .replace(/(?<![\w$.])0\.join\(\s*(?:'[^']*'|"[^"]*")\s*\)/g, '0');
  if (lang.id === 'py') {
    text = text.replace(/\bif\b(?:(?!\bif\b).)*?\belse\b/g, ',');
  } else {
    text = dropConditions(text);
  }
  text = withoutFiltered(withoutLookups(text), lang);
  const compared = /[\w$.]+(?:\[[^\]]*\]|\([^()]*\))?\s*(?:===?|!==?)\s*(?:'[^']*'|"[^"]*"|[\w$.]+)/g;
  text = text.replace(compared, 'true');
  // `TABLE[req.query.x]`, but not `req.query['x']`, whose value is the caller's.
  return text.replace(/(?<![\w$.])([A-Za-z_$][\w$]*)\[([^\][]*(?:\[[^\]]*\])?[^\][]*)\]/g, (all, owner, key) => (
    // An upper-case name is a table written in the code: only its values come out.
    /^[A-Z][A-Z0-9_]+$/.test(owner) && !/^(?:ENV|ARGV)$/.test(owner) ? '0'
      : /^(?:req|request|event|ctx)$/.test(owner) || !(lang.sources.some((s) => s.re.test(key)) || /^\s*(?:[A-Za-z_$][\w$]*|str\(\w+\))\s*$/.test(key)) ? all : `${owner}[0]`))
    .replace(/(?<![\w$.])(?!(?:req|request|event|ctx)\.)([A-Za-z_$][\w$]*(?:\.[\w$]+)+)\[([^\][]*)\]/g, (all, owner, key) => (
      lang.sources.some((s) => s.re.test(key)) ? `${owner}[0]` : all))
    .replace(/(?<![\w$.])[A-Z][A-Z0-9_]+\.get\s*\([^()]*\)/g, (all) => (/^(?:ENV|ARGV|GET|POST|COOKIES|META|FILES|REQUEST)\./.test(all) ? all : '0'));
}

/** `ok ? clean(x) : cut(x)`: each half has its own story. Only when both call something. */
function bothArms(expr, lang) {
  if (lang.id !== 'js') return null;
  const parts = splitAt(expr.replace(/;\s*$/, '').replace(/\?\?|\?\./g, (m) => (m === '??' ? '||' : '.')), ['?']);
  const arms = parts.length === 2 ? splitAt(parts[1], [':']) : [];
  return arms.length === 2 && arms.some((a) => /[\w$]\s*\(/.test(a)) ? arms : null;
}

/**
 * `name.replace(/[^\\w-]+/g, '')` keeps letters, digits and dashes and drops the
 * rest, so what comes out cannot leave the place it is put in.
 */
function withoutFiltered(text, lang) {
  if (lang.id === 'py') return text.replace(/\bre\.sub\(\s*r?(["'])\[\^(?:\\[wd-]|[\w-])+\][+*]?\1\s*,\s*r?(["'])[\w-]?\2\s*,\s*[\w.]+(?:\[[^\]]*\]|\([^()]*\))*\s*\)/g, '0');
  const re = /\.replace(?:All)?\(\s*\/\[\^(?:\\[wd-]|[\w-])+\][+*]?\/i?gi?\s*,\s*(["'`])[\w-]?\1\s*\)/;
  for (let n = 0, hit = re.exec(text); hit && n < 20; hit = re.exec(text), n++) {
    const start = receiverStart(text, hit.index);
    text = `${text.slice(0, start)}0${text.slice(hit.index + hit[0].length)}`;
  }
  return text;
}

/** Where the value begins that a method at `end` is called on: `String(req.query.id)`, `a.b[0]`. */
function receiverStart(text, end) {
  let start = end;
  for (let depth = 0; start > 0; start--) {
    const c = text[start - 1];
    if (')]'.includes(c)) depth++;
    else if ('(['.includes(c)) { if (depth === 0) break; depth--; } else if (depth === 0 && !/[\w$.?!]/.test(c)) break;
  }
  return start;
}

/** `name.split('/')[-1]` and `.pop()`: only the last part of a path, with no folder in it. */
function withoutFolders(text) {
  const re = /\.split\(\s*(?:["']\/["']|\/\[[\\/]+\]\/)\s*\)\s*(?:\[\s*-1\s*\]|\.pop\(\)|\.at\(\s*-1\s*\)|\.slice\(\s*-1\s*\)\[0\])/;
  for (let n = 0, hit = re.exec(text); hit && n < 20; hit = re.exec(text), n++) {
    text = `${text.slice(0, receiverStart(text, hit.index))}0${text.slice(hit.index + hit[0].length)}`;
  }
  return text;
}

/** `files.get(path)` answers with what is in `files`, whatever `path` says. */
function withoutLookups(text) {
  const re = /(?<![\w$.])(?!(?:req|request|event|ctx|c|params|query|body|form|args|headers|cookies|data|payload|json|requests|httpx|axios|got|https?|needle|superagent|session|client|undici)\.)([A-Za-z_$][\w$]*)(?:(?:\.\w+){0,4}\[\s*(?:'[^']*'|"[^"]*")\s*\])?\.get\(/g;
  for (let hit = re.exec(text); hit; hit = re.exec(text)) {
    const end = matchingParen(text, hit.index + hit[0].length - 1);
    if (end === -1) break;
    // `app.get('/x', handler)` registers a route. Nothing is looked up.
    if (/=>|\bfunction\b|^\s*['"`]\//.test(text.slice(hit.index + hit[0].length, end))) continue;
    // An upper-case name is a table written in the code.
    const kept = /^[A-Z][A-Z0-9_]+$/.test(hit[1]) && !/^(?:ENV|ARGV|GET|POST|COOKIES|META|FILES|REQUEST)$/.test(hit[1]) ? '0' : hit[1];
    text = text.slice(0, hit.index) + kept + text.slice(end + 1);
    re.lastIndex = hit.index + kept.length;
  }
  return text;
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
  // A list of addresses: each one is read by itself.
  const listed = /^\[([\s\S]*)\](?:\s+as\s+const)?;?$/.exec(String(expr).trim());
  if (listed) return `[${splitAt(listed[1], [',']).filter((p) => p.trim()).map((p) => addressHead(p, lang)).join(', ')}]`;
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

/** A check against a fixed list, which decides the value without wrapping it. */
function allowlisted(expr, lang) {
  // `ok ? a : b` was already read arm by arm.
  if (lang.id === 'py' ? /\bif\b/.test(expr) : /\?(?![.?])/.test(expr)) return null;
  return lang.sanitizers.find((s) => /allowlist/.test(s.what) && s.re.test(expr)) || null;
}

/** An expression with every cleaned call replaced by a plain value. */
function withoutCleaned(expr, lang, rule, extra = []) {
  let text = /^PATH/.test(rule) ? withoutFolders(String(expr)) : String(expr);
  for (const { re, what } of [...sanitizersFor(lang, rule), ...extra]) {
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

/**
 * Lines with one statement each. `(req, res) => { const id = req.query.id;
 * db.query(id); }` is three steps, and a walk from line to line sees none of
 * them. `origin` holds the line number each step has in the file.
 */
export function oneStepPerLine(lines, lang) {
  if (lang?.id !== 'js') return lines;
  const steps = [];
  steps.origin = [];
  let inTemplate = false;
  let inComment = false;
  lines.forEach((line, i) => {
    const pieces = !inTemplate && !inComment && line.length < 5000 && /[;{]\s*[^\s;})\]]/.test(line) ? splitSteps(line) : [line];
    for (const piece of pieces) { steps.push(piece); steps.origin.push(i + 1); }
    if (((line.replace(/\\./g, '').match(/`/g) || []).length) % 2) inTemplate = !inTemplate;
    if (line.lastIndexOf('/*') > line.lastIndexOf('*/')) inComment = true;
    else if (line.includes('*/')) inComment = false;
  });
  return steps;
}

function splitSteps(line) {
  const out = [];
  const stack = [];
  let quote = null;
  let start = 0;
  const cut = (at) => { if (line.slice(start, at).trim()) { out.push(line.slice(start, at)); start = at; } };
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = null;
      else if (quote === '`' && c === '$' && line[i + 1] === '{') { stack.push('`'); quote = null; i++; }
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    if (c === '/' && line[i + 1] === '/') break;
    if (c === '/' && /(?:^|[(,=!&|?:;{}[]|\breturn)\s*$/.test(line.slice(0, i))) {
      const end = /^\/(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\[])+\//.exec(line.slice(i));
      if (end) { i += end[0].length - 1; continue; }
    }
    if (c === '(' || c === '[') stack.push(c);
    else if (c === '{') {
      const block = /(?:\)|=>|\b(?:else|try|finally|do)|\bclass\b[^{}();]*)\s*$/.test(line.slice(0, i)) || !line.slice(0, i).trim();
      stack.push(block ? 'block' : '{');
      if (block) cut(i + 1);
    } else if (c === ')' || c === ']') stack.pop();
    else if (c === '}') {
      const top = stack.pop();
      if (top === '`') quote = '`';
      else if (top === 'block') cut(i);
    } else if (c === ';' && (stack.length === 0 || stack.at(-1) === 'block')) cut(i + 1);
  }
  // The end of a block stays with what follows it: `});`, `} else {`.
  if (line.slice(start).trim() || out.length === 0) out.push(line.slice(start));
  return out;
}

/** The step a finding is about, on a line that holds several. */
function stepOf(lines, finding) {
  if (!lines.origin) return finding.line;
  const first = lines.origin.indexOf(finding.line);
  if (first === -1) return finding.line;
  let at = first;
  while (lines.origin[at + 1] === finding.line) at++;
  if (at === first) return first + 1;
  if (finding.column) {
    let column = 0;
    for (let k = first; k <= at; k++) if ((column += lines[k].length) >= finding.column) return k + 1;
  }
  const seen = String(finding.matched || '').trim().slice(0, 24);
  for (let k = first; k <= at; k++) if (seen && lines[k].includes(seen)) return k + 1;
  return at + 1;
}

/** Zod types that leave no room for text of the caller's own. */
const ZOD_FIXED = /\.(?:enum|nativeEnum|literal|number|int|boolean|bigint|date|uuid|guid|cuid2?|ulid|nanoid|datetime)\s*\(|\bcoerce\.(?:number|boolean|bigint|date)\b/;

/**
 * What a zod schema lets through for one field. `z.string()` checks the type
 * and passes any text, so only the field's own rule can settle the question.
 */
function zodField(rhs, name, use, lines) {
  const call = /(?<![\w$.])([\w$.]*[\w$)])?\s*\.(?:safeParse|parse)(?:Async)?\s*\(/.exec(rhs);
  if (!call || /^JSON$/.test(call[1] || '')) return null;
  let spec = rhs;
  if (!/\bz\s*\./.test(rhs)) {
    const owner = (call[1] || '').split('.')[0];
    const at = lines.findIndex((l) => owner && new RegExp(`(?<![\\w$.])${owner.replaceAll('$', '\\$')}\\s*(?::[^=]+)?=`).test(l));
    if (at === -1 || !/\bz\s*\./.test(lines.slice(at, at + 3).join(' '))) return null;
    spec = '';
    for (let i = at; i < lines.length && i < at + 40; i++) {
      spec += ` ${lines[i]}`;
      if ((spec.match(/[({]/g) || []).length <= (spec.match(/[)}]/g) || []).length && /;\s*$|\)\s*$/.test(spec)) break;
    }
  }
  const field = new RegExp(`(?<![\\w$.])${name.replaceAll('$', '\\$')}(?:\\??\\.data)?\\??\\.([A-Za-z_$][\\w$]*)`).exec(use)?.[1] ?? name;
  const start = new RegExp(`(?<![\\w$])${field.replaceAll('$', '\\$')}\\s*:\\s*(?=z\\b)`).exec(spec);
  if (!start && /\.object\s*\(/.test(spec)) return 'unknown';
  let rule = start ? spec.slice(start.index + start[0].length) : spec.slice(spec.search(/\bz\s*\./));
  rule = rule.slice(0, endOfField(rule));
  if (ZOD_FIXED.test(rule)) return 'settles';
  const shape = /\.regex\(\s*\/((?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\[])+)\/([a-z]*)/.exec(rule);
  if (shape) return { shape };
  return /\.(?:refine|transform|superRefine|pipe)\s*\(/.test(rule) ? 'unknown' : /\.(?:string|any|unknown|url|email)\s*\(/.test(rule) ? 'open' : 'unknown';
}

function endOfField(text) {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    if ('([{'.includes(text[i])) depth++;
    else if (')]}'.includes(text[i]) && --depth < 0) return i;
    else if ((text[i] === ',' || text[i] === ';') && depth === 0) return i;
  }
  return text.length;
}

/** Names an expression reads, not counting property names. */
function valueNames(expr, lang) {
  const names = remainingInputs(expr, lang);
  return names.length ? names : identifiersIn(expr, lang).slice(0, 1);
}

/** How `name` is written on the line that uses it: `sort`, or `body.sort`. */
function usedAs(name, line) {
  const word = new RegExp(`(?<![\\w$.])${name.replaceAll('$', '\\$')}(?![\\w$])((?:\\??\\.[A-Za-z_$][\\w$]*(?!\\s*\\()|\\[\\s*(?:'[^']*'|"[^"]*"|\\d+)\\s*\\])*)`, 'g');
  const found = [...line.matchAll(word)].map((m) => `${name}${m[1]}`);
  // `sort=sort` and `{ sort: sort }` name it once more.
  const forms = [...new Set(found)];
  return forms.length ? forms.slice(0, 4) : [name];
}

/** The request values an expression reads, as they are written. */
function sourceExpressions(expr, re) {
  const all = [...String(expr).matchAll(new RegExp(re.source, `${re.flags.replace('g', '')}g`))].map((m) => {
    const rest = String(expr).slice(m.index + m[0].length);
    const more = /^(?:\??\.[A-Za-z_$][\w$]*(?!\s*\()|\[\s*(?:'[^']*'|"[^"]*"|\d+)\s*\]|\.get\(\s*(?:'[^']*'|"[^"]*")\s*\)|(?<=\()(?:'[^']*'|"[^"]*")\))*/.exec(rest)[0];
    return `${m[0]}${more}`;
  });
  return [...new Set(all)].slice(0, 4);
}

/** Index of the first line of the outermost function around `line`. */
function functionStart(lines, line, lang) {
  if (lang.id !== 'py') return Math.min(...openers(lines, line));
  let own = indentOf(lines[line - 1] || '');
  for (let i = line - 2; i >= 0 && own > 0; i--) {
    if (!lines[i].trim() || /^\s*[)\]}]/.test(lines[i]) || indentOf(lines[i]) >= own) continue;
    own = indentOf(lines[i]);
    if (/^\s*(?:async\s+)?def\s/.test(lines[i])) return i;
  }
  return 0;
}

/** A name that an import brought in: a module or a constant, not a value read here. */
function isImported(lines, name, lang) {
  const n = name.replaceAll('$', '\\$');
  const re = lang.id === 'py'
    ? new RegExp(`^\\s*(?:import|from)\\s.*(?<![\\w.])${n}\\b`)
    : new RegExp(`^\\s*import\\b.*(?<![\\w$])${n}(?![\\w$]).*\\bfrom\\b|(?:const|let|var)\\s+(?:${n}|\\{[^}]*(?<![\\w$])${n}(?![\\w$])[^}]*\\})\\s*=\\s*require\\s*\\(`);
  return lines.some((l) => l.includes(name) && re.test(l));
}

/** The folder of the script, or the object a call is made on: `db.query(...)`. */
function isOwnObject(name, text) {
  return /^__(?:dirname|filename|file__)$/.test(name)
    || (/^(?:res|response|reply|db|pool|conn|connection|cursor|cur|app|router|console|logger|log)$/.test(name) && !new RegExp(`(?<![\\w$.])${name}(?!\\.)(?![\\w$])`).test(stripStrings(text)));
}

/** Whether a line opens a function that takes `name` as a parameter. */
function declaresParameter(line, name, lang) {
  if (!line.includes(name)) return false;
  const word = new RegExp(`(?<![\\w$.])${name.replaceAll('$', '\\$')}(?![\\w$])`);
  if (lang.id === 'py') {
    const params = /^\s*(?:async\s+)?def\s+\w+\s*\((.*)/.exec(line)?.[1];
    return Boolean(params && splitTopLevel(params).some((p) => word.test(p.split(/[:=]/)[0])));
  }
  const lists = [
    ...line.matchAll(/\bfunction\b[^(]{0,80}\(([^()]*)\)/g), ...line.matchAll(/\(([^()]*)\)\s*(?::[^=(){}]{1,80})?=>/g),
    ...line.matchAll(/(?<![\w$.)])([A-Za-z_$][\w$]*)\s*=>/g), ...line.matchAll(/^\s*(?:(?:async|static|public|private|protected)\s+)*(?!(?:if|for|while|switch|catch|with|return)\b)[A-Za-z_$][\w$]*\s*\(([^()]*)\)\s*(?::[^{]{1,80})?\{\s*$/g),
  ];
  return lists.some((m) => word.test(m[1].replace(/=[^,]*/g, '')));
}

/** Whether a Python line continues a call: `media=True,` names an argument there. */
function insideCall(lines, at, lang) {
  if (lang.id !== 'py') return false;
  let depth = 0;
  for (let i = at - 1; i >= 0 && i >= at - 30; i--) {
    const text = stripStrings(lines[i] || '').replace(/#.*$/, '');
    depth += (text.match(/[)\]}]/g) || []).length - (text.match(/[([{]/g) || []).length;
    if (depth < 0) return true;
    if (/^\s*(?:async\s+)?(?:def|class)\s/.test(text)) return false;
  }
  return false;
}

/** An assignment on line `at` that the code on `useLine` cannot see. */
function outOfScope(lines, at, useLine, lang) {
  const line = lines[at];
  if (lang.id === 'py') {
    let own = indentOf(line);
    for (let i = at; i >= 0 && own > 0; i--) {
      // `):` ends a signature written over several lines. It is not a block.
      if (!lines[i].trim() || /^\s*[)\]}]/.test(lines[i]) || indentOf(lines[i]) >= own) continue;
      own = indentOf(lines[i]);
      if (/^\s*(?:async\s+)?def\s/.test(lines[i])) return !contains(lines, i, useLine, lang, indentOf(lines[useLine - 1] || ''));
    }
    return false;
  }
  if (!/\b(?:const|let)\b/.test(line) || /^\s*for\b/.test(line)) return false;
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
 * A statement that builds text over several lines, as one line. Objects and
 * functions are left alone: a value in one property says nothing of the rest.
 */
function wholeStatement(lines, at, lang) {
  let text = lines[at];
  const value = /(?:^|[^=!<>])\+?=(?![=>])\s*(.*)$/.exec(text)?.[1];
  if (value === undefined || !/^(?:[rbuf]{0,2}["'`(]|\[|$|\\$)|[+,(]\s*$/.test(value) || /=>|\bfunction\b/.test(value)) return text;
  const unfinished = (t) => {
    if (lang.id === 'py' && ((t.match(/"{3}/g) || []).length % 2 || (t.match(/'{3}/g) || []).length % 2)) return true;
    if (lang.id !== 'py' && (t.match(/(?<!\\)`/g) || []).length % 2) return true;
    const bare = stripStrings(t);
    return /(?:[^=!<>]=|[+\\])\s*$/.test(bare) || (bare.match(/[([]/g) || []).length > (bare.match(/[)\]]/g) || []).length;
  };
  for (let i = at + 1; i < lines.length && i <= at + 40; i++) {
    const next = lines[i] || '';
    if (!unfinished(text) && !(lang.id === 'js' && /^\s*(?:\+|\?[^.]|:|\.(?:join|concat|trim)\b)/.test(next))) break;
    text = `${text.replace(/\\\s*$/, '')} ${next.trim()}`;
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

/** Types with no room for text of the caller's own. The framework turns other values away. */
const FIXED_TYPE = /^(?:int|float|bool|(?:uuid\.)?UUID[1-8]?|(?:datetime\.)?(?:date|datetime|time|timedelta)|(?:decimal\.)?Decimal|(?:typing\.)?Literal\[(?![^\]]*\bstr\b)[^\]]*\]|None|(?:Positive|NonNegative|Negative|NonPositive|Strict)(?:Int|Float))$/;

/** Whether a Python route declares `name: int`, `UUID`, a `Literal` or one of the project's enums. */
function typedAsFixed(lines, fromLine, name, isEnum = () => false) {
  const typed = new RegExp(`^\\s*${name}\\s*:\\s*([\\s\\S]+)$`);
  let inner = indentOf(lines[fromLine - 1] || '') || 1;
  for (let i = fromLine - 1; i >= 0 && i > fromLine - 200; i--) {
    if (!/^\s*(?:async\s+)?def\s/.test(lines[i]) || indentOf(lines[i]) >= inner) continue;
    inner = indentOf(lines[i]);
    const head = lines.slice(i, i + 20).join('\n').match(/\(([\s\S]*?)\)\s*(?:->[^:\n]+)?:\s*(?:\n|$|#)/)?.[1] ?? '';
    const param = splitTopLevel(head).map((p) => typed.exec(p)?.[1]).find(Boolean);
    if (!param) { if (inner === 0) return false; continue; }
    if (!lines.slice(Math.max(0, i - 6), i).some((l) => ROUTE_DECORATOR.test(l))) return false;
    let type = param.trim().replace(/^Annotated\[\s*([\w.]+(?:\[[^\]]*\])?)\s*,[\s\S]*$/, '$1').replace(/\s*=(?!=)[\s\S]*$/, '').trim();
    type = type.replace(/^(?:typing\.)?(?:Optional|List|list|Set|set)\[([\s\S]*)\]$/, '$1');
    return type.split(/\s*\|\s*/).every((t) => FIXED_TYPE.test(t.trim()) || (/^[\w.]*[A-Z]\w*$/.test(t.trim()) && isEnum(t.trim().split('.').pop())));
  }
  return false;
}

/**
 * `job.codec` when `job: Job` and the class says `codec: Literal['a', 'b']`.
 * The framework turns away anything else, so the field carries no free text.
 */
function withoutFixedFields(text, lines, at, lang) {
  if (lang.id !== 'py' || !/\w\.\w/.test(text)) return text;
  let from = at;
  while (from >= 0 && !(/^\s*(?:async\s+)?def\s/.test(lines[from] || '') && indentOf(lines[from]) < indentOf(lines[at] || ''))) from--;
  if (from < 0) return text;
  const signature = lines.slice(from, from + 20).join('\n').split(/\)\s*(?:->[^:]*)?:/)[0];
  return text.replace(/(?<![\w.])([A-Za-z_]\w*)\.([A-Za-z_]\w*)(?![\w(])/g, (all, name, field) => {
    const type = new RegExp(`(?:[(,\\s])${name}\\s*:\\s*([A-Z]\\w*)`).exec(signature)?.[1];
    const start = type ? lines.findIndex((l) => new RegExp(`^\\s*class\\s+${type}\\s*\\(.*(?:BaseModel|Schema|Struct)\\b`).test(l)) : -1;
    if (start === -1) return all;
    for (let k = start + 1; k < lines.length && (!lines[k].trim() || indentOf(lines[k]) > indentOf(lines[start])); k++) {
      const declared = new RegExp(`^\\s*${field}\\s*:\\s*(.+?)\\s*(?:=.*)?$`).exec(lines[k])?.[1];
      if (!declared) continue;
      const kinds = declared.replace(/^(?:Optional|List|list|Set|set)\[(.*)\]$/, '$1').split(/\s*\|\s*/);
      return kinds.every((kind) => /^(?:Literal\[(?![^\]]*\bstr\b)[^\]]*\]|UUID\d?|int|float|bool|Decimal|date|datetime|None|(?:Positive|NonNegative|Negative|Strict)?(?:Int|Float))$/.test(kind)
        || (/^[A-Z]\w*$/.test(kind) && lines.some((l) => new RegExp(`^class\\s+${kind}\\s*\\(.*\\bEnum\\b`).test(l)))) ? '0' : all;
    }
    return all;
  });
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
  const nest = nestParameter(lines, fromLine, name);
  if (nest) return nest;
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

/**
 * `@Query('term') term: string` in a NestJS controller: the framework fills the
 * parameter from the request. A pipe that only lets a number or an id through
 * settles it. A type alone is not checked when the app runs.
 */
function nestParameter(lines, fromLine, name) {
  const named = name.replaceAll('$', '\\$');
  const param = new RegExp(String.raw`@(Query|Param|Body|Headers|UploadedFiles?|HostParam|RawBody)\s*\(((?:[^()]|\([^()]*\))*)\)\s*(?:(?:readonly|public|private)\s+)?${named}\s*[?:,)]`);
  for (const at of openers(lines, fromLine)) {
    // The signature ends here and can start some lines above.
    for (let k = at; k >= 0 && k > at - 12; k--) {
      const hit = param.exec(lines[k] || '');
      if (hit) return /\bParse(?:Int|Float|Bool|UUID|Enum|Date)Pipe\b/.test(hit[2]) ? null : { line: k + 1, what: `filled from the request by @${hit[1]}()` };
      if (k < at && /[;}]\s*$/.test(lines[k] || '')) break;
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
const ESCAPERS = new WeakMap();
/** The same for one array of lines, which a walk asks for at every step. */
function escapersOf(lines) {
  if (!ESCAPERS.has(lines)) ESCAPERS.set(lines, localEscapers(lines));
  return ESCAPERS.get(lines);
}
function localEscapers(lines) {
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
const PASSTHROUGH_CALL = /\b(?:JSON\.parse|Object\.fromEntries|decodeURI(?:Component)?|unescape|atob|Buffer\.from|String|toString|trim|slice|substring|substr|split|join|concat|replace|toLowerCase|toUpperCase|normalize|json|loads|str|(?:urlsafe_|standard_)?b(?:16|32|64)decode|unhexlify|fromhex|decompress|unquote(?:_plus)?|bytes|strip|encode|decode|path\.(?:resolve|abspath|realpath|normpath|expanduser)|Path)\s*$/;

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
  if (sourceRe.test(callee) || sourceRe.test(call[0])) return false;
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
  const inside = interpolates
    ? [...body.matchAll(new RegExp(lang.interpolation.source, 'g'))].map((m) => stripStrings(m[1])).join(' ')
    : '';
  // What the strings are joined to counts as well: `query + f"... {x}"`.
  const joined = inside ? (stripStrings(body).match(/(?:^|[+(,=])\s*[A-Za-z_$][\w$.]*(?=\s*\+)|(?<=\+\s*)[A-Za-z_$][\w$.]*(?!\s*\()/g) || []).join(' ') : '';
  const scope = inside ? `${inside} ${joined}` : stripStrings(body);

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

  // `parts.push(x)` adds to what the list already held.
  const added = line.match(new RegExp(`^\\s*${escaped}\\.(?:push|append|unshift|extend)\\((.+)\\)\\s*;?\\s*$`));
  if (added) return `${name} + ${added[1]}`;

  if (lang.id === 'py') {
    const grown = line.match(new RegExp(`(?:^|:)\\s*${escaped}\\s*\\+=\\s*(.+?)\\s*$`));
    if (grown) return `${name} + ${grown[1]}`;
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

  // `for (const name of expr)` binds too.
  const loop = line.match(new RegExp(`\\bfor\\s*(?:await\\s*)?\\(\\s*(?:const|let|var)\\s+(?:${escaped}|[\\[{][^\\]}]*(?<![\\w$])${escaped}(?![\\w$])[^\\]}]*[\\]}])\\s+of\\s+(.+?)\\)\\s*\\{?\\s*$`));
  if (loop) return loop[1];

  // const { name } = expr  /  const { other: name } = expr
  const destructured = line.match(new RegExp(`(?:const|let|var)\\s*\\{[^}]*\\b${escaped}\\b[^}]*\\}\\s*=\\s*(.+?);?\\s*$`));
  if (destructured) return destructured[1];

  // Also inside `if (...) x = y;`, `try { x = y; }` and `x += y`.
  const reassignment = line.match(new RegExp(`(?:^|[;{)&|(]|\\belse\\b)\\s*${escaped}\\s*(\\+|\\|\\||\\?\\?|&&)?=(?![=>])\\s*([^;]+?)\\s*(?:;.*|\\}.*)?$`));
  if (reassignment) return reassignment[1] ? `${name} ${reassignment[1]} ${reassignment[2]}` : reassignment[2];

  return null;
}

// =============================================================================
// FUNCTION AND CALL-SITE RESOLUTION
// =============================================================================

/** Statement keywords whose parenthesised head is not a parameter list. */
/** Calls that run what they are given. A project may well name its own wrapper after one. */
const SINK_NAME = /^(?:exec\w*|spawn\w*|query\w*|eval|system|popen|run|raw|fetch|axios|got|require|import)$/i;

const CONTROL_FLOW = new Set(['if', 'for', 'while', 'switch', 'catch', 'with', 'do', 'else']);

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

    const plain = withoutDecorators(line, lang);
    // The parameters of a method can stand on the lines below.
    const whole = lang.id === 'js' && /^\s*(?:(?:public|private|protected|static|override|async)\s+)*[\w$]+\s*\($/.test(plain.trimEnd())
      ? withoutDecorators(lines.slice(i, i + 20).join(' '), lang) : plain;
    const match = lang.functionDefs.reduce((hit, re) => hit || whole.match(re), null);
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
      if (!line.trim() || lang.comment.test(line) || /^\s*[)\]}]/.test(line)) continue;
      // A line back at or above the def's own indent closed the body.
      if (indentOf(line) <= defIndent) return false;
    }
    return true;
  }

  // `(name) => db.query(name)`: the body is one expression, here or on the next line.
  if (/=>\s*(?!\s*\{)\S/.test(lines[defIndex]) && lineNum - 1 === defIndex) return true;
  if (/=>\s*$/.test(lines[defIndex]) && lineNum - 2 === defIndex) return true;

  let depth = 0;
  // `convert(` with its parameters on the lines below: the body opens later.
  let opened = !/\(\s*$/.test(lines[defIndex]);
  for (let j = defIndex; j < lineNum - 1; j++) {
    depth += bracketDelta(lines[j] || '');
    if (depth > 0) opened = true;
    if (j > defIndex && depth <= 0 && opened) return false;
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
/** `find(@Query('term') term: string)` without the decorators, whose brackets hide where the parameters end. */
function withoutDecorators(line, lang) {
  if (lang.id !== 'js' || !line.includes('@') || line.length > 5000) return line;
  return line.replace(/(^|[\s(,])@[A-Za-z_$][\w$.]*(?:\((?:[^()'"\x60]|'[^'\n]*'|"[^"\n]*"|\x60[^\x60]*\x60|\([^()]*\))*\))?/g, '$1');
}

function splitParams(text, lang = LANGUAGES.js) {
  const params = splitTopLevel(text);

  // `self` and `cls` are the receiver, not an argument any caller passes.
  // Dropping them rather than blanking them keeps every later parameter at the
  // index a call site will actually use: `obj.method(threshold)` puts threshold
  // at 0, while the definition lists it second.
  const positional = lang.id === 'py'
    ? params.filter((param) => !/^\s*(?:self|cls)\s*$/.test(param))
    : params;

  const names = positional.map((param) => {
    const cleaned = param.replace(/=[\s\S]*$/, '').replace(/:[\s\S]*$/, '').replace(/\?\s*$/, '')
      .replace(/^\s*(?:(?:public|private|protected|readonly)\s+)+/, '').trim();
    return /^[A-Za-z_$][\w$]*$/.test(cleaned) ? cleaned : '';
  });
  // `function list({ status, column: by })` takes one object apart.
  names.fields = new Map();
  positional.forEach((param, index) => {
    const inner = lang.id === 'js' ? /^\s*\{([\s\S]*?)\}/.exec(param)?.[1] : null;
    for (const part of inner ? splitTopLevel(inner) : []) {
      const m = /^\s*([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w$]*))?\s*(?:=[\s\S]*)?$/.exec(part);
      if (m) names.fields.set(m[2] ?? m[1], { index, key: m[1] });
    }
  });
  return names;
}

/** What `{ status, column: sort }` holds under `key`. For a plain name it is that name's field. */
function fieldOf(argument, key) {
  const literal = /^\s*\{([\s\S]*)\}\s*$/.exec(argument)?.[1];
  if (literal === undefined) return /^\s*[\w$.]+\s*$/.test(argument) ? `${argument.trim()}.${key}` : argument;
  let spread = null;
  for (const part of splitTopLevel(literal)) {
    const m = /^\s*["']?([A-Za-z_$][\w$]*)["']?\s*(?::\s*([\s\S]+))?$/.exec(part);
    if (m?.[1] === key) return (m[2] ?? m[1]).trim();
    spread = /^\s*\.\.\.\s*([\w$.]+)/.exec(part)?.[1] ?? spread;
  }
  return spread ? `${spread}.${key}` : 'undefined';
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
      try { lines = oneStepPerLine(fs.readFileSync(file, 'utf-8').split('\n'), languageFor(file)); } catch { lines = null; }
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
        if (/\b(?:function|class|def)$/.test(before)) continue;
        // So is a method: `private async find(term: string): Promise<User> {`
        if (/^\s*(?:@\w+\s+|(?:public|private|protected|static|override|async)\s+)*$/.test(line.slice(0, match.index))
          && /^\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?::[^;=]{1,200})?\{/.test(/[(,]\s*$/.test(line) ? [line.slice(match.index + match[0].length - 1), ...lines.slice(i + 1, i + 16)].join(' ') : line.slice(match.index + match[0].length - 1))) continue;

        // `list({` goes on below. A callback does too, and is not read further.
        const start = match.index + match[0].length;
        const whole = /^\s*(?:\{\s*(?:[\w$"'.]+\s*[:,].*)?)?$|,\s*$/.test(line.slice(start)) && !/=>|\bfunction\b/.test(line.slice(start))
          ? [line, ...lines.slice(i + 1, i + 16)].join(' ') : line;
        const args = splitTopLevel(argumentText(whole, start));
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
