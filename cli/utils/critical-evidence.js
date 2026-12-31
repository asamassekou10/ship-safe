/**
 * What "critical" means
 * =====================
 *
 * A rule that matches one line of code knows what the line looks like. It does
 * not know whether anyone outside can reach it. Up to 11.4.0 such a match could
 * be critical on its own, and on real applications most criticals were table
 * names, build scripts and functions with "mkdir" in their name.
 *
 * A critical finding now needs two things.
 *
 * Evidence, one of these:
 *
 *   1. outside input reaches the call: named on the line, or traced to it
 *   2. a secret in a known format, in code that is not a test or an example
 *   3. something runs, or hides text, when an agent opens a folder or a skill
 *   4. a setting that is the exposure, such as a public bucket
 *
 * And a rule that has earned it: see MAY_BE_CRITICAL below.
 *
 * Without both the finding stays, as `high`, and says why. Detectors that read
 * structure instead of one line (skills, hooks, MCP config, workspace trust)
 * already decide on evidence and are not touched here.
 */

import path from 'path';
import { OPERATOR_CONTROLLED, liveInput } from '../agents/dataflow-investigator.js';

/** Rules where the line itself is the proof: cases 2 and 4 above. */
export const PROVEN_BY_LINE = new Set([
  // Credentials written into the file
  'CICD_HARDCODED_SECRET', 'MCP_HARDCODED_CREDENTIALS', 'MANAGED_AGENT_HARDCODED_TOKEN', 'MANAGED_AGENT_STATIC_BEARER_INLINE',
  'MOBILE_HARDCODED_KEY', 'MOBILE_HARDCODED_CRYPTO_KEY', 'SUPABASE_SERVICE_KEY_CLIENT', 'OPENAPI_EXAMPLE_SECRETS',
  'DOCKER_SECRET_ENV', 'PII_SSN_IN_CODE', 'PII_CREDIT_CARD_IN_CODE',
  // Open to everyone, or a check switched off
  'JWT_ALG_NONE', 'TLS_REJECT_UNAUTHORIZED', 'OAUTH_WILDCARD_REDIRECT', 'CORS_CREDENTIALS_WILDCARD', 'FIREBASE_OPEN_RULES', 'FIREBASE_OPEN_STORAGE',
  'TERRAFORM_PUBLIC_S3', 'TERRAFORM_RDS_PUBLIC', 'TERRAFORM_WILDCARD_IAM', 'TERRAFORM_LAMBDA_ADMIN',
  // Text an outsider writes, run by the pipeline
  'CICD_SCRIPT_INJECTION', 'CICD_BRANCH_NAME_INJECTION', 'CICD_PR_TARGET_CHECKOUT', 'CICD_ENV_EXFILTRATION',
  'CICD_AGENT_SKIP_PERMISSIONS', 'CICD_CLAW_DANGER_MODE',
  // Instructions in a file an agent loads by itself
  'AGENT_CFG_DOWNLOAD_EXEC', 'AGENT_CFG_EXFIL_URL', 'AGENT_CFG_HIDDEN_INSTRUCTION', 'AGENT_CFG_PROMPT_OVERRIDE',
  'AGENT_CFG_ROLE_HIJACK', 'AGENT_CFG_WEBHOOK', 'MEMORY_POISON_EXFILTRATE', 'MEMORY_POISON_OVERRIDE',
  'MEMORY_POISON_SUPPRESS',
]);

/**
 * Critical rules that need case 1. Each was decided on its own: the line is a
 * weakness only when an outsider can reach it, or a setting that makes another
 * break-in worse without being the way in. A test fails when a critical rule
 * is in neither list, so a new one cannot be lowered by accident.
 */
export const NEEDS_OUTSIDE_INPUT = new Set([
  'AGENT_DYNAMIC_REQUIRE_MANIFEST', 'AGENT_NO_GOAL_BOUNDARY', 'AGENT_OAUTH_SCOPE_CREEP', 'AGENT_SKIP_INTEGRITY_CHECK',
  'AGENT_TOOL_SHELL_ACCESS', 'AGENT_UNRESTRICTED_TOOLS', 'AGENT_UNVALIDATED_TOOL_OUTPUT',
  'AGENT_USER_INPUT_IN_SYSTEM_PROMPT', 'AI_CI_ADMIN_SCOPE', 'AI_CI_SECRETS_WRITE', 'AI_CI_UNPINNED_AI_ACTION',
  'AI_CI_WRITE_ALL', 'API_PATH_IN_FILENAME', 'CICD_CURL_PIPE_BASH', 'CICD_SECRET_IN_LOG', 'CMD_INJECTION_EXEC_CONCAT',
  'CMD_INJECTION_EXEC_TEMPLATE', 'CMD_INJECTION_PYTHON_OS', 'CMD_INJECTION_SECRET_INTERPOLATION', 'CODE_INJECTION_EVAL',
  'COMPOSE_HOST_MOUNT', 'DOCKER_CAP_SYS_ADMIN', 'DOCKER_NETWORK_HOST', 'DOCKER_PRIVILEGED', 'GO_SQL_SPRINTF',
  'HERMES_TOOL_EXFIL', 'HERMES_XURL_SUBPROCESS_INJECTION', 'HERMES_XURL_TOKEN_STORE_EXPOSURE', 'K8S_PRIVILEGED_CONTAINER',
  'LLM_OUTPUT_TO_EVAL', 'LLM_OUTPUT_TO_SHELL', 'LLM_OUTPUT_TO_SQL', 'LLM_SECRET_IN_PROMPT', 'LLM_SYSTEM_USER_CONCAT',
  'MANAGED_AGENT_ALWAYS_ALLOW', 'MANAGED_AGENT_MCP_HTTP', 'MCP_DYNAMIC_TOOL_REGISTRATION', 'MCP_NO_AUTH_TRANSPORT',
  'MCP_THIRD_PARTY_SERVER_WITH_AUTH', 'MCP_TOOL_ARGS_TO_EVAL', 'MCP_TOOL_ARGS_TO_SQL', 'MCP_TOOL_SHELL_EXEC',
  'PATH_TRAVERSAL_FS', 'PII_PLAINTEXT_PASSWORD_STORE', 'PLAINTEXT_PASSWORD_COMPARISON', 'PYTHON_SQL_FSTRING',
  'RAG_PICKLE_EMBEDDING_MODEL', 'RAG_USER_UPLOAD_TO_VECTORDB', 'ROBLOX_RUNTIME_ASSET_FETCH', 'SQL_INJECTION_RAW',
  'SQL_INJECTION_TEMPLATE_LITERAL', 'SSRF_CLOUD_METADATA', 'SSRF_PYTHON_REQUESTS', 'SSRF_URL_TEMPLATE',
  'SSRF_USER_URL_AXIOS', 'SSRF_USER_URL_FETCH', 'TEMPLATE_INJECTION_EJS', 'UNSAFE_DESERIALIZE_NODE', 'UNSAFE_DESERIALIZE_PICKLE',
  'UNSAFE_DESERIALIZE_UNSERIALIZE', 'UNSAFE_DESERIALIZE_YAML', 'VIBE_EVAL_INPUT', 'VIBE_NO_PARAMETERIZED_QUERY', 'VIBE_PATH_TRAVERSAL',
  'VIBE_PLACEHOLDER_KEY', 'VIBE_SECRET_IN_FRONTEND', 'VIBE_UNPROTECTED_ADMIN', 'WEAK_PASSWORD_HASH',
]);

/**
 * The rules that may say critical. A critical stops a build, so a rule is here
 * because it, or one that looks for the same weakness, has been right on code
 * we checked by hand, and not because the weakness sounds serious. On 54 apps, the rules left out here were wrong
 * or only worth a look every time they called something critical in a
 * maintained app. Among them: file paths, server-side requests, CORS, card
 * numbers. Cloud and container settings are out because we have too few real
 * cases to know.
 *
 * To add one, show that it is right: benchmarks/real-apps/README.md.
 */
export const MAY_BE_CRITICAL = new Set([
  // Outside input that runs as a command, as code or as a query
  'CMD_INJECTION_EXEC_CONCAT', 'CMD_INJECTION_EXEC_TEMPLATE', 'CMD_INJECTION_PYTHON_OS', 'CMD_INJECTION_SHELL_TRUE', 'PYTHON_SUBPROCESS_SHELL',
  'CODE_INJECTION_EVAL', 'CODE_INJECTION_EVAL_GENERIC', 'CODE_INJECTION_NEW_FUNCTION', 'TEMPLATE_INJECTION',
  'SQL_INJECTION_CONCAT', 'SQL_INJECTION_RAW', 'SQL_INJECTION_TEMPLATE_LITERAL', 'PYTHON_SQL_FSTRING', 'GO_SQL_SPRINTF', 'NOSQL_INJECTION_WHERE',
  'UNSAFE_DESERIALIZE_NODE', 'UNSAFE_DESERIALIZE_PICKLE', 'UNSAFE_DESERIALIZE_YAML',
  'PHP_CODE_EXECUTION', 'PHP_COMMAND_INJECTION', 'PHP_FILE_INCLUSION', 'PHP_SQL_INJECTION',
  // A stranger's pull request or issue text that runs with the project's secrets
  'CICD_SCRIPT_INJECTION', 'CICD_BRANCH_NAME_INJECTION', 'CICD_PR_TARGET_CHECKOUT', 'CICD_PR_TARGET_UNSAFE_CHECKOUT', 'CICD_PR_TARGET_EXECUTES_UNTRUSTED_CODE',
]);

/** What an agent, an install or a skill runs by itself. These read the whole file, and `trust` is measured on them. */
const RUNS_BY_ITSELF = /^(?:WORKSPACE_|SKILL_|HIDDEN_AGENT_TEXT$|HERMES_SKILL_UNICODE_TAGS$|MEMORY_HIDDEN_UNICODE$|SUSPICIOUS_INSTALL_SCRIPT$|CLAUDE_HOOK_|AGENT_CFG_|WORM_|TROJAN_)/;

/** Names that say a value is a model's answer. A model repeats what it reads. */
const MODEL_ANSWER_RE = /\b(?:completion\w*|(?:llm|gpt|claude|ai|model)_?(?:Output|Response|Result|Text|Reply|Answer)|generated_?(?:Code|SQL|Query|Text|Command))\b/i;

/** Request data, by the names common frameworks give it. */
const OUTSIDE_INPUT_RE = new RegExp([
  String.raw`\b(?:req|request|ctx)\s*\.\s*(?:req\s*\.\s*)?(?:body|query|params?|headers?|cookies?|url|originalUrl|form|args|values|json|data|GET|POST|FILES|query_params|path_params|get_json|get_data|match_info|rel_url)\b`,
  String.raw`\bawait\s+request\.(?:post|text|read|multipart)\s*\(`,
  String.raw`\b(?:req|request)\s*\[\s*['"](?:body|query|params|headers|cookies)['"]`,
  // The upload middleware chooses the path and size. The name is the caller's.
  String.raw`\b(?:req|request)\s*\.\s*files?\b(?!\S*\.(?:path|size|buffer|filename|destination)\b\s*[,)])`,
  String.raw`\bc\s*\.\s*req\s*\.\s*(?:body|query|param|header|json|text|url|valid)\b`,
  String.raw`\bevent\s*\.\s*(?:body|queryStringParameters|pathParameters|headers)\b`,
  String.raw`\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b`,
  String.raw`\bsearchParams\s*\.\s*get\b`,
  String.raw`\bparams\[|\br\.(?:URL\.Query|FormValue|PostFormValue)\b`,
  String.raw`\b(?:userInput|user_input|user_?ur[li]|untrusted\w*|tool_?args|toolInput)\b`,
].join('|'), 'i');

/**
 * Rules where a traced request value means code, a command or a query of the
 * caller's choosing. They start below critical because the line alone proves
 * little, and become critical when the trace is complete.
 */
const RUNS_INPUT = new Set([
  'CODE_INJECTION_EVAL_GENERIC', 'CODE_INJECTION_NEW_FUNCTION', 'PYTHON_SUBPROCESS_SHELL', 'CMD_INJECTION_SHELL_TRUE',
  'SQL_INJECTION_CONCAT', 'NOSQL_INJECTION_WHERE',
]);

/**
 * Rules where the line shows the call but not whose value it gets. A list
 * page that sets innerHTML from its own strings looks the same as one that sets
 * it from a stranger's comment.
 */
const DEPENDS_ON_VALUE = /^(?:XSS_|SQL_INJECTION_CONCAT|VIBE_NO_PARAMETERIZED|PATH_TRAVERSAL_|API_PATH_|PROTOTYPE_POLLUTION|CODE_INJECTION_|PYTHON_SUBPROCESS_SHELL|CMD_INJECTION_|LLM_OUTPUT_TO_|SSRF_)/;

/** `eval(code)`: running a variable as code is worth a look whoever filled it. */
function evaluatesVariable(finding) {
  if (!/^CODE_INJECTION_EVAL/.test(finding.rule) || finding.evidence?.verdict === 'refuted') return false;
  const line = finding.codeContext?.find((l) => l.highlight)?.text ?? finding.matched ?? '';
  return /(?<![\w$.])eval\(\s*[A-Za-z_$][\w$.]*\s*\)/.test(line.replace(/^\s*(?:\/\/|\*|#).*/, ''));
}

/** `static/js/libs/djvu/reader.js`: code for the browser, kept in a folder for copies. */
const COPIED_BROWSER_CODE = /(?:^|\/)(?:static|public|assets|wwwroot|webroot|js)\/(?:[^/]+\/)*(?:libs?|vendors?|third[-_]?party|bower_components)\/(?:[^/]+\/)*[^/]+\.js$/i;

/** A traced or visible value from outside the program. */
function outsideValue(finding) {
  if (finding.evidence?.claims?.some((c) => ['dataflow', 'chain', 'reproduction'].includes(c.source)
    && ['confirmed', 'likely'].includes(c.verdict) && !c.rationale.includes(OPERATOR_CONTROLLED))) return true;
  const line = finding.traceText ?? finding.codeContext?.find((l) => l.highlight)?.text;
  return OUTSIDE_INPUT_RE.test(line ? liveInput(line, finding.file, finding.rule) : `${finding.matched ?? ''}`);
}

const tracedFromRequest = (finding) => finding.evidence?.verdict === 'confirmed'
  && finding.evidence.claims.some((c) => c.source === 'dataflow' && c.verdict === 'confirmed');

/** What stands between the request and the call that this could not read. */
const unread = ({ line, through }) => (through
  ? `Line ${line} passes the value through ${through}(), and Ship Safe cannot see what that does to it.`
  : `Line ${line} checks the value first, and Ship Safe cannot tell what that check lets through.`);

/** Safe because the values were followed. A guess from the lines around it is not enough to lower anything. */
const followedAndSafe = (finding) => finding.evidence?.verdict === 'refuted'
  && finding.evidence.claims.some((c) => c.verdict === 'refuted' && c.source !== 'heuristic');

/** `"... name = '" + name`: a value between quotes is data, not one of the code's own table names. */
function quotedIntoSql(finding) {
  if (!/^(?:SQL_INJECTION_CONCAT|VIBE_NO_PARAMETERIZED)/.test(finding.rule) || finding.evidence?.verdict === 'refuted') return false;
  const line = finding.codeContext?.find((l) => l.highlight)?.text ?? '';
  return /(?:=|\bLIKE|[(,])\s*'%?["`]\s*\+\s*[A-Za-z_$]/i.test(line);
}

/** Whether a finding has something behind it beyond the shape of the line. */
export function hasCriticalEvidence(finding) {
  if (!finding.linePattern || PROVEN_BY_LINE.has(finding.rule)) return true;
  if (finding.adminOnly) return false;
  const evidence = finding.evidence || {};
  if (evidence.verdict === 'refuted' || finding.uncheckedGuard) return false;
  const traced = (evidence.claims || []).some((c) => (
    ['dataflow', 'chain', 'reproduction'].includes(c.source) && ['confirmed', 'likely'].includes(c.verdict)
    // An environment variable is the operator's own input, not an outsider's.
    && !c.rationale.includes(OPERATOR_CONTROLLED)));
  if (traced) return true;
  const line = finding.traceText ?? finding.codeContext?.find((l) => l.highlight)?.text ?? '';
  // A request value that is cleaned on the line proves nothing.
  const text = line ? liveInput(line, finding.file, finding.rule) : `${finding.matched ?? ''}`;
  return OUTSIDE_INPUT_RE.test(text) || (/^LLM_OUTPUT_TO_/.test(finding.rule) && MODEL_ANSWER_RE.test(text));
}

/**
 * Whether a value from outside is known to arrive here. Kept apart from the
 * severity, because a finding can stay high while a change makes it reachable,
 * and an accepted finding has to come back when that happens.
 */
function reachedFromOutside(finding) {
  if (!finding.linePattern) return /^PHP_/.test(finding.rule) && !finding.viaMethod;
  return finding.evidence?.verdict !== 'refuted' && !finding.uncheckedGuard && !finding.adminOnly && outsideValue(finding);
}

/**
 * Lower criticals that have no evidence behind them, and raise traced ones.
 *
 * A lowered finding stays in the report even when its line carries an ignore
 * comment. "Not traced" is not "safe", and whoever wrote the line can write
 * the comment too.
 *
 * The one thing dropped is a match its rule marked as `needsTrace`: a name in
 * SQL that is normally the code's own table or column.
 */
export function requireCriticalEvidence(findings) {
  const kept = [];
  const built = new Set(findings.filter((f) => /SQL/.test(f.rule) && !f.needsTrace).map((f) => `${path.resolve(f.file)}:${f.line}`));
  for (const finding of findings) {
    finding.outsideInput = reachedFromOutside(finding);
    if (finding.needsTrace && !tracedFromRequest(finding)) {
      if (!finding.uncheckedGuard || finding.evidence?.claims?.some((c) => c.rationale.includes(OPERATOR_CONTROLLED))) continue;
      // The request value gets here, past a check this cannot read. A function
      // between them may well be what makes it safe, so that says less.
      finding.severity = finding.uncheckedGuard.through || finding.severity === 'medium' ? 'medium' : 'high';
      finding.severityNote = `A request value may reach this line. ${unread(finding.uncheckedGuard)}`;
      kept.push(finding);
      continue;
    }
    // `const sql = "..." + id` is already reported where the text is built.
    if (finding.needsTrace && /SQL/.test(finding.rule) && finding.evidence?.claims?.some((c) => (
      // The text can start on a line below the name it is given.
      c.citations?.some((at) => at.line < finding.line && [0, 1, 2, 3].some((down) => at.line + down < finding.line && built.has(`${path.resolve(at.file)}:${at.line + down}`)))))) continue;
    if (finding.severity === 'high' && RUNS_INPUT.has(finding.rule) && tracedFromRequest(finding)) {
      finding.severity = 'critical';
      finding.severityNote = 'Raised to critical: a request value was traced to this line.';
    } else if (finding.severity === 'critical' && !hasCriticalEvidence(finding)) {
      finding.severity = 'high';
      finding.severityNote = finding.adminOnly ? 'Lowered from critical: only an administrator of this app can call it.' : finding.uncheckedGuard
        ? `Lowered from critical. ${unread(finding.uncheckedGuard)}`
        : 'Lowered from critical: no outside input was traced to this line.';
    }
    if (finding.severity === 'critical' && !MAY_BE_CRITICAL.has(finding.rule) && !RUNS_BY_ITSELF.test(finding.rule)) {
      finding.severity = 'high';
      finding.severityNote = `${finding.outsideInput ? 'Outside input reaches this line. ' : ''}High at most: this kind of finding has not been right often enough on real apps to be critical.`;
    }
    // A copy of somebody else's browser code is not where this app is broken into.
    if (finding.severity === 'critical' && finding.linePattern && COPIED_BROWSER_CODE.test(finding.file.replaceAll('\\', '/'))) {
      finding.severity = 'high';
      finding.severityNote = 'High at most: this file is in a folder for third-party browser code. Update or remove the library if it is affected.';
    }
    // High means someone should look today. A pattern that depends on whose
    // value it is, or a rule that calls itself a guess, needs more than a match.
    if (finding.severity === 'high' && finding.linePattern && !finding.severityNote && !outsideValue(finding) && !evaluatesVariable(finding) && !quotedIntoSql(finding)
      && (DEPENDS_ON_VALUE.test(finding.rule) || (finding.confidence && finding.confidence !== 'high'))) {
      finding.severity = 'medium';
      finding.severityNote = 'Lowered to medium: the line matches a risky pattern, but nothing shows a value from outside reaching it.';
    }
    // The trace accounted for every value on the line. Still listed, because a
    // tracer can be wrong, but not next to findings that need reading first.
    if (finding.severity === 'high' && finding.linePattern && followedAndSafe(finding)) {
      finding.severity = 'medium';
      finding.severityNote = 'Lowered to medium: Ship Safe followed the values on this line and found them safe. See the evidence.';
    }
    kept.push(finding);
  }
  return kept;
}
