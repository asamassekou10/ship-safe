/**
 * What "critical" means
 * =====================
 *
 * A rule that matches one line of code knows what the line looks like. It does
 * not know whether anyone outside can reach it. Up to 11.4.0 such a match could
 * be critical on its own, and on real applications most criticals were table
 * names, build scripts and functions with "mkdir" in their name.
 *
 * A critical finding now needs one of these:
 *
 *   1. outside input reaches the call: named on the line, or traced to it
 *   2. a secret in a known format, in code that is not a test or an example
 *   3. something runs, or hides text, when an agent opens a folder or a skill
 *   4. a setting that is the exposure, such as a public bucket
 *
 * Without that the finding stays, as `high`, and says why. Detectors that read
 * structure instead of one line (skills, hooks, MCP config, workspace trust)
 * already decide on evidence and are not touched here.
 */

import { OPERATOR_CONTROLLED } from '../agents/dataflow-investigator.js';

/** Rules where the line itself is the proof: cases 2 and 4 above. */
export const PROVEN_BY_LINE = new Set([
  // Credentials written into the file
  'CICD_HARDCODED_SECRET', 'MCP_HARDCODED_CREDENTIALS', 'MANAGED_AGENT_HARDCODED_TOKEN', 'MANAGED_AGENT_STATIC_BEARER_INLINE',
  'MOBILE_HARDCODED_KEY', 'MOBILE_HARDCODED_CRYPTO_KEY', 'SUPABASE_SERVICE_KEY_CLIENT', 'OPENAPI_EXAMPLE_SECRETS',
  'DOCKER_SECRET_ENV', 'PII_SSN_IN_CODE', 'PII_CREDIT_CARD_IN_CODE',
  // Open to everyone, or a check switched off
  'JWT_ALG_NONE', 'OAUTH_WILDCARD_REDIRECT', 'CORS_CREDENTIALS_WILDCARD', 'FIREBASE_OPEN_RULES', 'FIREBASE_OPEN_STORAGE',
  'TERRAFORM_PUBLIC_S3', 'TERRAFORM_RDS_PUBLIC', 'TERRAFORM_WILDCARD_IAM', 'TERRAFORM_LAMBDA_ADMIN',
  // Text an outsider writes, run by the pipeline
  'CICD_SCRIPT_INJECTION', 'CICD_BRANCH_NAME_INJECTION', 'CICD_PR_TARGET_CHECKOUT', 'CICD_ENV_EXFILTRATION',
  'CICD_AGENT_SKIP_PERMISSIONS', 'CICD_CLAW_DANGER_MODE',
]);

/** Request data, by the names common frameworks give it. */
const OUTSIDE_INPUT_RE = new RegExp([
  String.raw`\b(?:req|request|ctx)\s*\.\s*(?:req\s*\.\s*)?(?:body|query|params?|headers?|cookies?|url|originalUrl|form|args|values|json|data|GET|POST|FILES|query_params|path_params)\b`,
  // The upload middleware chooses the path and size. The name is the caller's.
  String.raw`\b(?:req|request)\s*\.\s*files?\b(?!\S*\.(?:path|size|buffer|filename|destination)\b)`,
  String.raw`\bc\s*\.\s*req\s*\.\s*(?:body|query|param|header|json|text|url)\b`,
  String.raw`\bevent\s*\.\s*(?:body|queryStringParameters|pathParameters|headers)\b`,
  String.raw`\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b`,
  String.raw`\bsearchParams\s*\.\s*get\b`,
  String.raw`\bparams\[|\br\.(?:URL\.Query|FormValue|PostFormValue)\b`,
  String.raw`\b(?:userInput|user_input|untrusted\w*|tool_?args|toolInput)\b`,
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

const tracedFromRequest = (finding) => finding.evidence?.verdict === 'confirmed'
  && finding.evidence.claims.some((c) => c.source === 'dataflow' && c.verdict === 'confirmed');

/** Whether a finding has something behind it beyond the shape of the line. */
export function hasCriticalEvidence(finding) {
  if (!finding.linePattern || PROVEN_BY_LINE.has(finding.rule)) return true;
  const evidence = finding.evidence || {};
  if (evidence.verdict === 'refuted') return false;
  const traced = (evidence.claims || []).some((c) => (
    ['dataflow', 'chain', 'reproduction'].includes(c.source) && ['confirmed', 'likely'].includes(c.verdict)
    // An environment variable is the operator's own input, not an outsider's.
    && !c.rationale.includes(OPERATOR_CONTROLLED)));
  if (traced) return true;
  const line = finding.codeContext?.find((l) => l.highlight)?.text ?? '';
  return OUTSIDE_INPUT_RE.test(`${finding.matched ?? ''}\n${line}`);
}

/**
 * Lower criticals that have no evidence behind them, and raise traced ones.
 * Returns the findings to
 * keep: an ignore comment works below critical, so one that was overruled only
 * because the rule said "critical" applies again here.
 */
export function requireCriticalEvidence(findings) {
  let ignored = 0;
  for (const finding of findings) {
    if (finding.severity === 'high' && RUNS_INPUT.has(finding.rule) && tracedFromRequest(finding)) {
      finding.severity = 'critical';
      finding.severityNote = 'Raised to critical: a request value was traced to this line.';
    }
  }
  const kept = findings.filter((finding) => {
    if (finding.severity !== 'critical' || hasCriticalEvidence(finding)) return true;
    if (finding.ignoreRequested) { ignored += 1; return false; }
    finding.severity = 'high';
    finding.severityNote = 'Lowered from critical: no outside input was traced to this line.';
    return true;
  });
  return { findings: kept, ignored };
}
