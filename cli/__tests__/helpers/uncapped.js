/**
 * The severity a finding's evidence supports, before the list of rules that may
 * be critical is applied. Tests of the tracing use it, so that "not critical"
 * still means "found safe or not proven" for a rule that stops at high. The
 * list itself is tested in may-be-critical.test.js.
 */
export const uncapped = (findings) => findings.map((f) => (/High at most/.test(f.severityNote ?? '') ? { ...f, severity: 'critical' } : f));
