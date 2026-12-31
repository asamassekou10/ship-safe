/**
 * Handlers that only an administrator can call
 * ============================================
 *
 * Setting the address an app talks to is an ordinary admin feature. It is still
 * worth a look, so these findings are high and not critical.
 */

const ADMIN_GATE_PY = /\b(?:Depends|Security)\(\s*[\w.]*(?:admin|superuser)\w*|^\s*@[\w.]*(?:admin|superuser|staff)\w*(?:_required|_only)?\b/im;
const ADMIN_GATE_JS = /\b(?:app|router|server|fastify|\w+[Rr]outer)\.(?:get|post|put|patch|delete|all)\(\s*["'`][^"'`]*["'`]\s*,(?:\s*[\w.]+(?:\([^()]*\))?\s*,){0,4}\s*(?:require|is|ensure|check|only|verify)_?\w{0,20}(?:Admin|Superuser)\w*/i;

/**
 * Whether the handler that holds this line lets only administrators in. They
 * set the addresses an app talks to, which is a feature and still worth a look.
 */
export function onlyForAdmins(lines, line) {
  const own = /^\s*/.exec(lines[line - 1] ?? '')[0].length;
  for (let i = line - 1; i >= Math.max(0, line - 200); i--) {
    if (/^\s*(?:async\s+)?def\s/.test(lines[i]) && (i === line - 1 || /^\s*/.exec(lines[i])[0].length < own)) {
      let from = i;
      while (from > 0 && /^\s*@/.test(lines[from - 1])) from--;
      return ADMIN_GATE_PY.test(lines.slice(from, i + 15).join('\n').split(/\)\s*(?:->[^:\n]*)?:\s*\n/)[0]);
    }
    if (/\.(?:get|post|put|patch|delete|all)\(\s*["'`]\//.test(lines[i])) return ADMIN_GATE_JS.test(lines[i]);
  }
  return false;
}
