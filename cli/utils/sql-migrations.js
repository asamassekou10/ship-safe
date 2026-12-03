/**
 * Replay SQL migrations to recover the final security state of each table.
 *
 * Whether a table is exposed is a property of the migration *history*, not of
 * any single file: `ENABLE ROW LEVEL SECURITY` often lives in a later
 * migration than the `CREATE TABLE`, a later `DISABLE` re-opens it, and a
 * `REVOKE` can take a grant away again. So files are replayed in migration
 * order and only the end state is reported.
 *
 * What is tracked, per table in `public` (plus policies on `storage`):
 *   - where it was created and which columns it has
 *   - RLS state: true, false, or null when the history never says
 *   - privileges granted to roles, including `ALL TABLES IN SCHEMA` grants and
 *     `ALTER DEFAULT PRIVILEGES` inherited by tables created afterwards
 *   - policies, with their command, roles and USING / WITH CHECK expressions
 *
 * Nothing here decides severity. That is the agent's job.
 */

import path from 'path';
import {
  splitSqlStatements, IDENT, QNAME, unquoteIdent, parseQualifiedName,
  balancedParens, splitTopLevel,
} from './sql-scan.js';

/** Supabase stopped granting new `public` tables to the API roles on this date. */
export const DEFAULT_GRANT_CUTOFF = '20261030';

const ALL_PRIVILEGES = ['select', 'insert', 'update', 'delete', 'truncate', 'references', 'trigger'];
const TABLE_KEYWORDS = /^(?:constraint|primary|foreign|unique|check|exclude|like)\b/i;

// ── Migration ordering ────────────────────────────────────────────────────────

/** `YYYYMMDD` from a migration filename such as `20261105120000_add_posts.sql`. */
export function migrationDate(file) {
  const base = path.basename(file);
  const m = /^(\d{4})[-_]?(\d{2})[-_]?(\d{2})(?!\d)/.exec(base) || /^(\d{4})(\d{2})(\d{2})\d{6}/.exec(base);
  if (!m) return null;
  const [year, month, day] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (year < 2000 || year > 2099 || month < 1 || month > 12 || day < 1 || day > 31) return null;
  return `${m[1]}${m[2]}${m[3]}`;
}

/**
 * Two apps in one monorepo each have their own `supabase/migrations`. Their
 * histories must not be merged, or a table with RLS in one app hides the same
 * table name without it in the other.
 */
export function projectKey(file) {
  const parts = path.resolve(file).split(path.sep);
  const supabaseAt = parts.lastIndexOf('supabase');
  if (supabaseAt !== -1) return parts.slice(0, supabaseAt + 1).join('/');
  const migrationsAt = parts.lastIndexOf('migrations');
  if (migrationsAt !== -1) return parts.slice(0, migrationsAt).join('/');
  return parts.slice(0, -1).join('/');
}

/** Supabase applies migrations by filename, so order by basename, not folder. */
export function compareMigrations(a, b) {
  const x = path.basename(a);
  const y = path.basename(b);
  if (x !== y) return x < y ? -1 : 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

// ── State ─────────────────────────────────────────────────────────────────────

function newTable(schema, name, displayName) {
  return {
    schema,
    name,
    displayName,
    created: false,
    file: null,
    line: 0,
    date: null,
    columns: new Map(), // lower-case name -> original name
    rls: schema === 'storage' ? true : null,
    rlsFile: null,
    rlsLine: 0,
    grants: new Map(), // role -> { privs:Set, file, line, via }
    policies: new Map(), // name -> policy
  };
}

function normalizeRole(raw) {
  return unquoteIdent(raw.replace(/^\s*(?:group|role|user)\s+(?=\S)/i, '')).trim().toLowerCase();
}

function parsePrivileges(text) {
  const cleaned = text
    .replace(/\([^)]*\)/g, '') // column-level lists: SELECT (email)
    .replace(/\bprivileges\b/gi, '')
    .trim();
  const privs = new Set();
  for (const word of cleaned.split(',')) {
    const w = word.trim().toLowerCase();
    if (w === 'all') ALL_PRIVILEGES.forEach((p) => privs.add(p));
    else if (ALL_PRIVILEGES.includes(w)) privs.add(w);
  }
  return privs;
}

function parseRoles(text) {
  const cut = text.split(/\s+(?:with\s+grant\s+option|granted\s+by|cascade|restrict)\b/i)[0];
  return cut.split(',').map(normalizeRole).filter(Boolean);
}

/** Collapse a statement to a short single line for use as evidence. */
export function snippet(text, max = 140) {
  const flat = text.replace(/\s+/g, ' ').trim();
  return flat.length > max ? flat.slice(0, max - 1) + '…' : flat;
}

function isTrueExpression(expr) {
  if (expr == null) return false;
  let e = expr.replace(/\s+/g, ' ').trim().toLowerCase();
  for (;;) {
    const stripped = e.replace(/^\(\s*([\s\S]*?)\s*\)$/, '$1');
    if (stripped === e || !balanced(stripped)) break;
    e = stripped;
  }
  e = e.replace(/::\s*boolean$/, '').replace(/^select\s+/, '').trim();
  return e === 'true' || e === '1 = 1' || e === '1=1' || e === 'true = true';
}

function balanced(text) {
  let depth = 0;
  for (const ch of text) {
    if (ch === '(') depth++;
    if (ch === ')') depth--;
    if (depth < 0) return false;
  }
  return depth === 0;
}

function clause(rest, keywordPattern) {
  const re = new RegExp(`\\b${keywordPattern}\\s*\\(`, 'i');
  const m = re.exec(rest);
  if (!m) return null;
  const open = m.index + m[0].length - 1;
  const inner = balancedParens(rest, open);
  return inner ? inner.inner : null;
}

/** Parse the tail of CREATE/ALTER POLICY after `ON <table>`. */
function parsePolicyClauses(rest) {
  const headEnd = rest.search(/\b(?:using|with\s+check)\s*\(/i);
  const head = headEnd === -1 ? rest : rest.slice(0, headEnd);
  const out = {};
  const as = /\bas\s+(permissive|restrictive)\b/i.exec(head);
  if (as) out.permissive = as[1].toLowerCase() === 'permissive';
  const forCmd = /\bfor\s+(all|select|insert|update|delete)\b/i.exec(head);
  if (forCmd) out.command = forCmd[1].toLowerCase();
  const to = /\bto\s+([\s\S]+)$/i.exec(head);
  if (to) out.roles = to[1].split(',').map(normalizeRole).filter(Boolean);
  const using = clause(rest, 'using');
  if (using !== null) out.using = using;
  const check = clause(rest, 'with\\s+check');
  if (check !== null) out.check = check;
  return out;
}

/**
 * Which commands a policy lets `anon` perform unconditionally.
 * Returns [] for restrictive policies, policies for other roles, and
 * policies whose expressions are not literally true.
 */
export function openCommands(policy) {
  if (!policy.permissive) return [];
  const roles = policy.roles && policy.roles.length ? policy.roles : ['public'];
  if (!roles.includes('anon') && !roles.includes('public')) return [];

  const usingOpen = isTrueExpression(policy.using);
  const checkOpen = isTrueExpression(policy.check);
  const checkAbsent = policy.check == null;
  const cmd = policy.command || 'all';
  const open = [];

  if ((cmd === 'select' || cmd === 'all') && usingOpen) open.push('SELECT');
  if (cmd === 'insert' && checkOpen) open.push('INSERT');
  if (cmd === 'all' && (checkOpen || (checkAbsent && usingOpen))) open.push('INSERT');
  // An anon UPDATE has to pass USING to select the row at all, so WITH CHECK (true)
  // alone does not make it unconditional.
  if ((cmd === 'update' || cmd === 'all') && usingOpen) open.push('UPDATE');
  if ((cmd === 'delete' || cmd === 'all') && usingOpen) open.push('DELETE');
  return open;
}

// ── Replay ────────────────────────────────────────────────────────────────────

/**
 * @param {Array<{ file: string, content: string }>} files already in migration order
 * @returns {{ tables: Map<string, object>, dynamicRls: boolean }}
 */
export function replayMigrations(files) {
  const tables = new Map();
  const defaults = new Map(); // role -> { privs, file, line }
  const state = { tables, dynamicRls: false };

  const key = (q) => `${q.schema}.${q.name}`;
  const track = (q) => q.schema === 'public' || q.schema === 'storage';
  const getTable = (q) => {
    const k = key(q);
    if (!tables.has(k)) tables.set(k, newTable(q.schema, q.name, q.displayName));
    return tables.get(k);
  };

  for (const { file, content } of files) {
    const date = migrationDate(file);
    for (const stmt of splitSqlStatements(content)) {
      const { text } = stmt;

      // ── CREATE TABLE ──────────────────────────────────────────────────────
      let m = new RegExp(
        `^create\\s+(?:(?:global\\s+|local\\s+)?(?:temp|temporary)\\s+|unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?(${QNAME})`, 'i',
      ).exec(text);
      if (m) {
        if (/^create\s+(?:global\s+|local\s+)?temp/i.test(text)) continue;
        const q = parseQualifiedName(m[1]);
        if (!q || !track(q)) continue;
        const existing = tables.get(key(q));
        if (existing?.created) continue; // duplicated schema source; first creation wins
        const t = getTable(q);
        t.created = true;
        t.file = file;
        t.line = stmt.line;
        t.date = date;
        if (t.rls === null) t.rls = false;
        const open = text.indexOf('(', m[0].length);
        const body = open === -1 ? null : balancedParens(text, open);
        if (body) {
          for (const item of splitTopLevel(body.inner)) {
            const trimmed = item.trim();
            if (!trimmed || TABLE_KEYWORDS.test(trimmed)) continue;
            const c = new RegExp(`^(${IDENT})`).exec(trimmed);
            if (c) { const name = unquoteIdent(c[1]); t.columns.set(name.toLowerCase(), name); }
          }
        }
        if (q.schema === 'public') {
          for (const [role, d] of defaults) {
            t.grants.set(role, { privs: new Set(d.privs), file: d.file, line: d.line, via: 'default' });
          }
        }
        continue;
      }

      // ── DROP TABLE ────────────────────────────────────────────────────────
      m = /^drop\s+table\s+(?:if\s+exists\s+)?([\s\S]+?)(?:\s+(?:cascade|restrict))?$/i.exec(text);
      if (m) {
        for (const part of m[1].split(',')) {
          const q = parseQualifiedName(part);
          if (q) tables.delete(key(q));
        }
        continue;
      }

      // ── ALTER TABLE ───────────────────────────────────────────────────────
      m = new RegExp(`^alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(${QNAME})\\s*\\*?\\s*([\\s\\S]*)$`, 'i').exec(text);
      if (m) {
        const q = parseQualifiedName(m[1]);
        if (!q || !track(q)) continue;
        const rest = m[2];
        const t = getTable(q);

        let last = null;
        for (const r of rest.matchAll(/\b(enable|disable)\s+row\s+level\s+security\b/gi)) {
          last = r[1].toLowerCase();
        }
        if (last) {
          t.rls = last === 'enable';
          t.rlsFile = file;
          t.rlsLine = stmt.line;
        }

        const rename = new RegExp(`^rename\\s+to\\s+(${IDENT})\\s*$`, 'i').exec(rest.trim());
        if (rename) {
          const target = { schema: q.schema, name: unquoteIdent(rename[1]).toLowerCase(), displayName: unquoteIdent(rename[1]) };
          tables.delete(key(q));
          t.name = target.name;
          t.displayName = target.displayName;
          for (const p of t.policies.values()) p.table = target.name;
          tables.set(key(target), t);
          continue;
        }
        const setSchema = new RegExp(`^set\\s+schema\\s+(${IDENT})\\s*$`, 'i').exec(rest.trim());
        if (setSchema) {
          tables.delete(key(q));
          const schema = unquoteIdent(setSchema[1]).toLowerCase();
          if (schema === 'public' || schema === 'storage') { t.schema = schema; tables.set(`${schema}.${t.name}`, t); }
          continue;
        }

        for (const action of splitTopLevel(rest)) {
          const a = action.trim();
          const add = new RegExp(`^add\\s+(?:column\\s+)?(?:if\\s+not\\s+exists\\s+)?(${IDENT})`, 'i').exec(a);
          if (add && !TABLE_KEYWORDS.test(add[1]) && !/^(?:constraint|primary|foreign|unique|check|exclude)$/i.test(add[1])) {
            const name = unquoteIdent(add[1]);
            t.columns.set(name.toLowerCase(), name);
            continue;
          }
          const drop = new RegExp(`^drop\\s+column\\s+(?:if\\s+exists\\s+)?(${IDENT})`, 'i').exec(a);
          if (drop) { t.columns.delete(unquoteIdent(drop[1]).toLowerCase()); continue; }
          const renameCol = new RegExp(`^rename\\s+(?:column\\s+)?(${IDENT})\\s+to\\s+(${IDENT})`, 'i').exec(a);
          if (renameCol) {
            t.columns.delete(unquoteIdent(renameCol[1]).toLowerCase());
            const name = unquoteIdent(renameCol[2]);
            t.columns.set(name.toLowerCase(), name);
          }
        }
        continue;
      }

      // ── GRANT / REVOKE on tables ──────────────────────────────────────────
      m = /^(grant|revoke)\s+(?:grant\s+option\s+for\s+)?([\s\S]+?)\s+on\s+([\s\S]+?)\s+(to|from)\s+([\s\S]+)$/i.exec(text);
      if (m && !/^alter\s+default/i.test(text)) {
        const revoke = m[1].toLowerCase() === 'revoke';
        const privs = parsePrivileges(m[2]);
        const roles = parseRoles(m[5]);
        const target = m[3].trim();
        if (privs.size === 0 || roles.length === 0) continue;

        const apply = (t) => {
          for (const role of roles) {
            const g = t.grants.get(role) || { privs: new Set(), file, line: stmt.line, via: 'grant' };
            if (revoke) privs.forEach((p) => g.privs.delete(p));
            else { privs.forEach((p) => g.privs.add(p)); g.file = file; g.line = stmt.line; g.via = 'grant'; }
            t.grants.set(role, g);
          }
        };

        const schemaWide = new RegExp(`^all\\s+tables\\s+in\\s+schema\\s+(${IDENT}(?:\\s*,\\s*${IDENT})*)$`, 'i').exec(target);
        if (schemaWide) {
          const schemas = schemaWide[1].split(',').map((s) => unquoteIdent(s).toLowerCase());
          if (schemas.includes('public')) {
            for (const t of tables.values()) if (t.schema === 'public') apply(t);
          }
          continue;
        }
        const list = new RegExp(`^(?:table\\s+)?(${QNAME}(?:\\s*,\\s*${QNAME})*)$`, 'i').exec(target);
        if (list) {
          for (const part of list[1].split(',')) {
            const q = parseQualifiedName(part);
            if (!q || q.schema !== 'public') continue;
            apply(getTable(q));
          }
        }
        // anything else (SCHEMA, FUNCTION, SEQUENCE, ...) is not a table grant
        continue;
      }

      // ── ALTER DEFAULT PRIVILEGES ──────────────────────────────────────────
      m = /^alter\s+default\s+privileges\b([\s\S]*)$/i.exec(text);
      if (m) {
        const body = m[1];
        const forRole = new RegExp(`\\bfor\\s+(?:role|user)\\s+(${IDENT}(?:\\s*,\\s*${IDENT})*)`, 'i').exec(body);
        const inSchema = new RegExp(`\\bin\\s+schema\\s+(${IDENT}(?:\\s*,\\s*${IDENT})*)`, 'i').exec(body);
        // Tables made by the migration runner are owned by postgres / supabase_admin.
        // A default set FOR ROLE someone else does not apply to them.
        if (forRole) {
          const owners = forRole[1].split(',').map((r) => unquoteIdent(r).toLowerCase());
          if (!owners.some((r) => r === 'postgres' || r === 'supabase_admin')) continue;
        }
        if (inSchema) {
          const schemas = inSchema[1].split(',').map((s) => unquoteIdent(s).toLowerCase());
          if (!schemas.includes('public')) continue;
        }
        const g = /\b(grant|revoke)\b\s+(?:grant\s+option\s+for\s+)?([\s\S]+?)\s+on\s+tables\s+(to|from)\s+([\s\S]+)$/i.exec(body);
        if (!g) continue;
        const revoke = g[1].toLowerCase() === 'revoke';
        const privs = parsePrivileges(g[2]);
        for (const role of parseRoles(g[4])) {
          const d = defaults.get(role) || { privs: new Set(), file, line: stmt.line };
          if (revoke) privs.forEach((p) => d.privs.delete(p));
          else { privs.forEach((p) => d.privs.add(p)); d.file = file; d.line = stmt.line; }
          defaults.set(role, d);
        }
        continue;
      }

      // ── CREATE / ALTER / DROP POLICY ──────────────────────────────────────
      m = new RegExp(`^create\\s+policy\\s+(${IDENT})\\s+on\\s+(${QNAME})\\s*([\\s\\S]*)$`, 'i').exec(text);
      if (m) {
        const q = parseQualifiedName(m[2]);
        if (!q || !track(q)) continue;
        const clauses = parsePolicyClauses(m[3]);
        getTable(q).policies.set(unquoteIdent(m[1]).toLowerCase(), {
          name: unquoteIdent(m[1]),
          table: q.name,
          file,
          line: stmt.line,
          statement: text,
          permissive: clauses.permissive !== false,
          command: clauses.command || 'all',
          roles: clauses.roles || null,
          using: clauses.using ?? null,
          check: clauses.check ?? null,
        });
        continue;
      }
      m = new RegExp(`^alter\\s+policy\\s+(${IDENT})\\s+on\\s+(${QNAME})\\s*([\\s\\S]*)$`, 'i').exec(text);
      if (m) {
        const q = parseQualifiedName(m[2]);
        const t = q && tables.get(key(q));
        const name = unquoteIdent(m[1]).toLowerCase();
        const p = t?.policies.get(name);
        if (!p) continue;
        const rename = new RegExp(`^rename\\s+to\\s+(${IDENT})\\s*$`, 'i').exec(m[3].trim());
        if (rename) {
          t.policies.delete(name);
          p.name = unquoteIdent(rename[1]);
          t.policies.set(p.name.toLowerCase(), p);
          continue;
        }
        const c = parsePolicyClauses(m[3]);
        if (c.roles) p.roles = c.roles;
        if (c.using !== undefined) p.using = c.using;
        if (c.check !== undefined) p.check = c.check;
        p.file = file;
        p.line = stmt.line;
        p.statement = text;
        continue;
      }
      m = new RegExp(`^drop\\s+policy\\s+(?:if\\s+exists\\s+)?(${IDENT})\\s+on\\s+(${QNAME})`, 'i').exec(text);
      if (m) {
        const q = parseQualifiedName(m[2]);
        tables.get(q && key(q))?.policies.delete(unquoteIdent(m[1]).toLowerCase());
        continue;
      }

      // ── RLS enabled from inside a DO block or function ────────────────────
      // Supabase documents an event trigger that enables RLS on every new table.
      // That is invisible to statement matching, so say "unresolved" instead of
      // reporting every table in the history as unprotected.
      if (/^(?:do|create\s+(?:or\s+replace\s+)?(?:function|procedure|event\s+trigger))\b/i.test(text)) {
        for (const body of stmt.literals) {
          if (!/enable\s+row\s+level\s+security/i.test(body)) continue;
          let dynamic = false;
          for (const r of body.matchAll(new RegExp(`alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(${QNAME}|[^\\s]+)\\s+enable\\s+row\\s+level\\s+security`, 'gi'))) {
            const q = new RegExp(`^${QNAME}$`).test(r[1]) ? parseQualifiedName(r[1]) : null;
            if (q && track(q)) {
              const t = getTable(q);
              t.rls = true;
              t.rlsFile = file;
              t.rlsLine = stmt.line;
            } else {
              dynamic = true;
            }
          }
          if (dynamic || !/alter\s+table/i.test(body)) state.dynamicRls = true;
        }
      }
    }
  }

  return state;
}
