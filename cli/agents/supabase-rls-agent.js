/**
 * SupabaseRLSAgent
 * =================
 *
 * Detects missing or weak Row Level Security (RLS) in Supabase projects.
 * Checks SQL migrations, client-side service_role key usage,
 * unprotected storage operations, and anon-key data mutations.
 *
 * Migration rules (the SQL is replayed in migration order, so only the final
 * state of each table is judged):
 *
 *   SUPABASE_ANON_GRANT_NO_RLS        a GRANT to anon/authenticated/PUBLIC (or an
 *                                     ALTER DEFAULT PRIVILEGES the table inherited)
 *                                     on a table that never gets RLS
 *   SUPABASE_PERMISSIVE_ANON_POLICY   a permissive policy for anon/PUBLIC whose
 *                                     USING / WITH CHECK is literally true
 *   SUPABASE_NO_RLS_POLICY            a table created without RLS and without any
 *                                     explicit grant; owns the case the two above
 *                                     do not, so the same table is never reported
 *                                     twice
 *
 * Supabase stopped granting new public tables to the API roles on 30 Oct 2026.
 * Tables created earlier keep the grants they were given automatically, and
 * those grants never appear in migrations, so a missing GRANT proves nothing
 * for an older table. See `noRlsTier`.
 */

import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';
import {
  replayMigrations, openCommands, snippet, projectKey, compareMigrations,
  DEFAULT_GRANT_CUTOFF,
} from '../utils/sql-migrations.js';

// Patterns for client-side code
const CLIENT_PATTERNS = [
  {
    rule: 'SUPABASE_SERVICE_KEY_CLIENT',
    title: 'Supabase: Service Role Key in Client Code',
    regex: /SUPABASE_SERVICE_ROLE_KEY|service_role_key|serviceRoleKey|supabaseAdmin/g,
    severity: 'critical',
    cwe: 'CWE-798',
    owasp: 'A07:2021',
    description: 'Service role key bypasses RLS entirely. Never expose it in client-side code.',
    fix: 'Use the anon key on the client. Move service_role operations to a backend/edge function.',
  },
  {
    rule: 'SUPABASE_RLS_DISABLED',
    title: 'Supabase: RLS Bypass via .rpc() or Admin Client',
    regex: /\.rpc\s*\(\s*['"][^'"]+['"]/g,
    severity: 'high',
    cwe: 'CWE-284',
    owasp: 'A01:2021',
    confidence: 'medium',
    description: 'Supabase .rpc() calls execute database functions that may bypass RLS policies.',
    fix: 'Ensure the underlying SQL function uses SECURITY DEFINER carefully, or set search_path.',
  },
  {
    rule: 'SUPABASE_PUBLIC_ANON_INSERT',
    title: 'Supabase: Unguarded Insert/Update/Delete',
    regex: /supabase\s*\.from\s*\(\s*['"][^'"]+['"]\s*\)\s*\.(?:insert|update|delete|upsert)\s*\(/g,
    severity: 'high',
    cwe: 'CWE-284',
    owasp: 'A01:2021',
    confidence: 'medium',
    description: 'Supabase data mutation without visible auth check. Ensure RLS policies protect this table.',
    fix: 'Verify RLS is enabled on the table and policies restrict mutations to authenticated users.',
  },
  {
    rule: 'SUPABASE_UNPROTECTED_STORAGE',
    title: 'Supabase: Storage Operation Without Auth',
    regex: /supabase\s*\.storage\s*\.from\s*\(\s*['"][^'"]+['"]\s*\)\s*\.(?:upload|remove|move|createSignedUrl|list)\s*\(/g,
    severity: 'medium',
    cwe: 'CWE-284',
    owasp: 'A01:2021',
    confidence: 'medium',
    description: 'Supabase storage operation detected. Ensure storage policies restrict access.',
    fix: 'Configure storage bucket policies to require authentication.',
  },
];

// Column names that make a publicly readable table a data leak rather than a
// public catalogue. Matched against snake_cased column names, token-bounded, so
// `hotel` is not `tel` and `token_count` is not a credential. Names like
// first_name are left out on purpose: public author and team tables use them.
const PII_COLUMN_PATTERNS = [
  /(?:^|_)e_?mail(?:_|$)/,
  /(?:^|_)(?:phone|mobile|telephone|msisdn|cell_?phone)(?:_|$)/,
  /(?:^|_)(?:dob|birth|birthday|birthdate)(?:_|$)/,
  /(?:^|_)(?:passport|ssn|social_?security|national_?id|tax_?id|driver_?licen[cs]e|id_?number)(?:_|$)/,
  /(?:^|_)(?:address|street|postcode|zipcode|postal_?code)(?:_|$)/,
  /(?:^|_)(?:iban|card_?number|credit_?card|cvv|bank_?account|salary)(?:_|$)/,
  /(?:^|_)(?:password|passwd|secret|api_?key|private_?key|access_?token|refresh_?token|auth_?token)(?:_|$)/,
];

// Only consulted when a table's columns are unknown (created outside the
// migrations). When the columns are known they decide, so the Supabase starter
// `profiles` table (username, avatar_url) with a public SELECT policy stays quiet.
const SENSITIVE_TABLE_TOKENS = new Set([
  'user', 'users', 'profile', 'profiles', 'customer', 'customers', 'account', 'accounts',
  'order', 'orders', 'payment', 'payments', 'invoice', 'invoices', 'message', 'messages',
  'member', 'members', 'employee', 'employees', 'patient', 'patients', 'subscriber',
  'subscribers', 'subscription', 'subscriptions', 'applicant', 'applicants', 'booking',
  'bookings', 'lead', 'leads', 'contact', 'contacts', 'ticket', 'tickets', 'session',
  'sessions', 'credential', 'credentials',
]);

const PRIVILEGE_ORDER = ['select', 'insert', 'update', 'delete', 'truncate'];
const WRITE_PRIVILEGES = ['insert', 'update', 'delete', 'truncate'];
const SEVERITY_RANK = { low: 0, medium: 1, high: 2, critical: 3 };

function piiColumnsOf(table) {
  const hits = [];
  for (const original of table.columns.values()) {
    const snake = original.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
    if (PII_COLUMN_PATTERNS.some((re) => re.test(snake))) hits.push(original);
  }
  return hits;
}

function looksSensitiveByName(table) {
  return table.name.split(/[^a-z0-9]+/).some((token) => SENSITIVE_TABLE_TOKENS.has(token));
}

/** What anon and authenticated can do to this table according to the migrations. */
function apiPrivileges(table) {
  const result = {};
  for (const role of ['anon', 'authenticated']) {
    const privs = new Set();
    let source = null;
    // `PUBLIC` is every role, so a grant to it reaches both API roles.
    for (const holder of [role, 'public']) {
      const g = table.grants.get(holder);
      if (!g) continue;
      const relevant = PRIVILEGE_ORDER.filter((p) => g.privs.has(p));
      if (relevant.length === 0) continue;
      relevant.forEach((p) => privs.add(p));
      if (!source) source = { ...g, holder };
    }
    if (privs.size) result[role] = { privs: PRIVILEGE_ORDER.filter((p) => privs.has(p)), source };
  }
  return result;
}

const tableLabel = (t) => `${t.schema}.${t.displayName}`;

// Client-side directories (findings here are more severe)
const CLIENT_DIRS = /(?:^|[/\\])(?:src|pages|app|components|hooks|lib|utils)[/\\]/i;

export class SupabaseRLSAgent extends BaseAgent {
  constructor() {
    super('SupabaseRLSAgent', 'Supabase Row Level Security audit', 'auth');
  }

  shouldRun(recon) {
    return recon?.databases?.includes('supabase') ||
           recon?.authPatterns?.includes('supabase-auth') ||
           false;
  }

  async analyze(context) {
    const { rootPath, files } = context;
    let findings = [];

    // ── 1. Scan client-side code for Supabase security issues ─────────────────
    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.mjs', '.vue', '.svelte'].includes(ext);
    });

    for (const file of codeFiles) {
      const fileFindings = this.scanFileWithPatterns(file, CLIENT_PATTERNS);
      // Elevate severity for findings in client-side directories
      const relPath = path.relative(rootPath, file).replace(/\\/g, '/');
      if (CLIENT_DIRS.test(relPath)) {
        for (const f of fileFindings) {
          if (f.rule === 'SUPABASE_SERVICE_KEY_CLIENT') {
            f.severity = 'critical';
          }
        }
      }
      findings = findings.concat(fileFindings);
    }

    // ── 2. Replay SQL migrations: RLS, grants and policies ────────────────────
    const sqlFiles = files.filter(f => path.extname(f).toLowerCase() === '.sql');
    findings = findings.concat(this.analyzeMigrations(sqlFiles, rootPath));

    return findings;
  }

  /**
   * Replay every migration in order, then judge each table's final state.
   * Histories are kept per project so two apps in one repo never share a table.
   */
  analyzeMigrations(sqlFiles, rootPath = '') {
    const groups = new Map();
    for (const file of sqlFiles) {
      const k = projectKey(file);
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(file);
    }

    const findings = [];
    for (const group of groups.values()) {
      const ordered = group
        .sort(compareMigrations)
        .map((file) => ({ file, content: this.readFile(file) }))
        .filter((f) => f.content);
      const { tables, dynamicRls } = replayMigrations(ordered);
      for (const table of tables.values()) {
        findings.push(...this.judgeTable(table, dynamicRls, rootPath));
      }
    }
    return findings;
  }

  judgeTable(t, dynamicRls, rootPath) {
    const out = [];
    const rel = (f) => (rootPath ? path.relative(rootPath, f) : path.basename(f)).replace(/\\/g, '/');
    const label = tableLabel(t);
    const isPublic = t.schema === 'public';
    // RLS is "unresolved" when the history never says (table made elsewhere) or
    // when a DO block / function enables it dynamically and we cannot see which tables.
    const unresolved = t.rls === null || (t.rls === false && dynamicRls);
    const rlsOff = t.rls === false && !dynamicRls;
    const pii = piiColumnsOf(t);

    // ── Tables without RLS ──────────────────────────────────────────────────
    if (isPublic && t.rls !== true) {
      const api = apiPrivileges(t);
      const roles = Object.keys(api);

      if (roles.length > 0) {
        const anonWrite = (api.anon?.privs || []).some((p) => WRITE_PRIVILEGES.includes(p));
        const authWrite = (api.authenticated?.privs || []).some((p) => WRITE_PRIVILEGES.includes(p));
        let severity;
        if (api.anon) severity = anonWrite || pii.length ? 'critical' : 'high';
        else severity = authWrite || pii.length ? 'high' : 'medium';
        let confidence = 'high';
        if (unresolved) {
          if (SEVERITY_RANK[severity] > SEVERITY_RANK.medium) severity = 'medium';
          confidence = 'low';
        }

        const grantLines = roles.map((role) => {
          const { privs, source } = api[role];
          const via = source.via === 'default' ? ' (inherited from ALTER DEFAULT PRIVILEGES)' : '';
          const holder = source.holder === 'public' ? ' via PUBLIC' : '';
          return `${role}${holder}: ${privs.join(', ').toUpperCase()} at ${rel(source.file)}:${source.line}${via}`;
        });
        const lead = api.anon || api.authenticated;
        const leadRole = api.anon ? 'anon' : 'authenticated';
        const piiNote = pii.length ? ` Columns that look personal: ${pii.slice(0, 5).join(', ')}.` : '';
        const unresolvedNote = unresolved
          ? (t.created
            ? ' RLS state is unresolved: a function or DO block in the migrations appears to enable RLS dynamically, so this may be a false alarm. Check the live database.'
            : ' RLS state is unresolved: this table is not created in these migrations and nothing here enables RLS on it. If it was created in the dashboard, check whether RLS is on there.')
          : '';
        const who = api.anon ? 'anyone with the public anon key' : 'any signed-in user';

        out.push(createFinding({
          file: lead.source.file,
          line: lead.source.line,
          severity,
          category: 'auth',
          rule: 'SUPABASE_ANON_GRANT_NO_RLS',
          title: unresolved
            ? `Supabase: Table "${label}" Granted to API Roles, RLS Unresolved`
            : `Supabase: Table "${label}" Granted to ${leadRole} Without RLS`,
          description:
            `Table "${label}" is granted to the API roles (${grantLines.join('; ')}) and Row Level Security is never enabled for it in the migration history. ` +
            `With a grant and no RLS, ${who} can use those privileges on every row.${piiNote}${unresolvedNote}`,
          matched: `GRANT ${lead.privs.join(', ').toUpperCase()} ON ${label} TO ${leadRole}`,
          confidence,
          cwe: 'CWE-862',
          owasp: 'A01:2021',
          fix: `ALTER TABLE ${label} ENABLE ROW LEVEL SECURITY;\n` +
               `CREATE POLICY "owner access" ON ${label} FOR ALL TO authenticated USING ((select auth.uid()) = user_id);\n` +
               `-- If anon should not touch this table at all:\nREVOKE ALL ON ${label} FROM anon;`,
        }));
      } else if (t.created) {
        // No grant is visible. Whether the API can reach the table depends on when
        // it was created, because Supabase's 30 Oct 2026 change only affects tables
        // created after it. Older tables got their grants automatically and those
        // never appear in migrations.
        const afterChange = t.date && t.date >= DEFAULT_GRANT_CUTOFF;
        let severity;
        let confidence = 'medium';
        let why;
        if (unresolved) {
          severity = 'low';
          confidence = 'low';
          why = 'RLS state is unresolved: a function or DO block in the migrations appears to enable RLS dynamically, so this may already be protected.';
        } else if (afterChange) {
          severity = 'medium';
          why = 'No GRANT to anon or authenticated appears in the migrations, and since Supabase\'s 30 Oct 2026 default change new public tables are not reachable through the Data API until they are granted. ' +
                'So this is not an exposure yet, but the first GRANT (or an "expose" toggle in the dashboard) makes every row public. Enable RLS before that happens.';
        } else {
          severity = 'high';
          why = t.date
            ? 'This migration is dated before Supabase\'s 30 Oct 2026 default change, when new public tables were granted to anon and authenticated automatically. That grant never appears in migrations, so the table is assumed reachable, with every row readable and writable using the anon key.'
            : 'The migration has no timestamp in its name, so its date is unknown. Tables created before Supabase\'s 30 Oct 2026 default change were granted to anon and authenticated automatically, and that grant never appears in migrations, so the table is assumed reachable and any user with the anon key could read and write every row. If the table was created after 30 Oct 2026 and never granted, the API cannot reach it yet.';
        }

        out.push(createFinding({
          file: t.file,
          line: t.line,
          severity,
          category: 'auth',
          rule: 'SUPABASE_NO_RLS_POLICY',
          title: `Supabase: Table "${t.displayName}" Missing RLS`,
          description: `Table "${label}" is created without enabling Row Level Security. ${why}`,
          matched: `CREATE TABLE ${t.displayName}`,
          confidence,
          cwe: 'CWE-862',
          owasp: 'A01:2021',
          fix: `Add: ALTER TABLE ${label} ENABLE ROW LEVEL SECURITY;\nThen create appropriate policies with CREATE POLICY.`,
        }));
      }
    }

    // ── Permissive policies for anon ────────────────────────────────────────
    // A policy on a table with RLS off does nothing, and the finding above owns
    // that table, so only judge policies where RLS is on or unresolved.
    if (!rlsOff) {
      for (const policy of t.policies.values()) {
        const open = openCommands(policy);
        if (open.length === 0) continue;
        const writes = open.filter((c) => c !== 'SELECT');

        let severity = null;
        let confidence = 'high';
        let reason;
        if (writes.length) {
          severity = 'high';
          // A public sign-up, waitlist or contact form legitimately inserts as
          // anon, and an insert-only policy exposes no existing rows. An open
          // insert on storage.objects is different: anyone can upload files.
          if (writes.length === 1 && writes[0] === 'INSERT') {
            confidence = 'medium';
            if (t.schema !== 'storage') severity = 'medium';
          }
          reason = `lets anonymous callers ${writes.join(', ')}${open.includes('SELECT') ? ' and read' : ''} any row with no condition`;
        } else if (t.created && pii.length) {
          severity = 'high';
          reason = `lets anonymous callers read every row, and the table has columns that look personal (${pii.slice(0, 5).join(', ')})`;
        } else if (!t.created && (t.schema === 'storage' || looksSensitiveByName(t))) {
          severity = 'medium';
          confidence = 'medium';
          reason = t.schema === 'storage'
            ? 'lets anonymous callers list every object in every bucket'
            : 'lets anonymous callers read every row, and the table name suggests user data; its columns are not in these migrations so this could not be checked';
        }
        // Plain public SELECT on a table whose known columns are not personal is
        // how blogs and product catalogues are meant to work. Stay silent.
        if (!severity) continue;

        const ungranted = isPublic && t.created && t.date && t.date >= DEFAULT_GRANT_CUTOFF && !apiPrivileges(t).anon;
        const notes = [];
        if (unresolved) notes.push('RLS state is unresolved for this table (it is not created in these migrations, or RLS is enabled dynamically), so confirm RLS is on.');
        if (ungranted) notes.push('No GRANT to anon appears in the migrations; on a project using Supabase\'s 30 Oct 2026 defaults the API cannot reach this table until one is added, but this policy applies the moment it is.');

        const roleText = policy.roles?.length ? policy.roles.join(', ') : 'PUBLIC (no TO clause, which includes anon)';
        out.push(createFinding({
          file: policy.file,
          line: policy.line,
          severity,
          category: 'auth',
          rule: 'SUPABASE_PERMISSIVE_ANON_POLICY',
          title: `Supabase: Policy "${policy.name}" on "${label}" Is Open to anon`,
          description:
            `Policy "${policy.name}" ${reason}. It applies to ${roleText} and its condition is always true. ${notes.join(' ')}`.trim(),
          matched: snippet(policy.statement),
          confidence,
          cwe: 'CWE-862',
          owasp: 'A01:2021',
          fix: writes.length
            ? `Restrict the policy to the rows the caller owns and drop anon from it:\nCREATE POLICY "${policy.name}" ON ${label} FOR ${policy.command.toUpperCase()} TO authenticated USING ((select auth.uid()) = user_id) WITH CHECK ((select auth.uid()) = user_id);`
            : 'If this data should not be public, scope the policy: TO authenticated USING ((select auth.uid()) = user_id). If it is meant to be public, expose a view with only the public columns.',
        }));
      }
    }

    return out;
  }
}

export default SupabaseRLSAgent;
