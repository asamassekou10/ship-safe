/**
 * SupabaseRLSAgent: grants, permissive policies and the re-tiered no-RLS rule.
 *
 * Every fixture is written to a temp directory at run time. Migrations are
 * replayed in filename order, so the tests name files the way Supabase does.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { SupabaseRLSAgent } from '../agents/supabase-rls-agent.js';
import { splitSqlStatements } from '../utils/sql-scan.js';

async function scan(files, { order } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-grants-'));
  try {
    const written = {};
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
      written[rel] = full;
    }
    const names = order || Object.keys(files);
    const findings = await new SupabaseRLSAgent().analyze({
      rootPath: dir,
      files: names.map((n) => written[n]),
      recon: {},
      options: {},
    });
    return findings.map((f) => ({ ...f, rel: path.relative(dir, f.file).replace(/\\/g, '/') }));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const M = (name) => `supabase/migrations/${name}.sql`;
const rule = (findings, id) => findings.filter((f) => f.rule === id);

// 2026-09 is before Supabase's 30 Oct 2026 default change, 2026-11 is after.
const OLD = '20260901000000_init';
const NEW = '20261105000000_init';

describe('SUPABASE_ANON_GRANT_NO_RLS', () => {
  it('flags a GRANT to anon on a table that never gets RLS, and does not also report plain no-RLS', async () => {
    const f = await scan({
      [M(NEW)]: `create table public.notes (id uuid primary key, body text);\ngrant select, insert on public.notes to anon;`,
    });
    const grants = rule(f, 'SUPABASE_ANON_GRANT_NO_RLS');
    assert.equal(grants.length, 1);
    assert.equal(grants[0].severity, 'critical');
    assert.equal(grants[0].line, 2);
    assert.equal(grants[0].rel, M(NEW));
    assert.equal(rule(f, 'SUPABASE_NO_RLS_POLICY').length, 0, 'one table, one finding');
  });

  it('is cleared by a later ENABLE ROW LEVEL SECURITY in another file', async () => {
    const f = await scan({
      [M('20261105000000_a')]: `create table public.notes (id int);\ngrant all on public.notes to anon;`,
      [M('20261106000000_b')]: `alter table public.notes enable row level security;`,
    });
    assert.equal(f.length, 0);
  });

  it('replays by filename, not by the order the files were discovered', async () => {
    const files = {
      [M('20261106000000_b')]: `alter table notes enable row level security;`,
      [M('20261105000000_a')]: `create table notes (id int);\ngrant all on notes to anon;`,
    };
    assert.equal((await scan(files)).length, 0);
    assert.equal((await scan(files, { order: [M('20261105000000_a'), M('20261106000000_b')] })).length, 0);
  });

  it('is re-opened by a later DISABLE ROW LEVEL SECURITY', async () => {
    const f = await scan({
      [M('20261105000000_a')]: `create table notes (id int);\nalter table notes enable row level security;\ngrant select on notes to anon;`,
      [M('20261106000000_b')]: `alter table notes disable row level security;`,
    });
    assert.equal(rule(f, 'SUPABASE_ANON_GRANT_NO_RLS').length, 1);
  });

  it('is not fooled by an ENABLE that comes before a later DISABLE and a re-ENABLE', async () => {
    const f = await scan({
      [M('20261105000000_a')]: `create table notes (id int);\ngrant select on notes to anon;\nalter table notes enable row level security;`,
      [M('20261106000000_b')]: `alter table notes disable row level security;`,
      [M('20261107000000_c')]: `alter table notes enable row level security;`,
    });
    assert.equal(f.length, 0);
  });

  it('is cleared when the grant is revoked, falling back to the plain no-RLS tier', async () => {
    const f = await scan({
      [M('20261105000000_a')]: `create table notes (id int);\ngrant all on notes to anon, authenticated;`,
      [M('20261106000000_b')]: `revoke all on notes from anon;\nrevoke all on notes from authenticated;`,
    });
    assert.equal(rule(f, 'SUPABASE_ANON_GRANT_NO_RLS').length, 0);
    assert.equal(rule(f, 'SUPABASE_NO_RLS_POLICY')[0].severity, 'medium');
  });

  it('a REVOKE from anon does not remove a grant to PUBLIC', async () => {
    const f = await scan({
      [M(NEW)]: `create table notes (id int);\ngrant select on notes to public;\nrevoke select on notes from anon;`,
    });
    assert.equal(rule(f, 'SUPABASE_ANON_GRANT_NO_RLS').length, 1);
  });

  it('handles quoted, schema-qualified, mixed-case statements', async () => {
    const f = await scan({
      [M(NEW)]: `CREATE TABLE IF NOT EXISTS "public"."Profiles" ("id" uuid PRIMARY KEY, "email" text);\nGRANT ALL ON TABLE "public"."profiles" TO "anon";`,
    });
    const grants = rule(f, 'SUPABASE_ANON_GRANT_NO_RLS');
    assert.equal(grants.length, 1);
    assert.match(grants[0].title, /public\.Profiles/);
  });

  it('ignores grants and RLS statements that sit in comments', async () => {
    const f = await scan({
      [M(NEW)]: [
        `create table notes (id int);`,
        `-- grant all on notes to anon;`,
        `/* grant all on notes to anon; /* nested */ still a comment; */`,
        `-- alter table notes enable row level security;`,
      ].join('\n'),
    });
    assert.equal(rule(f, 'SUPABASE_ANON_GRANT_NO_RLS').length, 0);
    assert.equal(rule(f, 'SUPABASE_NO_RLS_POLICY').length, 1, 'commented ENABLE must not count');
  });

  it('does not read statements inside dollar-quoted bodies or strings', async () => {
    const f = await scan({
      [M(NEW)]: [
        `create table notes (id int);`,
        `create function f() returns void language plpgsql as $body$`,
        `begin`,
        `  grant all on notes to anon;`,
        `end; $body$;`,
        `comment on table notes is 'grant all on notes to anon; alter table notes enable row level security;';`,
      ].join('\n'),
    });
    assert.equal(rule(f, 'SUPABASE_ANON_GRANT_NO_RLS').length, 0);
    assert.equal(rule(f, 'SUPABASE_NO_RLS_POLICY').length, 1);
  });

  it('inherits ALTER DEFAULT PRIVILEGES only for tables created afterwards', async () => {
    const f = await scan({
      [M('20261105000000_a')]: `create table before_default (id int);\nalter default privileges in schema public grant select on tables to anon;\ncreate table after_default (id int);`,
    });
    const grants = rule(f, 'SUPABASE_ANON_GRANT_NO_RLS');
    assert.equal(grants.length, 1);
    assert.match(grants[0].title, /after_default/);
    assert.match(grants[0].description, /inherited from ALTER DEFAULT PRIVILEGES/);
    assert.equal(rule(f, 'SUPABASE_NO_RLS_POLICY').length, 1);
    assert.match(rule(f, 'SUPABASE_NO_RLS_POLICY')[0].title, /before_default/);
  });

  it('ignores default privileges set for some other owner role, or other schema', async () => {
    const f = await scan({
      [M(NEW)]: `alter default privileges for role someone_else in schema public grant all on tables to anon;\nalter default privileges in schema private grant all on tables to anon;\ncreate table t (id int);`,
    });
    assert.equal(rule(f, 'SUPABASE_ANON_GRANT_NO_RLS').length, 0);
  });

  it('applies GRANT ... ON ALL TABLES IN SCHEMA public to tables that already exist', async () => {
    const f = await scan({
      [M(NEW)]: `create table a (id int);\ncreate table b (id int);\nalter table b enable row level security;\ngrant select on all tables in schema public to authenticated;`,
    });
    const grants = rule(f, 'SUPABASE_ANON_GRANT_NO_RLS');
    assert.equal(grants.length, 1);
    assert.match(grants[0].title, /public\.a"/);
  });

  it('does not treat GRANT on schemas, functions or sequences as a table grant', async () => {
    const f = await scan({
      [M(NEW)]: `create table t (id int);\ngrant usage on schema public to anon;\ngrant execute on function f() to anon;\ngrant usage, select on sequence t_id_seq to anon;\ngrant anon to authenticator;`,
    });
    assert.equal(rule(f, 'SUPABASE_ANON_GRANT_NO_RLS').length, 0);
  });

  it('severity: anon write is critical, anon read-only is high, authenticated read-only is medium', async () => {
    const f = await scan({
      [M(NEW)]: [
        `create table w (id int); grant insert on w to anon;`,
        `create table r (id int); grant select on r to anon;`,
        `create table a (id int); grant select on a to authenticated;`,
        `create table aw (id int); grant update on aw to authenticated;`,
        `create table rp (id int, email text); grant select on rp to authenticated;`,
      ].join('\n'),
    });
    const sev = Object.fromEntries(rule(f, 'SUPABASE_ANON_GRANT_NO_RLS').map((x) => [x.title.match(/public\.(\w+)/)[1], x.severity]));
    assert.deepEqual(sev, { w: 'critical', r: 'high', a: 'medium', aw: 'high', rp: 'high' });
  });

  it('says unresolved, not exposed, for a table created outside the migrations', async () => {
    const f = await scan({ [M(NEW)]: `grant select on public.made_in_dashboard to anon;` });
    const grants = rule(f, 'SUPABASE_ANON_GRANT_NO_RLS');
    assert.equal(grants.length, 1);
    assert.equal(grants[0].severity, 'medium');
    assert.equal(grants[0].confidence, 'low');
    assert.match(grants[0].title, /Unresolved/);
    assert.match(grants[0].description, /unresolved/);
  });

  it('stays silent for a granted table whose RLS is enabled by an ALTER only', async () => {
    const f = await scan({
      [M(NEW)]: `alter table public.made_in_dashboard enable row level security;\ngrant select on public.made_in_dashboard to anon;`,
    });
    assert.equal(f.length, 0);
  });

  it('keeps migrations of separate projects apart', async () => {
    const f = await scan({
      'apps/a/supabase/migrations/20261105000000_a.sql': `create table notes (id int);\ngrant all on notes to anon;`,
      'apps/b/supabase/migrations/20261105000001_b.sql': `create table notes (id int);\nalter table notes enable row level security;`,
    });
    const grants = rule(f, 'SUPABASE_ANON_GRANT_NO_RLS');
    assert.equal(grants.length, 1);
    assert.match(grants[0].rel, /^apps\/a\//);
  });

  it('downgrades to unresolved when a function enables RLS dynamically (event trigger)', async () => {
    const f = await scan({
      [M(NEW)]: [
        `create function auto_rls() returns event_trigger language plpgsql as $$`,
        `begin execute format('alter table %I.%I enable row level security', 'public', 'x'); end; $$;`,
        `create table notes (id int);`,
        `grant select, insert on notes to anon;`,
        `create table other (id int);`,
      ].join('\n'),
    });
    const grants = rule(f, 'SUPABASE_ANON_GRANT_NO_RLS');
    assert.equal(grants[0].severity, 'medium');
    assert.equal(grants[0].confidence, 'low');
    const plain = rule(f, 'SUPABASE_NO_RLS_POLICY');
    assert.equal(plain[0].severity, 'low');
  });

  it('counts a literal ALTER TABLE ... ENABLE RLS inside a DO block', async () => {
    const f = await scan({
      [M(NEW)]: `create table notes (id int);\ngrant select on notes to anon;\ndo $$ begin alter table public.notes enable row level security; end $$;`,
    });
    assert.equal(f.length, 0);
  });
});

describe('SUPABASE_NO_RLS_POLICY re-tiering', () => {
  it('is medium for a table created after 30 Oct 2026 with no grant, and says why', async () => {
    const f = await scan({ [M(NEW)]: `create table notes (id int);` });
    const r = rule(f, 'SUPABASE_NO_RLS_POLICY');
    assert.equal(r.length, 1);
    assert.equal(r[0].severity, 'medium');
    assert.match(r[0].description, /30 Oct 2026/);
    assert.match(r[0].description, /not reachable through the Data API/);
  });

  it('stays high for a table created before the change, whose automatic grants never appear in migrations', async () => {
    const f = await scan({ [M(OLD)]: `create table notes (id int);` });
    const r = rule(f, 'SUPABASE_NO_RLS_POLICY');
    assert.equal(r[0].severity, 'high');
    assert.match(r[0].description, /before Supabase/);
  });

  it('stays high when the migration has no date, and says the date is unknown', async () => {
    const f = await scan({ 'migration.sql': `create table notes (id int);` });
    const r = rule(f, 'SUPABASE_NO_RLS_POLICY');
    assert.equal(r[0].severity, 'high');
    assert.match(r[0].description, /date is unknown/);
  });

  it('reports line numbers and quoted names', async () => {
    const f = await scan({ [M(NEW)]: `\n\ncreate table "public"."Posts" (id int);` });
    const r = rule(f, 'SUPABASE_NO_RLS_POLICY')[0];
    assert.equal(r.line, 3);
    assert.match(r.title, /Posts/);
  });

  it('skips temp tables, non-public schemas and dropped tables', async () => {
    const f = await scan({
      [M(NEW)]: `create temp table scratch (id int);\ncreate table private.secrets (id int);\ncreate table gone (id int);\ndrop table if exists public.gone cascade;`,
    });
    assert.equal(f.length, 0);
  });

  it('follows a rename so RLS on the new name counts', async () => {
    const f = await scan({
      [M('20261105000000_a')]: `create table old_name (id int);\nalter table old_name rename to new_name;\nalter table new_name enable row level security;`,
    });
    assert.equal(f.length, 0);
  });
});

describe('SUPABASE_PERMISSIVE_ANON_POLICY', () => {
  const base = (extra, columns = 'id uuid primary key, title text') =>
    `create table public.items (${columns});\nalter table public.items enable row level security;\n${extra}`;

  it('is silent for a public-read catalogue (SELECT using true, non-PII columns)', async () => {
    const f = await scan({ [M(NEW)]: base(`create policy "read" on public.items for select using (true);`) });
    assert.equal(rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY').length, 0);
  });

  it('is silent for the Supabase starter profiles table', async () => {
    const f = await scan({
      [M(NEW)]: `create table public.profiles (id uuid primary key, username text, avatar_url text);\nalter table public.profiles enable row level security;\ncreate policy "Public profiles are viewable by everyone." on public.profiles for select using ( true );`,
    });
    assert.equal(rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY').length, 0);
  });

  it('is high for SELECT using true on a table with PII columns', async () => {
    const f = await scan({
      [M(NEW)]: base(`create policy "read" on public.items for select using (true);`, 'id uuid, full_email_address text, dob date'),
    });
    const r = rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY');
    assert.equal(r.length, 1);
    assert.equal(r[0].severity, 'high');
    assert.match(r[0].description, /dob/);
  });

  it('does not take token_count or hotel for credentials or phones', async () => {
    const f = await scan({
      [M(NEW)]: base(`create policy "read" on public.items for select using (true);`, 'id uuid, token_count int, hotel text, username text'),
    });
    assert.equal(rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY').length, 0);
  });

  it('is high for ALL, UPDATE and DELETE and medium for INSERT-only with a true condition', async () => {
    const f = await scan({
      [M(NEW)]: base([
        `create policy p_all on public.items for all using (true) with check (true);`,
        `create policy p_ins on public.items for insert with check (true);`,
        `create policy p_upd on public.items for update using (true);`,
        `create policy p_del on public.items for delete using (true);`,
      ].join('\n')),
    });
    const r = rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY');
    assert.equal(r.length, 4);
    assert.ok(r.filter((x) => !/p_ins/.test(x.title)).every((x) => x.severity === 'high'));
    const ins = r.find((x) => /p_ins/.test(x.title));
    assert.equal(ins.severity, 'medium', 'a public form may legitimately insert');
    assert.equal(ins.confidence, 'medium');
    assert.equal(r.find((x) => /p_all/.test(x.title)).confidence, 'high');
  });

  it('treats a policy with no TO clause and TO public as including anon, TO authenticated as not', async () => {
    const f = await scan({
      [M(NEW)]: base([
        `create policy no_to on public.items for delete using (true);`,
        `create policy to_public on public.items for update to public using (true);`,
        `create policy to_anon on public.items for update to "anon", authenticated using (true);`,
        `create policy to_auth on public.items for delete to authenticated using (true);`,
      ].join('\n')),
    });
    const names = rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY').map((x) => x.title.match(/Policy "(\w+)"/)[1]).sort();
    assert.deepEqual(names, ['no_to', 'to_anon', 'to_public']);
  });

  it('ignores RESTRICTIVE policies and real conditions', async () => {
    const f = await scan({
      [M(NEW)]: base([
        `create policy r on public.items as restrictive for all using (true);`,
        `create policy owner on public.items for all using (auth.uid() = id) with check (auth.uid() = id);`,
        `create policy mixed on public.items for delete using ((true) and (auth.uid() = id));`,
        `create policy upd_check_only on public.items for update using (auth.uid() = id) with check (true);`,
      ].join('\n')),
    });
    assert.equal(rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY').length, 0);
  });

  it('recognises wrapped and alternate forms of true', async () => {
    const f = await scan({
      [M(NEW)]: base([
        `create policy a on public.items for delete using ((true));`,
        `create policy b on public.items for update using ( ( true ) );`,
        `create policy c on public.items for delete using (1 = 1);`,
        `create policy d on public.items for delete using ((select true));`,
      ].join('\n')),
    });
    assert.equal(rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY').length, 4);
  });

  it('is cleared by DROP POLICY and changed by ALTER POLICY', async () => {
    const f = await scan({
      [M('20261105000000_a')]: base([
        `create policy a on public.items for delete using (true);`,
        `create policy b on public.items for delete using (true);`,
        `create policy c on public.items for delete using (auth.uid() = id);`,
      ].join('\n')),
      [M('20261106000000_b')]: [
        `drop policy "a" on public.items;`,
        `alter policy b on public.items to authenticated;`,
        `alter policy c on public.items using (true);`,
      ].join('\n'),
    });
    const r = rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY');
    assert.equal(r.length, 1);
    assert.match(r[0].title, /Policy "c"/);
  });

  it('is silent when RLS is off, because the table finding already owns it', async () => {
    const f = await scan({
      [M(NEW)]: `create table public.items (id int);\ncreate policy a on public.items for all using (true);`,
    });
    assert.equal(rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY').length, 0);
    assert.equal(rule(f, 'SUPABASE_NO_RLS_POLICY').length, 1);
  });

  it('flags a policy on a table created elsewhere, and says RLS is unresolved', async () => {
    const f = await scan({ [M(NEW)]: `create policy a on public.things for delete using (true);` });
    const r = rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY');
    assert.equal(r.length, 1);
    assert.match(r[0].description, /unresolved/);
  });

  it('uses the table name only when the columns are unknown', async () => {
    const f = await scan({
      [M(NEW)]: `create policy a on public.customer_orders for select using (true);\ncreate policy b on public.blog_posts for select using (true);`,
    });
    const r = rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY');
    assert.equal(r.length, 1);
    assert.equal(r[0].severity, 'medium');
    assert.match(r[0].title, /customer_orders/);
  });

  it('flags open writes on storage.objects', async () => {
    const f = await scan({
      [M(NEW)]: `create policy "anyone uploads" on storage.objects for insert to public with check (true);`,
    });
    const r = rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY');
    assert.equal(r.length, 1);
    assert.equal(r[0].severity, 'high');
    assert.doesNotMatch(r[0].description, /RLS state is unresolved/);
  });

  it('ignores a using(true) that appears only inside a function body or string', async () => {
    const f = await scan({
      [M(NEW)]: base(`create function x() returns void language sql as $$ create policy p on public.items for all using (true); $$;\ncomment on table public.items is 'create policy p on public.items for all using (true);';`),
    });
    assert.equal(rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY').length, 0);
  });

  it('notes when no anon grant is visible on a post-change table', async () => {
    const f = await scan({ [M(NEW)]: base(`create policy a on public.items for delete using (true);`) });
    assert.match(rule(f, 'SUPABASE_PERMISSIVE_ANON_POLICY')[0].description, /No GRANT to anon appears/);
  });
});

describe('sql-scan splitSqlStatements', () => {
  it('splits on top-level semicolons only and records start lines', () => {
    const s = splitSqlStatements(`select 1;\n\n-- c\nselect ';';\nselect "a;b";`);
    assert.deepEqual(s.map((x) => x.line), [1, 4, 5]);
    assert.equal(s.length, 3);
  });

  it('keeps E-strings with escaped quotes together', () => {
    const s = splitSqlStatements(`select E'it\\'s; fine';select 2;`);
    assert.equal(s.length, 2);
  });

  it('keeps tagged dollar quotes together and keeps raw bodies in literals', () => {
    const s = splitSqlStatements(`create function f() returns int as $f$ select 1; select 2; $f$ language sql;\nselect 3;`);
    assert.equal(s.length, 2);
    assert.match(s[0].literals[0], /select 2/);
    assert.doesNotMatch(s[0].text, /select 2/);
  });

  it('does not treat a$b$c inside an identifier as a dollar quote', () => {
    const s = splitSqlStatements(`create table a$b$c (id int);\nselect 1;`);
    assert.equal(s.length, 2);
  });

  it('skips COPY ... FROM stdin data blocks from pg_dump', () => {
    const s = splitSqlStatements(`COPY public.t (a) FROM stdin;\nhello; 'unbalanced\n\\.\n\ngrant all on t to anon;`);
    assert.equal(s.length, 2);
    assert.match(s[1].text, /^grant/);
    assert.equal(s[1].line, 5);
  });

  it('keeps BEGIN ATOMIC function bodies as one statement', () => {
    const s = splitSqlStatements(`create function f() returns void language sql begin atomic select 1; select 2; end;\nselect 3;`);
    assert.equal(s.length, 2);
  });

  it('handles an unterminated comment or string without hanging', () => {
    assert.doesNotThrow(() => splitSqlStatements(`select 1; /* never closed`));
    assert.doesNotThrow(() => splitSqlStatements(`select 'never closed`));
    assert.doesNotThrow(() => splitSqlStatements(`select $x$ never closed`));
  });
});
