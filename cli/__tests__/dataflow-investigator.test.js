/**
 * DataflowInvestigator — what it traces, and what it refuses to guess at.
 *
 * The refusals matter more than the traces. This pass can file a 'refuted'
 * verdict, and a wrong one is the single error class that loses a real
 * vulnerability quietly, so most of what follows checks that it abstains where
 * it cannot see.
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';

import { DataflowInvestigator, enclosingFunctions, LANGUAGES } from '../agents/dataflow-investigator.js';

const PY = LANGUAGES.py;
import { createFinding } from '../agents/base-agent.js';
import { attachEvidence, createClaim, validateCitations } from '../utils/evidence.js';

let ROOT;

const source = (name, lines) => {
  const abs = path.join(ROOT, name);
  fs.writeFileSync(abs, lines.join('\n'));
  return abs;
};

/** Investigate one finding and hand back its dataflow claim, if any. */
const trace = (file, line, overrides = {}) => {
  const finding = createFinding({
    file, line, rule: 'SQL_INJECTION_TEMPLATE_LITERAL', title: 'SQL injection',
    category: 'injection', severity: 'critical', ...overrides,
  });
  new DataflowInvestigator().investigate([finding], { rootPath: ROOT });
  return {
    finding,
    claim: finding.evidence.claims.find((c) => c.source === 'dataflow') || null,
  };
};

before(() => { ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-dataflow-')); });
after(() => fs.rmSync(ROOT, { recursive: true, force: true }));

describe('tracing to an untrusted source', () => {
  it('confirms a source written directly into the sink', () => {
    const file = source('direct.js', [
      'export function handler(req, db) {',
      '  return db.raw(`SELECT * FROM users WHERE id = ${req.query.id}`);',
      '}',
    ]);
    const { claim } = trace(file, 2);
    assert.equal(claim.verdict, 'confirmed');
    assert.match(claim.rationale, /directly from the HTTP request/);
  });

  it('confirms across intermediate assignments', () => {
    const file = source('hops.js', [
      'export function handler(req, db) {',
      '  const raw = req.params.id;',
      '  const userId = raw;',
      '  return db.raw(`SELECT * FROM users WHERE id = ${userId}`);',
      '}',
    ]);
    const { claim } = trace(file, 4);
    assert.equal(claim.verdict, 'confirmed');
    assert.equal(claim.attackPath.length, 3, 'sink, then each assignment it walked through');
  });

  it('cites every hop it walked, and the citations resolve', () => {
    const file = source('cited.js', [
      'export function handler(req, db) {',
      '  const userId = req.body.id;',
      '  return db.raw(`SELECT * FROM users WHERE id = ${userId}`);',
      '}',
    ]);
    const { claim } = trace(file, 3);
    assert.equal(validateCitations(claim, { rootPath: ROOT }).status, 'valid');
    assert.deepEqual(claim.citations.map((c) => c.line), [3, 2]);
  });
});

describe('a sanitiser wrapped around the value at the sink', () => {
  // The backward walk only inspects assignment right-hand sides, so a
  // sanitiser applied inline at the sink was invisible: wrapping a value in
  // DOMPurify.sanitize — which is in the sanitiser list, and is what the fix
  // text recommends — left the finding exactly where it was. The tool's own
  // remediation did not clear the tool's own finding.

  it('refutes when a known sanitiser wraps the value at the sink', () => {
    const file = source('known-at-sink.js', [
      'export async function render(out) {',
      '  const r = await fetch("/x.json");',
      '  const m = await r.json();',
      '  out.innerHTML = `<span>${DOMPurify.sanitize(m.version)}</span>`;',
      '}',
    ]);
    const { claim } = trace(file, 4);
    assert.equal(claim.verdict, 'refuted');
  });

  it('refutes when an escaper defined in the file wraps it', () => {
    // Projects write their own and call it anything. A name list cannot find
    // them; the `.replace()` over HTML metacharacters can.
    const file = source('local-escaper.js', [
      'const esc = s => String(s).replace(/[&<>"\']/g, c => c);',
      'export async function render(out) {',
      '  const r = await fetch("/x.json");',
      '  const m = await r.json();',
      '  out.innerHTML = `<span>${esc(m.version)}</span>`;',
      '}',
    ]);
    const { claim } = trace(file, 5);
    assert.equal(claim.verdict, 'refuted');
    assert.match(claim.rationale, /escaping helper defined in this file/);
  });

  // The one that matters. Refuting on the first wrapped use is how a tracer
  // clears a live injection by looking only at the half that was handled.
  it('still reports when only some uses are wrapped', () => {
    const file = source('partly-wrapped.js', [
      'const esc = s => String(s).replace(/[&<>"\']/g, c => c);',
      'export async function render(out) {',
      '  const r = await fetch("/x.json");',
      '  const m = await r.json();',
      '  out.innerHTML = `<span>${esc(m.version)}</span><b>${m.notes}</b>`;',
      '}',
    ]);
    const { claim } = trace(file, 5);
    assert.notEqual(claim.verdict, 'refuted');
  });

  it('still reports an unwrapped value', () => {
    const file = source('unwrapped.js', [
      'export async function render(out) {',
      '  const r = await fetch("/x.json");',
      '  const m = await r.json();',
      '  out.innerHTML = `<span>${m.version}</span>`;',
      '}',
    ]);
    const { claim } = trace(file, 4);
    assert.notEqual(claim.verdict, 'refuted');
  });

  // A `.replace()` that is not an escaper must not become one. Two HTML
  // metacharacters in the class is the bar.
  it('does not treat an ordinary replace as an escaper', () => {
    const file = source('not-an-escaper.js', [
      'const slug = s => String(s).replace(/[ _]/g, "-");',
      'export async function render(out) {',
      '  const r = await fetch("/x.json");',
      '  const m = await r.json();',
      '  out.innerHTML = `<span>${slug(m.version)}</span>`;',
      '}',
    ]);
    const { claim } = trace(file, 5);
    assert.notEqual(claim.verdict, 'refuted');
  });
});

describe('sources the operator already controls', () => {
  // Flask's own `flask shell` reads PYTHONSTARTUP and evals it, exactly as the
  // CPython REPL documents. Confirming that against a project with no known
  // vulnerabilities is the kind of claim that costs a reader their trust in
  // every other confirmation.
  it('stops at likely for a value read from the environment', () => {
    const file = source('startup.py', [
      'import os',
      '',
      'def shell(ctx):',
      '    startup = os.environ.get("PYTHONSTARTUP")',
      '    eval(compile(open(startup).read(), startup, "exec"), ctx)',
    ]);

    const { claim } = trace(file, 5, { rule: 'CODE_INJECTION_EVAL_GENERIC' });
    assert.equal(claim.verdict, 'likely', 'the flow is real; the threat model is not');
    assert.match(claim.rationale, /already runs this process/);
  });

  it('stops at likely for argv, in either language', () => {
    const js = source('cli.js', [
      'export function run(db) {',
      '  const name = process.argv[2];',
      '  return db.raw(`SELECT * FROM t WHERE n = ${name}`);',
      '}',
    ]);
    assert.equal(trace(js, 3).claim.verdict, 'likely');
  });

  it('still confirms a request-sourced value in the same file', () => {
    const file = source('mixed.py', [
      'import os',
      'from flask import request',
      '',
      'def handler(db):',
      '    home = os.environ.get("HOME")',
      '    name = request.args.get("name")',
      '    return db.execute(f"SELECT * FROM t WHERE n = {name}")',
    ]);
    assert.equal(trace(file, 7).claim.verdict, 'confirmed', 'a remote caller controls this one');
  });
});

describe('refuting a traced path', () => {
  it('refutes when a sanitizer produced the value', () => {
    const file = source('sanitized.js', [
      'export function handler(req, db) {',
      '  const userId = parseInt(req.params.id, 10);',
      '  return db.raw(`SELECT * FROM users WHERE id = ${userId}`);',
      '}',
    ]);
    const { claim, finding } = trace(file, 3);
    assert.equal(claim.verdict, 'refuted');
    assert.equal(finding.evidence.verdict, 'refuted');
  });

  it('refutes when the value is a literal in the source', () => {
    const file = source('literal.js', [
      'export function handler(db) {',
      "  const userId = 'system';",
      '  return db.raw(`SELECT * FROM users WHERE id = ${userId}`);',
      '}',
    ]);
    assert.equal(trace(file, 3).claim.verdict, 'refuted');
  });

  it('does not treat a validator applied to some other value as a mitigation', () => {
    const file = source('elsewhere.js', [
      'export function handler(req, db) {',
      '  const email = validateEmail(req.body.email);',
      '  const userId = req.body.id;',
      '  return db.raw(`SELECT * FROM users WHERE id = ${userId}`);',
      '}',
    ]);
    const { claim } = trace(file, 4);
    assert.equal(claim.verdict, 'confirmed', 'the sanitizer guards email, not userId');
  });
});

describe('sinks with more than one input', () => {
  // Regression: the tracer used to return on the first seed that resolved. On
  // NodeGoat's allocations-dao.js that meant reading the coerced half of a
  // two-value template, refuting it, and never looking at the raw half — a
  // live NoSQL injection reported as handled.
  it('confirms when any one input is tainted, however safe the others are', () => {
    const file = source('mixed.js', [
      'export function handler(req, db) {',
      '  const parsedId = parseInt(req.params.id, 10);',
      '  const threshold = req.query.threshold;',
      '  return db.raw(`SELECT * FROM s WHERE id = ${parsedId} AND n > ${threshold}`);',
      '}',
    ]);
    const { claim } = trace(file, 4);
    assert.equal(claim.verdict, 'confirmed', 'the coerced value does not launder the raw one');
  });

  it('refutes only when every input is accounted for', () => {
    const file = source('allsafe.js', [
      'export function handler(req, db) {',
      '  const parsedId = parseInt(req.params.id, 10);',
      '  const parsedMax = parseInt(req.query.max, 10);',
      '  return db.raw(`SELECT * FROM s WHERE id = ${parsedId} AND n > ${parsedMax}`);',
      '}',
    ]);
    const { claim } = trace(file, 4);
    assert.equal(claim.verdict, 'refuted');
    assert.match(claim.rationale, /Every value reaching the sink/);
  });

  it('abstains when one input is safe and another cannot be resolved', () => {
    const file = source('partial.js', [
      'export function handler(req, db, threshold) {',
      '  const parsedId = parseInt(req.params.id, 10);',
      '  return db.raw(`SELECT * FROM s WHERE id = ${parsedId} AND n > ${threshold}`);',
      '}',
    ]);
    assert.equal(trace(file, 3).claim, null, 'a partial trace is not a mitigation');
  });
});

describe('abstaining', () => {
  it('files nothing when the value comes from outside the file', () => {
    const file = source('param.js', [
      'export function handler(userId, db) {',
      '  return db.raw(`SELECT * FROM users WHERE id = ${userId}`);',
      '}',
    ]);
    const { claim, finding } = trace(file, 2);
    assert.equal(claim, null, 'a trace that dies teaches nothing and says nothing');
    assert.equal(finding.evidence.verdict, 'unknown');
  });

  it('leaves languages it has no vocabulary for alone', () => {
    const file = source('handler.go', [
      'func handler(r *http.Request, db *sql.DB) {',
      '\tuserID := r.URL.Query().Get("id")',
      '\tdb.Query("SELECT * FROM users WHERE id = " + userID)',
      '}',
    ]);
    assert.equal(trace(file, 3).claim, null);
  });

  it('never refutes a finding whose evidence is the literal itself', () => {
    const file = source('secret.js', [
      'export const config = {',
      "  apiKey: 'sk-live-000000000000000000000000',",
      '};',
    ]);
    const { claim } = trace(file, 2, { rule: 'HARDCODED_API_KEY', category: 'secret' });
    assert.equal(claim, null, 'a hardcoded secret is proven by being a literal, not disproven');
  });

  it('does not trace a line that is a comment', () => {
    const file = source('documented.js', [
      '/**',
      ' * Never write eval(req.body.x) in a handler.',
      ' */',
      'export const safe = 1;',
    ]);
    assert.equal(trace(file, 2, { rule: 'CODE_INJECTION_EVAL' }).claim, null,
      'a comment is not code that runs');
  });

  it('says nothing about a file it cannot read', () => {
    const { claim } = trace(path.join(ROOT, 'absent.js'), 3);
    assert.equal(claim, null);
  });

  it('ignores identifiers that are only words inside a string', () => {
    const file = source('prose.js', [
      'export function handler(db) {',
      '  return db.raw(`SELECT name FROM users WHERE role = admin`);',
      '}',
    ]);
    assert.equal(trace(file, 2).claim, null, 'SELECT and FROM are not values to walk');
  });
});

describe('Python', () => {
  // The walk is the same; the vocabulary and the scope rule are not. Python
  // closes a function by dedenting, so containment cannot be shared with a
  // language that closes it with a brace.
  it('confirms a value from the Flask request', () => {
    const file = source('app.py', [
      'from flask import request',
      '',
      'def get_user(db):',
      '    user_id = request.args.get("id")',
      '    query = f"SELECT * FROM users WHERE id = {user_id}"',
      '    return db.execute(query)',
    ]);

    const { claim } = trace(file, 5);
    assert.equal(claim.verdict, 'confirmed');
    assert.match(claim.rationale, /Flask request/);
  });

  it('refutes a coerced value', () => {
    const file = source('coerced.py', [
      'from flask import request',
      '',
      'def get_user(db):',
      '    user_id = int(request.args.get("id"))',
      '    query = f"SELECT * FROM users WHERE id = {user_id}"',
      '    return db.execute(query)',
    ]);
    assert.equal(trace(file, 5).claim.verdict, 'refuted');
  });

  it('does not read braces in a plain string as interpolation', () => {
    const file = source('plain.py', [
      'def render(db):',
      '    query = "SELECT * FROM users WHERE meta = {}"',
      '    return db.execute(query)',
    ]);
    assert.equal(trace(file, 3).claim.verdict, 'refuted', 'only an f-string interpolates, so the query is fixed text');
  });

  it('drops self so parameter indexes line up with call sites', () => {
    const dao = source('dao.py', [
      'class UserDAO:',
      '    def __init__(self, db):',
      '        self.db = db',
      '',
      '    def find(self, threshold):',
      '        return self.db.execute(f"SELECT * FROM s WHERE n > {threshold}")',
    ]);
    const routes = source('routes.py', [
      'from flask import request',
      'from dao import UserDAO',
      '',
      'def allocations(dao):',
      '    threshold = request.args.get("threshold")',
      '    return dao.find(threshold)',
    ]);

    const finding = createFinding({
      file: dao, line: 6, rule: 'SQL_INJECTION_TEMPLATE_LITERAL', title: 'SQL injection',
      category: 'injection', severity: 'critical',
    });
    new DataflowInvestigator().investigate([finding], { rootPath: ROOT, files: [dao, routes] });

    const claim = finding.evidence.claims.find((c) => c.source === 'dataflow');
    assert.equal(claim.verdict, 'confirmed', 'threshold is the first argument a caller passes, not the second');
    assert.equal(validateCitations(claim, { rootPath: ROOT }).status, 'valid');
  });

  it('does not treat a sibling def above the sink as its parent', () => {
    const lines = [
      'def sibling(threshold):',
      '    return threshold',
      '',
      'def target(db):',
      '    return db.execute(f"SELECT {threshold}")',
    ];
    const scopes = enclosingFunctions(lines, 5, null, PY);
    assert.deepEqual(scopes.map((s) => s.name), ['target'], 'the sibling dedented before the sink');
  });

  it('sees an outer def when the sink is nested inside a block', () => {
    const lines = [
      'def handler(threshold, db):',
      '    if threshold:',
      '        return db.execute(f"SELECT {threshold}")',
    ];
    assert.deepEqual(enclosingFunctions(lines, 3, null, PY).map((s) => s.name), ['handler']);
  });

  it('does not index a def as a call to itself', () => {
    const dao = source('selfcall.py', [
      'def find(threshold):',
      '    return db.execute(f"SELECT {threshold}")',
    ]);
    const finding = createFinding({
      file: dao, line: 2, rule: 'SQL_INJECTION_TEMPLATE_LITERAL', title: 'x',
      category: 'injection', severity: 'critical',
    });
    new DataflowInvestigator().investigate([finding], { rootPath: ROOT, files: [dao] });
    assert.equal(finding.evidence.verdict, 'unknown', 'no caller exists, so nothing is established');
  });
});

describe('assignment sinks', () => {
  // `document.body.innerHTML = "<b>" + user` has one input and three words that
  // only name the sink. Confirmation needs one seed so it worked; refutation
  // needs all of them, so an assignment sink could never be refuted.
  it('refutes a sanitized value assigned to a property sink', () => {
    const file = source('assign.js', [
      'export function render(raw) {',
      '  const safe = escapeHtml(raw);',
      '  document.body.innerHTML = "<b>" + safe + "</b>";',
      '}',
    ]);
    assert.equal(trace(file, 3, { rule: 'XSS_INNERHTML' }).claim.verdict, 'refuted');
  });

  it('still confirms a tainted value assigned to the same sink', () => {
    const file = source('assign2.js', [
      'export function render() {',
      '  const name = location.hash.slice(1);',
      '  document.body.innerHTML = "<b>" + name + "</b>";',
      '}',
    ]);
    assert.equal(trace(file, 3, { rule: 'XSS_INNERHTML' }).claim.verdict, 'confirmed');
  });

  it('does not mistake a comparison for an assignment', () => {
    const file = source('compare.js', [
      'export function check(db, req) {',
      '  const id = req.query.id;',
      '  return db.raw(`SELECT * FROM t WHERE a == ${id}`);',
      '}',
    ]);
    assert.equal(trace(file, 3).claim.verdict, 'confirmed', 'the seed is still on the right of ==');
  });
});

describe('a call is not its arguments', () => {
  // `const rows = await db.query(sql, req.params.id)` assigns what the database
  // gave back. Reading the request inside the parentheses as the origin of
  // `rows` confirms a finding about data the caller never controlled — and that
  // shape is one of the most common lines in any web application. Found by
  // auditing a confirmation against a real Express API.
  it('does not treat a return value as its tainted argument', () => {
    const file = source('opaque.js', [
      'export async function handler(req, res, db) {',
      '  const rows = await db.query("SELECT 1", req.params.id);',
      '  res.json(rows);',
      '}',
    ]);
    assert.equal(trace(file, 3, { rule: 'API_EXCESSIVE_DATA', category: 'api' }).claim, null,
      'what the database returned is not what the caller sent');
  });

  it('still follows a transform that hands its argument back', () => {
    const file = source('transform.js', [
      'export function handler(req, res) {',
      '  const parsed = JSON.parse(req.body.raw);',
      '  res.json(parsed);',
      '}',
    ]);
    assert.equal(trace(file, 3, { rule: 'API_EXCESSIVE_DATA', category: 'api' }).claim.verdict, 'confirmed');
  });

  it('still confirms when the source is the receiver, not an argument', () => {
    const file = source('receiver.js', [
      'export function handler(req, res) {',
      '  const id = req.query.get("id");',
      '  res.json(id);',
      '}',
    ]);
    assert.equal(trace(file, 3, { rule: 'API_EXCESSIVE_DATA', category: 'api' }).claim.verdict, 'confirmed');
  });

  it('is unaffected for a plain member access', () => {
    const file = source('member.js', [
      'export function handler(req, res) {',
      '  const id = req.params.id;',
      '  res.json(id);',
      '}',
    ]);
    assert.equal(trace(file, 3, { rule: 'API_EXCESSIVE_DATA', category: 'api' }).claim.verdict, 'confirmed');
  });

  it('does not call a request-body spread a confirmed mass-assignment exploit', () => {
    const file = source('mass-assignment.js', [
      'export async function handler(req) {',
      '  return createUser({ ...req.body.user });',
      '}',
    ]);
    const { claim } = trace(file, 2, {
      rule: 'API_SPREAD_BODY', category: 'api',
    });

    assert.equal(claim.verdict, 'likely');
    assert.match(claim.rationale, /cannot establish which fields the callee accepts or persists/);
  });

  it('caps direct ORM body spreads until writable model fields are known', () => {
    const file = source('orm-mass-assignment.js', [
      'export async function handler(req) {',
      '  return prisma.user.create({ data: { ...req.body } });',
      '}',
    ]);
    const { claim } = trace(file, 2, {
      rule: 'MASS_ASSIGNMENT', category: 'api',
    });

    assert.equal(claim.verdict, 'likely');
    assert.match(claim.rationale, /cannot establish which fields the model accepts or persists/);
  });
});

describe('client-side sources', () => {
  it('confirms a value from the page URL', () => {
    const file = source('dom.js', [
      'export function render(el) {',
      '  const name = location.hash.slice(1);',
      '  el.innerHTML = `<b>${name}</b>`;',
      '}',
    ]);
    const { claim } = trace(file, 3, { rule: 'XSS_INNERHTML' });
    assert.equal(claim.verdict, 'confirmed');
    assert.match(claim.rationale, /page URL/);
  });

  it('confirms a postMessage payload', () => {
    const file = source('msg.js', [
      'window.addEventListener("message", (event) => {',
      '  const body = event.data;',
      '  document.body.innerHTML = body;',
      '});',
    ]);
    assert.equal(trace(file, 3, { rule: 'XSS_INNERHTML' }).claim.verdict, 'confirmed');
  });

  it('stops at likely for a server response, and says why', () => {
    const file = source('xhr.js', [
      'export function render(el, xhr) {',
      '  const users = JSON.parse(xhr.responseText);',
      '  el.innerHTML = users;',
      '}',
    ]);
    const { claim } = trace(file, 3, { rule: 'XSS_INNERHTML' });
    assert.equal(claim.verdict, 'likely');
    assert.match(claim.rationale, /depends on what produced it/);
    assert.doesNotMatch(claim.rationale, /already runs this process/, 'that is a different reason entirely');
  });
});

describe('functions handed to an iterator', () => {
  // users.forEach(updateTable) is a call site that a search for `updateTable(`
  // never finds. Twenty innerHTML findings in DVWA were unresolved because of it.
  it('treats an iterator receiver as the argument', () => {
    const file = source('table.js', [
      'export function populate(xhr, table) {',
      '  const users = JSON.parse(xhr.responseText);',
      '  users.forEach(updateTable);',
      '',
      '  function updateTable(user) {',
      '    table.innerHTML = user;',
      '  }',
      '}',
    ]);

    const finding = createFinding({
      file, line: 6, rule: 'XSS_INNERHTML', title: 'XSS',
      category: 'vulnerability', severity: 'high',
    });
    new DataflowInvestigator().investigate([finding], { rootPath: ROOT, files: [file] });

    const claim = finding.evidence.claims.find((c) => c.source === 'dataflow');
    assert.equal(claim.verdict, 'likely');
    assert.ok(claim.attackPath.some((s) => s.includes('updateTable is called here')));
  });

  it('does not treat an inline arrow as a named callback', () => {
    const file = source('inline.js', [
      'export function run(items, el) {',
      '  items.forEach((item) => { el.innerHTML = item; });',
      '}',
    ]);
    assert.equal(trace(file, 2, { rule: 'XSS_INNERHTML' }).claim, null, 'nothing named to look up');
  });
});

describe('inline arrow callbacks', () => {
  // `arr.forEach(x => f(x))` and `arr.forEach(f)` describe the same flow. One
  // was traceable and the other was not, purely because of how it was written.
  it('traces through an arrow into a named function', () => {
    const file = source('arrow-call.js', [
      'function renderRow(user, cell) {',
      '  cell.innerHTML = "<b>" + user + "</b>";',
      '}',
      '',
      'export function populate(cell) {',
      '  const users = location.hash.slice(1).split(",");',
      '  users.forEach((user) => renderRow(user, cell));',
      '}',
    ]);

    const finding = createFinding({
      file, line: 2, rule: 'XSS_INNERHTML', title: 'XSS',
      category: 'vulnerability', severity: 'high',
    });
    new DataflowInvestigator().investigate([finding], { rootPath: ROOT, files: [file] });

    const claim = finding.evidence.claims.find((c) => c.source === 'dataflow');
    assert.equal(claim.verdict, 'confirmed');
    assert.ok(claim.attackPath.some((s) => s.includes('is each users in turn')));
  });

  it('traces when the sink sits directly inside the arrow', () => {
    const file = source('arrow-inline.js', [
      'export function populate(cell) {',
      '  const users = location.hash.slice(1).split(",");',
      '  users.forEach((user) => {',
      '    cell.innerHTML = user;',
      '  });',
      '}',
    ]);
    assert.equal(trace(file, 4, { rule: 'XSS_INNERHTML' }).claim.verdict, 'confirmed');
  });

  it('refutes when the collection was sanitized', () => {
    const file = source('arrow-safe.js', [
      'export function populate(cell) {',
      '  const users = escapeHtml(location.hash.slice(1)).split(",");',
      '  users.forEach((user) => {',
      '    cell.innerHTML = user;',
      '  });',
      '}',
    ]);
    assert.equal(trace(file, 4, { rule: 'XSS_INNERHTML' }).claim.verdict, 'refuted');
  });

  it('does not borrow a receiver from an unrelated arrow', () => {
    const file = source('arrow-sibling.js', [
      'export function populate(cell, safe) {',
      '  const tainted = location.hash.slice(1).split(",");',
      '  tainted.forEach((other) => track(other));',
      '  safe.forEach((user) => {',
      '    cell.innerHTML = user;',
      '  });',
      '}',
    ]);
    const claim = trace(file, 5, { rule: 'XSS_INNERHTML' }).claim;
    assert.notEqual(claim?.verdict, 'confirmed', 'the tainted collection belongs to a different callback');
  });

  it('does not apply the arrow shim to Python lambdas', () => {
    // The sink's value is a lambda parameter. Resolving it would need the same
    // reasoning as a JavaScript arrow, and guessing at Python's shapes with a
    // JavaScript-shaped rule is how a trace ends up in the wrong collection.
    const dao = source('render.py', [
      'def render(user, db):',
      '    return db.execute(f"SELECT * FROM t WHERE n = {user}")',
    ]);
    const routes = source('routes.py', [
      'from flask import request',
      'from render import render',
      '',
      'def populate(db):',
      '    users = request.args.get("u").split(",")',
      '    list(map(lambda u: render(u, db), users))',
    ]);

    const finding = createFinding({
      file: dao, line: 2, rule: 'PYTHON_SQL_FSTRING', title: 'x',
      category: 'injection', severity: 'critical',
    });
    new DataflowInvestigator().investigate([finding], { rootPath: ROOT, files: [dao, routes] });
    assert.equal(finding.evidence.verdict, 'unknown', 'abstains rather than guessing');
  });
});

describe('crossing the function boundary', () => {
  // The dominant shape in real handler code: the sink is in a helper, the value
  // arrives as a parameter, and the caller lives in another file. Found against
  // NodeGoat's allocations-dao.js, where the tainted value is destructured in a
  // route file and passed into a DAO.
  const withCaller = (callerBody) => {
    source('dao.js', [
      'export function runQuery(db, threshold) {',
      '  return db.raw(`SELECT * FROM s WHERE n > \'${threshold}\'`);',
      '}',
    ]);
    source('caller.js', callerBody);
    return {
      dao: path.join(ROOT, 'dao.js'),
      files: [path.join(ROOT, 'dao.js'), path.join(ROOT, 'caller.js')],
    };
  };

  const traceWithFiles = (file, line, files) => {
    const finding = createFinding({
      file, line, rule: 'SQL_INJECTION_TEMPLATE_LITERAL', title: 'SQL injection',
      category: 'injection', severity: 'critical',
    });
    new DataflowInvestigator().investigate([finding], { rootPath: ROOT, files });
    return finding.evidence.claims.find((c) => c.source === 'dataflow') || null;
  };

  it('confirms through a caller in another file', () => {
    const { dao, files } = withCaller([
      "import { runQuery } from './dao.js';",
      'export function handler(req, db) {',
      '  const threshold = req.query.threshold;',
      '  return runQuery(db, threshold);',
      '}',
    ]);

    const claim = traceWithFiles(dao, 2, files);
    assert.equal(claim.verdict, 'confirmed');
    assert.ok(claim.attackPath.some((step) => step.includes('runQuery is called here')),
      'the path names the boundary it crossed');
  });

  it('resolves a value destructured across several lines', () => {
    const { dao, files } = withCaller([
      "import { runQuery } from './dao.js';",
      'export function handler(req, db) {',
      '  const {',
      '    threshold',
      '  } = req.query;',
      '  return runQuery(db, threshold);',
      '}',
    ]);

    assert.equal(traceWithFiles(dao, 2, files).verdict, 'confirmed', 'formatters write destructuring this way constantly');
  });

  it('cites the caller file for the caller hops', () => {
    const { dao, files } = withCaller([
      "import { runQuery } from './dao.js';",
      'export function handler(req, db) {',
      '  const threshold = req.query.threshold;',
      '  return runQuery(db, threshold);',
      '}',
    ]);

    const claim = traceWithFiles(dao, 2, files);
    assert.equal(validateCitations(claim, { rootPath: ROOT }).status, 'valid');
    const files_ = new Set(claim.citations.map((c) => path.basename(c.file)));
    assert.deepEqual([...files_].sort(), ['caller.js', 'dao.js'], 'a cross-file trace cites both files');
  });

  it('refutes when the only caller passes a value it does not control', () => {
    const { dao, files } = withCaller([
      "import { runQuery } from './dao.js';",
      'export function handler(req, db) {',
      '  return runQuery(db, parseInt(req.query.threshold, 10));',
      '}',
    ]);

    assert.equal(traceWithFiles(dao, 2, files).verdict, 'refuted');
  });

  it('confirms when any one caller is tainted, however safe the others are', () => {
    source('dao.js', [
      'export function runQuery(db, threshold) {',
      '  return db.raw(`SELECT * FROM s WHERE n > \'${threshold}\'`);',
      '}',
    ]);
    source('safe-caller.js', [
      "import { runQuery } from './dao.js';",
      'export const a = (db) => runQuery(db, 5);',
    ]);
    source('bad-caller.js', [
      "import { runQuery } from './dao.js';",
      'export const b = (req, db) => runQuery(db, req.query.threshold);',
    ]);

    const files = ['dao.js', 'safe-caller.js', 'bad-caller.js'].map((f) => path.join(ROOT, f));
    assert.equal(traceWithFiles(path.join(ROOT, 'dao.js'), 2, files).verdict, 'confirmed');
  });

  it('abstains when a caller argument cannot be resolved', () => {
    const { dao, files } = withCaller([
      "import { runQuery } from './dao.js';",
      'export function handler(db, threshold) {',
      '  return runQuery(db, threshold);',
      '}',
    ]);

    assert.equal(traceWithFiles(dao, 2, files), null, 'one boundary, not a call tree');
  });

  it('does not resolve a common function name without an import link', () => {
    source('dao.js', [
      'export function handler(db, threshold) {',
      '  return db.raw(`SELECT * FROM s WHERE n > \'${threshold}\'`);',
      '}',
    ]);
    source('unrelated.js', [
      'export const go = (req) => handler(req.db, req.query.threshold);',
    ]);

    const files = ['dao.js', 'unrelated.js'].map((f) => path.join(ROOT, f));
    assert.equal(traceWithFiles(path.join(ROOT, 'dao.js'), 2, files), null,
      'some other `handler` in the repo is not evidence about this one');
  });

  it('files nothing when no file list was provided', () => {
    withCaller([
      "import { runQuery } from './dao.js';",
      'export function handler(req, db) {',
      '  return runQuery(db, req.query.threshold);',
      '}',
    ]);
    assert.equal(traceWithFiles(path.join(ROOT, 'dao.js'), 2, null), null,
      'the pass never crawls the disk on its own');
  });
});

describe('enclosing scopes', () => {
  it('returns outer functions, not just the nearest', () => {
    const lines = [
      'this.getByThreshold = (userId, threshold, callback) => {',
      '  const criteria = () => {',
      '    if (threshold) {',
      '      return { $where: `n > ${threshold}` };',
      '    }',
      '  };',
      '};',
    ];
    const scopes = enclosingFunctions(lines, 4);
    const names = scopes.map((s) => s.name);

    assert.ok(names.includes('criteria'), 'the nearest scope');
    assert.ok(names.includes('getByThreshold'), 'and the one that declares the parameter');
    assert.equal(names.includes('if'), false, 'a condition is not a parameter list');
  });

  it('ignores a function whose body closed before the target line', () => {
    const lines = [
      'function sibling(a) {',
      '  return a;',
      '}',
      'const x = 1;',
    ];
    assert.deepEqual(enclosingFunctions(lines, 4), []);
  });
});

describe('precedence in production', () => {
  it('outranks the heuristic pass when they disagree', () => {
    const file = source('conflict.js', [
      'export function handler(req, db) {',
      '  const userId = parseInt(req.params.id, 10);',
      '  return db.raw(`SELECT * FROM users WHERE id = ${userId}`);',
      '}',
    ]);
    const finding = createFinding({
      file, line: 3, rule: 'SQL_INJECTION_TEMPLATE_LITERAL', title: 'SQL injection',
      category: 'injection', severity: 'critical',
    });

    // The heuristic sees "req.params" in the window and calls it likely.
    attachEvidence(finding, createClaim({ source: 'heuristic', verdict: 'likely', rationale: 'user input nearby' }));
    new DataflowInvestigator().investigate([finding], { rootPath: ROOT });

    assert.equal(finding.evidence.verdict, 'refuted');
    assert.deepEqual(finding.evidence.decidedBy, ['dataflow']);
  });
});
