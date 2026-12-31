/**
 * What "critical" means: the pairs below differ only in the evidence.
 */
import { uncapped } from './helpers/uncapped.js';
import { after, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildOrchestrator } from '../agents/index.js';
import { SECRET_PATTERNS } from '../utils/patterns.js';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'critical-'));
after(() => fs.rmSync(root, { recursive: true, force: true }));

let n = 0;
async function scan(files) {
  const dir = path.join(root, `app-${n += 1}`);
  for (const [name, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), body);
  }
  const { findings } = await buildOrchestrator(dir, { quiet: true }).runAll(dir, { quiet: true });
  return uncapped(findings);
}
const at = (findings, rule) => findings.filter((f) => f.rule === rule).map((f) => f.severity);

describe('a critical finding needs evidence', () => {
  it('keeps a shell command built from the request, lowers one built from a constant', async () => {
    const outside = await scan({ 'src/run.js': "import { exec } from 'child_process';\napp.get('/', (req, res) => { exec(`ping ${req.query.host}`); });\n" });
    assert.ok(at(outside, 'CMD_INJECTION_EXEC_TEMPLATE').includes('critical'));
    const inside = await scan({ 'src/run.js': "import { execSync } from 'child_process';\nconst REF = 'main';\nexecSync(`git show ${REF}`);\n" });
    assert.ok(!at(inside, 'CMD_INJECTION_EXEC_TEMPLATE').includes('critical'));
  });

  it('follows the request value through a variable', async () => {
    const findings = await scan({ 'src/run.js': "import { exec } from 'child_process';\napp.get('/', (req, res) => {\n  const host = req.query.host;\n  exec(`ping ${host}`);\n});\n" });
    assert.ok(at(findings, 'CMD_INJECTION_EXEC_TEMPLATE').includes('critical'));
  });

  it('raises code that runs a traced request value', async () => {
    const app = (body) => scan({ 'src/app.py': `import base64\nimport pickle\nimport subprocess\nfrom flask import request\n\n\ndef view(db):\n${body}` });
    assert.deepEqual(at(await app('    x = request.form.get("x")\n    return eval(x)\n'), 'CODE_INJECTION_EVAL_GENERIC'), ['critical']);
    assert.ok(!at(await app('    x = "1 + 1"\n    return eval(x)\n'), 'CODE_INJECTION_EVAL_GENERIC').includes('critical'));
    assert.deepEqual(at(await app('    host = request.form.get("h")\n    cmd = f"dig {host}"\n    subprocess.Popen(\n        cmd, shell=True\n    )\n'), 'PYTHON_SUBPROCESS_SHELL'), ['critical']);
    assert.deepEqual(at(await app('    raw = request.form.get("d")\n    data = base64.b64decode(raw)\n    return pickle.loads(data)\n'), 'UNSAFE_DESERIALIZE_PICKLE'), ['critical']);
    assert.deepEqual(at(await app('    name = request.form.get("n")\n    q = f"SELECT * FROM users WHERE name=\'{name}\'"\n    db.execute(q)\n'), 'PYTHON_SQL_FSTRING'), ['critical']);
  });

  it('separates a value in SQL from a table name, and SQL from English', async () => {
    const lines = (body) => scan({ 'src/db.py': body }).then((f) => f.filter((x) => x.rule === 'PYTHON_SQL_FSTRING').map((x) => x.line));
    assert.deepEqual(await lines([
      'a = f"UPDATE {User.__tablename__} SET name=:name WHERE id=:id"',
      'b = f"SELECT id FROM {table}"',
      'c = f"Run `app update --set-channel {channel}` first"',
      'd = f"DELETE FROM users WHERE id IN ({placeholders})"',
      'e = f"SELECT * FROM users WHERE id = {user_id}"',
      'f = f"select * from users where name = \'{name}\'"',
      '',
    ].join('\n')), [5, 6]);
  });

  it('follows a value that is trimmed on the way', async () => {
    const body = (first) => `app.get('/', (req, res) => {\n  let q = ${first};\n  q = (q.length <= 200) ? q : q.substring(0, 200);\n  db.query(\`SELECT * FROM items WHERE name = '\${q}'\`);\n});\n`;
    assert.ok(at(await scan({ 'src/a.js': body('req.query.q') }), 'SQL_INJECTION_TEMPLATE_LITERAL').includes('critical'));
    assert.ok(!at(await scan({ 'src/a.js': body("'fixed'") }), 'SQL_INJECTION_TEMPLATE_LITERAL').includes('critical'));
  });

  it('knows the caller does not choose where an upload is stored', async () => {
    const body = (arg) => `import fs from 'fs';\napp.post('/', async (req, res) => { res.send(await fs.readFile(${arg})); });\n`;
    assert.deepEqual(at(await scan({ 'src/a.js': body('req.file.path') }), 'PATH_TRAVERSAL_FS'), []);
    const chosen = await scan({ 'src/a.js': body('req.query.path') });
    assert.deepEqual(at(chosen, 'PATH_TRAVERSAL_FS'), ['critical']);
    assert.deepEqual(at(chosen, 'VIBE_PATH_TRAVERSAL'), [], 'one weakness on one line is reported once');
  });

  it('says why a finding was lowered', async () => {
    const findings = await scan({ 'src/load.py': 'import pickle\n\n\ndef load(path):\n    return pickle.loads(open(path, "rb").read())\n' });
    const f = findings.find((x) => x.rule === 'UNSAFE_DESERIALIZE_PICKLE');
    assert.equal(f.severity, 'high');
    assert.match(f.severityNote, /no outside input was traced/);
  });

  it('separates pull_request_target from checking out the pull request', async () => {
    const on = 'on:\n  pull_request_target:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n';
    const safe = await scan({ '.github/workflows/a.yml': on });
    assert.deepEqual(at(safe, 'CICD_PR_TARGET_CHECKOUT'), []);
    const unsafe = await scan({ '.github/workflows/a.yml': `${on}        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n` });
    assert.deepEqual(at(unsafe, 'CICD_PR_TARGET_CHECKOUT'), ['critical']);
  });

  it('treats a card number as one only when it could be', async () => {
    const findings = await scan({ 'src/a.js': "const at = 4539578763621486.5;\nconst test = '4111111111111111';\n" });
    assert.deepEqual(at(findings, 'PII_CREDIT_CARD_IN_CODE'), []);
    const real = await scan({ 'src/a.js': "const card = '4539578763621486';\n" });
    assert.deepEqual(at(real, 'PII_CREDIT_CARD_IN_CODE'), ['critical']);
  });

  it('needs key material after a private key header', () => {
    const { pattern } = SECRET_PATTERNS.find((p) => p.name === 'Private Key Block');
    const hit = (text) => { pattern.lastIndex = 0; return pattern.test(text); };
    const header = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
    assert.ok(hit(`${header}\n`));
    assert.ok(hit(`KEY="${header}\\nMIIEvQIBADANBgkqhkiG9w0B"`));
    assert.ok(!hit(`placeholder="${header}"`));
    assert.ok(!hit(`"hint": "${header}\\n...\\n-----END PRIVATE KEY-----"`));
  });
});

describe('PHP request values', () => {
  const php = (body) => scan({ 'web/page.php': `<?php\n${body}\n` });

  it('follows a request value into SQL, a command, an include and the page', async () => {
    const findings = await php([
      "$id = $_GET['id'];",
      '$sql = "SELECT * FROM users WHERE id = \'$id\'";',
      "$out = shell_exec('ping ' . $id);",
      "include($_GET['page']);",
      "echo 'Hello ' . $id;",
    ].join('\n'));
    assert.deepEqual(at(findings, 'PHP_SQL_INJECTION'), ['critical']);
    assert.deepEqual(at(findings, 'PHP_COMMAND_INJECTION'), ['critical']);
    assert.deepEqual(at(findings, 'PHP_FILE_INCLUSION'), ['critical']);
    assert.deepEqual(at(findings, 'PHP_REFLECTED_XSS'), ['high']);
  });

  it('reads files with Windows line endings', async () => {
    const findings = await php("$id = $_GET['id'];\r\n$out = system('ping ' . $id);\r");
    assert.deepEqual(at(findings, 'PHP_COMMAND_INJECTION'), ['critical']);
  });

  it('stops at a cast, an escape, a bound value or a fresh assignment', async () => {
    const findings = await php([
      "$id = (int) $_GET['id'];",
      '$a = "SELECT * FROM users WHERE id = $id";',
      "$host = escapeshellarg($_GET['host']);",
      "$out = shell_exec('ping ' . $host);",
      "$q = $db->prepare('SELECT * FROM users WHERE name = ?'); $q->execute([$_GET['name']]);",
      "$page = $_GET['page'];",
      "$page = 'home.php';",
      'include($page);',
      "echo htmlspecialchars($_GET['name']);",
      "$n = $_GET['n'];",
      'if (is_numeric($n)) {',
      "  system('kill ' . $n);",
      '}',
    ].join('\n'));
    assert.deepEqual(findings.filter((f) => /^PHP_/.test(f.rule)).map((f) => `${f.rule}:${f.line}`), []);
  });
});
