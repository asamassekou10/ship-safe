/**
 * Pairs of safe and unsafe code around the same call.
 *
 * Each unsafe case must be serious (critical or high) and each safe one must
 * not be. The unsafe ones look like the safe ones on purpose: a check on the
 * wrong value, one that only logs, a pattern without `^`.
 */

import { uncapped } from './helpers/uncapped.js';
import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { InjectionTester } from '../agents/injection-tester.js';
import { PhpFlowAgent } from '../agents/php-flow-agent.js';
import { SSRFProber } from '../agents/ssrf-prober.js';
import { DataflowInvestigator } from '../agents/dataflow-investigator.js';
import { requireCriticalEvidence } from '../utils/critical-evidence.js';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-checked-'));
after(() => fs.rmSync(root, { recursive: true, force: true }));

let count = 0;
async function serious(ext, code, more = {}) {
  const dir = path.join(root, String(count++));
  fs.mkdirSync(dir);
  const file = path.join(dir, `app.${ext}`);
  fs.writeFileSync(file, code);
  const files = [file];
  for (const [name, text] of Object.entries(more)) {
    fs.writeFileSync(path.join(dir, name), text);
    files.push(path.join(dir, name));
  }
  const context = { rootPath: dir, files, recon: {}, options: {} };
  const found = [];
  for (const Agent of [InjectionTester, PhpFlowAgent, SSRFProber]) found.push(...await new Agent().analyze(context));
  new DataflowInvestigator().investigate(found, { rootPath: dir, files });
  return uncapped(requireCriticalEvidence(found)).filter((f) => ['critical', 'high'].includes(f.severity));
}

const route = (body) => `const express = require('express');
const { exec, execSync, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const db = require('./db');
const app = express();
const ALLOWED = ['name', 'date'];
const COLUMNS = { name: 'name', date: 'created_at' };
const HOSTS = new Set(['api.example.com']);
const ROOT = path.resolve(__dirname, 'files');
app.get('/x', async (req, res) => {
${body}
});
`;
const flask = (body) => `import os, re, sqlite3, subprocess
from pathlib import Path
from urllib.parse import urlparse
import requests
from flask import Flask, request, abort, send_file
app = Flask(__name__)
db = sqlite3.connect('x')
ALLOWED = {'name', 'date'}
BASE = Path('/srv/files').resolve()
HOSTS = ['api.example.com']
@app.route('/x')
def x():
${body}
`;
const SORT = "  const sort = req.query.sort;\n";
const RUN = "\n  res.json(await db.query(`SELECT * FROM items ORDER BY ${sort}`));";
const PY_RUN = '\n    return str(db.execute(f"SELECT * FROM items ORDER BY {sort}").fetchall())';
const PY_SORT = "    sort = request.args['sort']\n";

const SAFE = {
  js: {
    'an allow list that returns': SORT + "  if (!ALLOWED.includes(sort)) return res.status(400).end();" + RUN,
    'an allow list that throws, in a block': SORT + "  if (!ALLOWED.includes(sort)) {\n    log(sort);\n    throw new Error('no');\n  }" + RUN,
    'indexOf': SORT + "  if (ALLOWED.indexOf(sort) === -1) return res.end();" + RUN,
    'a list written in place': SORT + "  if (!['a', 'b'].includes(sort)) return res.end();" + RUN,
    'a fallback written over it': "  let sort = req.query.sort;\n  if (!ALLOWED.includes(sort)) sort = 'name';" + RUN,
    'a fallback in a ternary': "  const sort = ALLOWED.includes(req.query.sort) ? req.query.sort : 'name';" + RUN,
    'digits only': SORT + "  if (!/^\\d+$/.test(sort)) return res.end();" + RUN,
    'the call inside the check': SORT + "  if (ALLOWED.includes(sort)) {\n    return res.json(await db.query(`SELECT * FROM items ORDER BY ${sort}`));\n  }\n  res.end();",
    'two exact values': SORT + "  if (sort !== 'name' && sort !== 'date') return res.end();" + RUN,
    'missing or not allowed': SORT + "  if (!sort || !ALLOWED.includes(sort)) return res.end();" + RUN,
    'a lookup table': "  const sort = COLUMNS[req.query.sort] || 'name';" + RUN,
    'a table key check': SORT + "  if (!Object.hasOwn(COLUMNS, sort)) return res.end();" + RUN,
    'the request value itself is checked': "  if (!ALLOWED.includes(req.query.sort)) return res.end();\n  res.json(await db.query(`SELECT * FROM items ORDER BY ${req.query.sort}`));",
    'checked, then named': "  if (!ALLOWED.includes(req.query.sort)) return res.end();\n" + SORT + RUN,
    'a flag for the check': SORT + "  const ok = ALLOWED.includes(sort);\n  if (!ok) return res.end();" + RUN,
    'a checked value in a built command': "  const host = req.query.host;\n  if (!/^[a-z0-9.-]+$/.test(host)) return res.end();\n  const cmd = 'ping -c1 ' + host;\n  exec(cmd);",
    'a path held inside the folder': "  const file = path.resolve(ROOT, req.query.f);\n  if (!file.startsWith(ROOT + path.sep)) return res.end();\n  res.send(fs.readFileSync(file));",
    'a known host': "  const url = new URL(req.query.url);\n  if (!HOSTS.has(url.hostname)) return res.end();\n  res.send(await fetch(url));",
    'a number': "  const id = Number(req.query.id);\n  let sql = 'SELECT * FROM t WHERE 1=1';\n  sql += ' AND id = ' + id;\n  res.json(await db.query(sql));",
    'bound values in a built query': "  let sql = 'SELECT * FROM t WHERE 1=1';\n  const args = [];\n  if (req.query.n) { sql += ' AND n = ?'; args.push(req.query.n); }\n  res.json(await db.query(sql, args));",
    'a fixed command': "  const cmd = 'uptime';\n  exec(cmd);",
    'a schema with fixed values': "  const { sort } = z.object({ sort: z.enum(['a', 'b']) }).parse(req.query);" + RUN,
    'text before a Mongo filter': "  const email = String(req.body.email);\n  res.json(await User.findOne({ email }));",
    'the whole handler on one line': "  const sort = req.query.sort; if (!ALLOWED.includes(sort)) return res.end(); res.json(await db.query(`SELECT * FROM items ORDER BY ${sort}`));",
    'the same name in another route': "  res.end(req.query.p);\n});\napp.get('/a', (req, res) => {\n  const p = req.query.p;\n  res.end(p);\n});\napp.get('/b', (req, res) => {\n  const p = path.join(ROOT, 'fixed.txt');\n  res.send(fs.readFileSync(p));",
  },
  py: {
    'an allow list that aborts': PY_SORT + "    if sort not in ALLOWED:\n        abort(400)" + PY_RUN,
    'an allow list that returns, on one line': PY_SORT + "    if sort not in ALLOWED: return 'no', 400" + PY_RUN,
    'a fallback written over it': PY_SORT + "    if sort not in ALLOWED:\n        sort = 'name'" + PY_RUN,
    'a fallback in one expression': "    sort = request.args['sort'] if request.args['sort'] in ALLOWED else 'name'" + PY_RUN,
    'a whole match': PY_SORT + "    if not re.fullmatch(r'[a-z_]+', sort):\n        abort(400)" + PY_RUN,
    'digits': PY_SORT + "    if not sort.isdigit():\n        abort(400)" + PY_RUN,
    'the call inside the check': PY_SORT + "    if sort in ALLOWED:\n        return str(db.execute(f\"SELECT * FROM items ORDER BY {sort}\").fetchall())\n    return ''",
    'a path held inside the folder': "    target = (BASE / request.args['f']).resolve()\n    if not target.is_relative_to(BASE):\n        abort(404)\n    return send_file(target)",
    'a known host': "    url = request.args['url']\n    if urlparse(url).hostname not in HOSTS:\n        abort(400)\n    return requests.get(url).text",
    'a checked value in a built command': "    host = request.args['h']\n    if not re.match(r'^[a-z0-9.]+$', host):\n        abort(400)\n    cmd = 'ping -c1 ' + host\n    os.system(cmd)\n    return ''",
    'bound values in a built query': "    q = 'SELECT * FROM t WHERE 1=1'\n    args = []\n    if 'n' in request.args:\n        q += ' AND n = ?'\n        args.append(request.args['n'])\n    return str(db.execute(q, args).fetchall())",
  },
  php: {
    'an allow list that exits': "$s = $_GET['s'];\nif (!in_array($s, ['a', 'b'], true)) { http_response_code(400); exit; }\n$r = $db->query(\"SELECT * FROM t ORDER BY $s\");",
    'an allow list that dies on the next line': "$s = $_GET['s'];\nif (!in_array($s, $ok, true)) {\n  die('no');\n}\n$sql = \"SELECT * FROM t\";\n$sql .= \" ORDER BY \" . $s;\n$r = mysqli_query($db, $sql);",
    'a fallback written over it': "$s = $_GET['s'];\nif (!in_array($s, $ok, true)) $s = 'name';\n$r = $db->query(\"SELECT * FROM t ORDER BY $s\");",
    'an anchored pattern': "$h = $_GET['h'];\nif (!preg_match('/^[a-z0-9.]+$/D', $h)) { exit; }\nsystem('ping ' . $h);",
    'the call inside the check': "$id = $_GET['id'];\nif (ctype_digit($id)) {\n  $r = $db->query(\"SELECT * FROM t WHERE id = $id\");\n}",
    'bound values': "$n = $_GET['n'];\n$sql = \"SELECT * FROM t WHERE n = ?\";\n$st = $db->prepare($sql);\n$st->execute([$n]);",
    'an upload with its own name': "$name = bin2hex(random_bytes(16)) . '.png';\nmove_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $name);",
  },
};

const UNSAFE = {
  js: {
    'a check that only logs': SORT + "  if (!ALLOWED.includes(sort)) console.log('odd sort');" + RUN,
    'a check on another value': SORT + "  if (!ALLOWED.includes(req.query.dir)) return res.end();" + RUN,
    'a pattern without anchors': SORT + "  if (!/\\d+/.test(sort)) return res.end();" + RUN,
    'a pattern with one anchor': SORT + "  if (!/^\\w+/.test(sort)) return res.end();" + RUN,
    'the check the wrong way round': SORT + "  if (ALLOWED.includes(sort)) return res.end();" + RUN,
    'a check for a value at all': SORT + "  if (!sort) return res.end();" + RUN,
    'a length check': SORT + "  if (sort.length > 40) return res.end();" + RUN,
    'a type check': SORT + "  if (typeof sort !== 'string') return res.end();" + RUN,
    'an allow list from the request': SORT + "  if (!req.query.allowed.includes(sort)) return res.end();" + RUN,
    'either of two checks': SORT + "  if (!ALLOWED.includes(sort) && req.query.strict) return res.end();" + RUN,
    'changed again after the check': "  let sort = req.query.sort;\n  if (!ALLOWED.includes(sort)) return res.end();\n  sort = req.query.other;" + RUN,
    'a check in a block that is over': SORT + "  if (req.query.strict) {\n    if (!ALLOWED.includes(sort)) return res.end();\n  }" + RUN,
    'a check that comes later': SORT + "  const rows = await db.query(`SELECT * FROM items ORDER BY ${sort}`);\n  if (!ALLOWED.includes(sort)) return res.end();\n  res.json(rows);",
    'the wrong arm of a ternary': "  const sort = ALLOWED.includes(req.query.sort) ? 'name' : req.query.sort;" + RUN,
    'a schema that takes any text': "  const { sort } = z.object({ sort: z.string() }).parse(req.query);" + RUN,
    'a built command': "  const cmd = 'convert ' + req.query.f;\n  exec(cmd);",
    'a built command in two steps': "  const file = req.query.f;\n  let cmd = 'convert ';\n  cmd += file;\n  execSync(cmd);",
    'a command joined from parts': "  const parts = ['convert', req.query.f];\n  const cmd = parts.join(' ');\n  exec(cmd);",
    'sh -c': "  spawn('sh', ['-c', 'convert ' + req.query.f]);",
    'a query that grows': "  let sql = 'SELECT * FROM t WHERE 1=1';\n  if (req.query.n) sql += \" AND n = '\" + req.query.n + \"'\";\n  res.json(await db.query(sql));",
    'a query over several lines': "  const sql = `\n    SELECT * FROM t\n    WHERE n = '${req.query.n}'\n  `;\n  res.json(await db.query(sql));",
    'the second of two values': "  const table = 'items';\n  const cmd = `convert ${table} ${req.query.f}`;\n  exec(cmd);",
    'a path start without its end': "  const file = path.join(ROOT, req.query.f);\n  if (!fs.existsSync(file)) return res.end();\n  res.send(fs.readFileSync(file));",
    'a host that only starts right': "  const url = req.query.url;\n  if (!url.startsWith('https://api.example.com')) return res.end();\n  res.send(await fetch(url));",
    'a login filter': "  const user = await User.findOne({ email: req.body.email, password: req.body.password });\n  res.json(user);",
    'the whole handler on one line': "  const sort = req.query.sort; if (!sort) return res.end(); res.json(await db.query(`SELECT * FROM items ORDER BY ${sort}`));",
  },
  py: {
    'a check that only logs': PY_SORT + "    if sort not in ALLOWED:\n        print('odd')" + PY_RUN,
    'a check on another value': PY_SORT + "    if request.args['dir'] not in ALLOWED:\n        abort(400)" + PY_RUN,
    'a match without an end': PY_SORT + "    if not re.match(r'[a-z]+', sort):\n        abort(400)" + PY_RUN,
    'a built command': "    cmd = 'convert ' + request.args['f']\n    os.system(cmd)\n    return ''",
    'a built command with a shell': "    f = request.args['f']\n    cmd = f'convert {f}'\n    subprocess.run(cmd, shell=True)\n    return ''",
    'a query that grows': "    s = request.args['s']\n    q = 'SELECT * FROM t'\n    q += \" WHERE s = '\" + s + \"'\"\n    return str(db.execute(q).fetchall())",
    'format()': "    q = \"SELECT * FROM t WHERE s = '{}'\".format(request.args['s'])\n    return str(db.execute(q).fetchall())",
    'a query over several lines': "    s = request.args['s']\n    q = f\"\"\"\n        SELECT * FROM t\n        WHERE s = '{s}'\n    \"\"\"\n    return str(db.execute(q).fetchall())",
  },
  php: {
    'a check that only logs': "$s = $_GET['s'];\nif (!in_array($s, $ok, true)) { error_log('odd'); }\n$r = $db->query(\"SELECT * FROM t ORDER BY $s\");",
    'a pattern without anchors': "$h = $_GET['h'];\nif (!preg_match('/[a-z0-9.]+/', $h)) { exit; }\nsystem('ping ' . $h);",
    'a query that grows': "$sql = 'SELECT * FROM t';\n$sql .= \" WHERE n = '\" . $_POST['n'] . \"'\";\nmysqli_query($db, $sql);",
    'used after the checked block': "$id = $_GET['id'];\nif (ctype_digit($id)) {\n  log_it($id);\n}\n$r = $db->query(\"SELECT * FROM t WHERE id = $id\");",
    'an upload under its own name': "$name = $_FILES['f']['name'];\nmove_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $name);",
  },
};

const wrap = { js: route, py: flask, php: (body) => `<?php\n${body}\n` };
const show = (found) => found.map((f) => `${f.severity} ${f.rule}:${f.line} ${f.evidence?.verdict} ${f.evidence?.claims?.[0]?.rationale ?? ''}`).join('\n');

const BIN = fileURLToPath(new URL('../bin/ship-safe.js', import.meta.url));

describe('code that checks the value is not serious', () => {
  for (const [ext, cases] of Object.entries(SAFE)) {
    for (const [name, body] of Object.entries(cases)) {
      it(`${ext}: ${name}`, async () => {
        const found = await serious(ext, wrap[ext](body));
        assert.deepEqual(found.map((f) => f.rule), [], show(found));
      });
    }
  }
});

describe('code that only looks checked is serious', () => {
  for (const [ext, cases] of Object.entries(UNSAFE)) {
    for (const [name, body] of Object.entries(cases)) {
      it(`${ext}: ${name}`, async () => {
        const found = await serious(ext, wrap[ext](body));
        assert.ok(found.length > 0, 'nothing serious was reported');
      });
    }
  }
});

describe('a check in a helper', () => {
  const body = SORT + '  if (!isSortable(sort)) return res.end();' + RUN;

  it('is read when the helper is in the project', async () => {
    const good = { 'rules.js': "const OK = ['name'];\nfunction isSortable(value) {\n  return OK.includes(value);\n}\nmodule.exports = { isSortable };\n" };
    const code = route(body).replace("const db =", "const { isSortable } = require('./rules');\nconst db =");
    assert.deepEqual((await serious('js', code, good)).map((f) => f.rule), []);
  });

  it('is never called confirmed when the helper cannot be seen', async () => {
    const found = await serious('js', route(body));
    assert.ok(found.every((f) => f.severity !== 'critical' && f.evidence.verdict !== 'confirmed'), show(found));
    assert.match(found[0].severityNote, /Line 13 checks the value/);
  });
});

describe('values that pass through the project\'s own functions', () => {
  const run = async (files, target) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-through-'));
    try {
      for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), text);
      const out = spawnSync(process.execPath, [BIN, 'audit', dir, '--json', '--no-ai', '--no-deps', '--no-cache'], { encoding: 'utf8', maxBuffer: 1 << 26 });
      return uncapped(JSON.parse(out.stdout).findings).filter((f) => f.file.endsWith(target) && /PATH_TRAVERSAL_FS/.test(f.rule)).map((f) => f.severity);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  };
  const route = (line, extra = '') => `import fs from 'fs';\nimport path from 'path';\nimport { pick } from './lib.js';\n${extra}export function handler(req, res) {\n  ${line}\n  fs.readFile(file, (e, d) => res.send(d));\n}\n`;
  it('follows a value a helper hands back', async () => {
    const files = { 'r.js': route('const file = pick(req.query.name);'), 'lib.js': 'export function pick(name) {\n  return name.trim();\n}\n' };
    assert.deepEqual(await run(files, 'r.js'), ['critical']);
  });
  it('does not follow a value a helper only looks up', async () => {
    const files = { 'r.js': route('const file = pick(req.query.name);'), 'lib.js': 'const FILES = { a: "/srv/a.txt" };\nexport function pick(name) {\n  return FILES[name];\n}\n' };
    assert.ok(!(await run(files, 'r.js')).includes('critical'));
  });
  it('is not misled by an assignment inside a comment', async () => {
    const files = { 'r.js': `import fs from 'fs';\nimport path from 'path';\nconst ROOT = path.resolve('public');\nexport function handler(req, res) {\n  const file = path.join(ROOT, req.query.name);\n  // file=/a/app-secret/x is not inside the root.\n  if (!file.startsWith(ROOT + path.sep)) { res.end(); return; }\n  fs.readFile(file, (e, d) => res.send(d));\n}\n` };
    assert.ok(!(await run(files, 'r.js')).includes('critical'));
  });
});

/** From examples written by somebody who had not seen the rules. */
describe('unsafe and safe pairs from an outside set', () => {
  const severity = (name, text, rule) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-pairs-'));
    try {
      fs.writeFileSync(path.join(dir, name), text);
      const out = spawnSync(process.execPath, [BIN, 'audit', dir, '--json', '--no-ai', '--no-deps', '--no-cache'], { encoding: 'utf8', maxBuffer: 1 << 26 });
      return uncapped(JSON.parse(out.stdout).findings).some((f) => rule.test(f.rule) && f.severity === 'critical');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  };
  const pair = (title, name, rule, unsafe, safe) => it(title, () => {
    assert.equal(severity(name, unsafe, rule), true, 'the unsafe one is critical');
    assert.equal(severity(name, safe, rule), false, 'the safe one is not');
  });
  const node = (body) => `import { execFile } from 'node:child_process';\nexport async function h(req, res) {\n  const { target } = req.body;\n${body}\n}\n`;
  pair('the shell option', 'a.js', /CMD/, node("  execFile('npx', ['eslint', target], { shell: true });"), node("  execFile('npx', ['eslint', target], { cwd: '/w' });"));
  const loop = (check) => `import { execSync } from 'node:child_process';\nconst OK = new Set(['a', 'b']);\nexport function h(req, res) {\n  for (const s of req.body.names) {\n${check}    execSync(\`restart \${s}\`);\n  }\n}\n`;
  pair('a loop over a list', 'a.js', /CMD/, loop(''), loop('    if (!OK.has(s)) {\n      continue;\n    }\n'));
  const sql = (value) => `export default async (app) => {\n  app.get('/c', async (request, reply) => {\n    const { direction = 'asc' } = request.query;\n    let text = 'SELECT id FROM c WHERE post = $1';\n    text += ' ORDER BY created ' + ${value};\n    const { rows } = await db.query(text, [1]);\n    return rows;\n  });\n};\n`;
  pair('a default in a destructured value', 'a.js', /SQL/, sql('direction'), sql("(direction === 'desc' ? 'DESC' : 'ASC')"));
  const grown = (line) => `from fastapi import APIRouter\nfrom sqlalchemy import text\nrouter = APIRouter()\n\n@router.get("")\ndef items(status: str = "", limit: int = 5, session=None):\n    query = "SELECT id FROM t WHERE a = 1"\n    if status:\n        ${line}\n    query += f" LIMIT {limit}"\n    return session.execute(text(query), {"s": status}).all()\n`;
  pair('a query grown over many lines', 'a.py', /SQL/, grown('query += " AND s = \'" + status + "\'"'), grown('query += " AND s = :s"'));
  const model = (type) => `import subprocess\nfrom typing import Literal\nfrom fastapi import FastAPI\nfrom pydantic import BaseModel\napp = FastAPI()\n\nclass Job(BaseModel):\n    codec: ${type}\n\n@app.post("/e")\ndef encode(job: Job):\n    command = (\n        f"run --codec {job.codec} "\n        f"--fast"\n    )\n    subprocess.Popen(command, shell=True)\n    return {}\n`;
  pair('a model that only takes fixed words', 'a.py', /SUBPROCESS|CMD/, model('str'), model('Literal["h264", "vp9"]'));
  const host = (check) => `from urllib.parse import urlsplit\nimport requests\nHOSTS = {"a.example"}\n\ndef view(request):\n    address = request.GET.get("address", "")\n    parts = urlsplit(address)\n    if ${check}:\n        raise ValueError("no")\n    return requests.get(address)\n`;
  pair('a host looked for anywhere in the address', 'a.py', /SSRF/, host('"a.example" not in address'), host('parts.scheme != "https" or parts.netloc not in HOSTS'));
  const listed = (first) => `import subprocess\nfrom fastapi import FastAPI\napp = FastAPI()\n\n@app.post("/d/{name}")\ndef dump(name: str):\n    args = [\n        ${first}\n    ]\n    return subprocess.run(args).returncode\n`;
  pair('a shell started from a list', 'a.py', /CMD|SUBPROCESS/, listed('"bash", "-c", f"pg_dump {name} | gzip"'), listed('"pg_dump", name'));
  const php = (value) => `<?php\nfunction lookup(string $domain) {\n    $command = 'whois ' . $domain;\n    return shell_exec($command);\n}\n$out = lookup(${value});\n`;
  pair('a PHP function handed a request value', 'a.php', /PHP/, php("$_GET['d'] ?? ''"), php("escapeshellarg($_GET['d'] ?? '')"));
  const where = (value) => `const db = require('./db');\nfunction cut(s, n) { return s.length > n ? s.slice(0, n) : s; }\nmodule.exports = (req, res) => {\n  const id = strict ? String(req.params.id).replace(/[^\\w-]+/g, '') : ${value};\n  db.orders.find({ $where: \`this.id === '\${id}'\` }).then((r) => res.json(r));\n};\n`;
  pair('$where with a value from the path', 'a.js', /NOSQL/, where('cut(req.params.id, 60)'), where('Number(req.params.id)'));
  const signature = (route) => `import asyncio\nfrom fastapi import APIRouter\nfrom fastapi.responses import FileResponse\nrouter = APIRouter()\n\n@router.get("/other")\nasync def other(\n    request, path: str,\n):\n    return show(\n        request, path, media=True,\n    )\n\n@router.get("/f")\nasync def one(\n    name: str, request=None,\n):\n    ${route}\n    return FileResponse(target)\n`;
  pair('a signature over many lines', 'a.py', /PATH/, signature('target = "/srv/" + name'), signature('target = FILES.get(name)'));
  const folder = (value) => `const fs = require('fs');\nmodule.exports = (req, res) => {\n  const name = ${value};\n  fs.readFile(\`/srv/\${name}\`, (e, d) => res.send(d));\n};\n`;
  pair('only the last part of a path', 'a.js', /PATH/, folder("req.query.f.split('?')[0]"), folder("req.query.f.split('/').pop()"));
  const evals = (body) => `from flask import request\n\ndef rule():\n    expression = request.args.get("rule")\n${body}\n`;
  pair('eval inside a number', 'a.py', /EVAL/, evals('    return float(eval(expression))'), evals('    return float(expression) + eval("1 + 1")'));
});
