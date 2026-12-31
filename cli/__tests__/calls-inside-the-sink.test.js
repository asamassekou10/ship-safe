/**
 * A check called inside the dangerous line, and other values the tracer used
 * to lose: aiohttp form data, a value read one line earlier, a tagged query
 * under another name, and a PHP list looked up in place.
 */
import { it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../bin/ship-safe.js', import.meta.url));
let root;
beforeEach(() => { root = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-inline-')); });
afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

const write = (files) => { for (const [name, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true }); fs.writeFileSync(path.join(root, name), text); } };
const run = (...args) => spawnSync(process.execPath, [cli, 'ci', root, '--no-deps', ...args], { encoding: 'utf8', timeout: 30000 });
const worst = (files, rule) => {
  fs.rmSync(root, { recursive: true, force: true });
  write(files);
  const found = JSON.parse(run('--json').stdout).findings.filter((f) => rule.test(f.rule)).map((f) => f.severity);
  return ['critical', 'high', 'medium', 'low'].find((s) => found.includes(s)) ?? 'none';
};
const flask = (body, extra = '') => `import os, re\nfrom flask import Flask, request\n${extra}app = Flask(__name__)\n\n\ndef clean(h):\n${body}\n\n\n@app.get("/h")\ndef h():\n    return os.popen("host " + clean(request.args["h"])).read()\n`;
const CHECKED = '    if not re.fullmatch(r"[a-z0-9.]+", h):\n        raise ValueError("bad")\n    return h';
const CMD = /^CMD_|SUBPROCESS/;

it('reads the function a request value goes through inside the call', () => {
  assert.notEqual(worst({ 'app.py': flask(CHECKED) }, CMD), 'critical');
  assert.notEqual(worst({ 'app.py': flask(CHECKED) }, CMD), 'high');
  for (const body of ['    return h', '    return h.strip()', '    print(h)\n    return h']) assert.equal(worst({ 'app.py': flask(body) }, CMD), 'critical', body);
  // A check that cannot be judged is said to be one, and is not called safe.
  assert.equal(worst({ 'app.py': flask('    if not looks_fine(h):\n        raise ValueError("bad")\n    return h') }, CMD), 'high');
  assert.equal(worst({ 'app.py': flask('    short = h[:1]\n    if not re.fullmatch(r"[a-z]", short):\n        raise ValueError("bad")\n    return h') }, CMD), 'high', 'only the first letter is checked');
  assert.equal(worst({ 'app.py': flask(CHECKED, 'from .labels import label\n').replace('clean(request.args["h"])', 'label(h=request.args["h"])') }, CMD), 'high', 'the module is missing');
  // Checked and unchecked values on one line.
  assert.equal(worst({ 'app.py': flask(CHECKED).replace('clean(request.args["h"])', 'clean(request.args["h"]) + request.args["p"]') }, CMD), 'critical');
});

it('fails a pull request that takes the check out of that function', () => {
  write({ 'app.py': flask(CHECKED) });
  const base = path.join(os.tmpdir(), `ship-inline-base-${process.pid}.json`);
  try {
    assert.equal(run('--fail-on', 'none', '--write-baseline-report', base).status, 0);
    assert.match(run('--base-report', base).stdout, /PASS/);
    write({ 'app.py': flask('    return h.strip()') });
    for (const gate of ['critical', 'high']) {
      const after = run('--base-report', base, '--fail-on', gate);
      assert.equal(after.status, 1, gate);
      assert.match(after.stdout, /FAIL: 1 .*finding/);
    }
  } finally { fs.rmSync(base, { force: true }); }
});

it('does the same in JavaScript, also with the function in another file', () => {
  const app = (arg) => `const { exec } = require('child_process');\nconst { host } = require('./clean');\nconst app = require('express')();\napp.get('/h', (req, res) => {\n  exec('host ' + ${arg}, () => res.end());\n});\n`;
  assert.equal(worst({ 'app.js': app('host(req.query.h)'), 'clean.js': 'exports.host = (h) => h;\n' }, CMD), 'critical');
  assert.ok(['medium', 'none'].includes(worst({ 'app.js': app('host(req.query.h)'), 'clean.js': 'function host(h) {\n  if (!/^[a-z0-9.]+$/.test(h)) throw new Error("bad");\n  return h;\n}\nmodule.exports = { host };\n' }, CMD)));
  // The function is not in the checkout: not proven, and not cleared.
  assert.equal(worst({ 'app.js': app('host(req.query.h)') }, CMD), 'high');
});

it('follows aiohttp form data, also into a static method with a common name', () => {
  const dao = 'class Student:\n    @staticmethod\n    async def create(conn, name):\n        q = ("INSERT INTO students (name) "\n             "VALUES (\'%(name)s\')" % {\'name\': name})\n        async with conn.cursor() as cur:\n            await cur.execute(q)\n';
  const view = 'from aiohttp import web\nfrom .dao import Student\n\n\nasync def students(request):\n    data = await request.post()\n    await Student.create(request.app["db"], data["name"])\n    return web.Response(text="ok")\n';
  assert.equal(worst({ 'app/dao.py': dao, 'app/views.py': view }, /SQL/), 'critical');
  assert.equal(worst({ 'app/dao.py': dao, 'app/views.py': view.replace('data["name"]', '"fixed"') }, /SQL/), 'none');
});

it('follows a value read one line before node-serialize gets it', () => {
  const app = (value) => `const serialize = require('node-serialize');\nconst app = require('express')();\napp.post('/', (req, res) => {\n  const body = ${value};\n  serialize.unserialize(body);\n  res.end();\n});\n`;
  assert.equal(worst({ 'a.js': app('req.body.object') }, /DESERIAL/), 'critical');
  assert.equal(worst({ 'a.js': app('\'{"a":1}\'') }, /DESERIAL/), 'none');
});

it('knows a postgres tag by where it comes from, not by its name', () => {
  const page = (tag) => `import postgres from 'postgres';\nimport express from 'express';\n${tag}\nconst app = express();\napp.get('/', async (req, res) => {\n  res.json(await pg\`SELECT * FROM t WHERE a = \${req.query.q}\`);\n});\n`;
  assert.equal(worst({ 'a.ts': page('const pg = postgres(process.env.DB);') }, /SQL_INJECTION/), 'none');
  assert.equal(worst({ 'a.ts': page('const pg = (parts, ...v) => String.raw(parts, ...v);') }, /SQL_INJECTION/), 'critical');
  assert.equal(worst({ 'a.ts': page('const pg = String.raw;\nother.begin(pg => 0);') }, /SQL_INJECTION/), 'critical');
});

it('sees that a PHP list looked up in place only gives its own values', () => {
  const page = (list) => `<?php\n${list}\ninclude __DIR__ . "/" . ($pages[$_GET["page"] ?? ""] ?? "home.php");\n`;
  assert.equal(worst({ 'a.php': page('$pages = ["home" => "home.php", "about" => "about.php"];') }, /^PHP_/), 'none');
  assert.equal(worst({ 'a.php': page('$pages = ["home" => $_GET["x"]];') }, /^PHP_/), 'critical');
  assert.equal(worst({ 'a.php': page('$pages = ["home" => "home.php"];\n$pages[$_GET["k"]] = $_GET["v"];') }, /^PHP_/), 'critical');
  assert.equal(worst({ 'a.php': page('$pages = ["home" => "home.php"];\nfunction fill(&$out) { $out["x"] = $_GET["v"]; }\nfill($pages);') }, /^PHP_/), 'critical');
  assert.equal(worst({ 'a.php': page('foreach ($_GET as $k => $v) { $pages[$k] = $v; }') }, /^PHP_/), 'critical');
});

it('keeps a copied browser library below critical, and shows it', () => {
  const code = 'window.onload = () => { eval(location.hash.slice(1)); };\n';
  assert.equal(worst({ 'static/js/libs/reader.js': code }, /EVAL/), 'high');
  assert.equal(worst({ 'static/js/reader.js': code }, /EVAL/), 'critical');
  assert.equal(worst({ 'server/libs/reader.js': 'const app = require("express")();\napp.get("/", (req, res) => res.send(eval(req.query.x)));\n' }, /EVAL/), 'critical');
});
