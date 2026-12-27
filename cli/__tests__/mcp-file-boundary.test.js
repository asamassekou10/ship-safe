/**
 * What the MCP tools may write, and what they may say about files they could
 * not read. Each case runs against the real server over stdio, because the
 * workspace is the server's working directory.
 */
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../bin/ship-safe.js');
const posix = { skip: process.platform === 'win32' };
const CRITICAL_KEY = `AKIA${'Z7QXW2MLPD9RKT4V'}`;

let base; let workspace; let outside; let server; let nextId; const waiting = new Map();

const inWorkspace = (name) => path.join(workspace, name);
const read = (name) => fs.readFileSync(inWorkspace(name), 'utf8');

function request(name, args) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${name} did not answer`)), 15000);
    waiting.set(id, (message) => { clearTimeout(timer); resolve(message); });
    server.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } })}\n`);
  });
}
const call = async (name, args) => JSON.parse((await request(name, args)).result.content[0].text);

before(() => {
  base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-mcp-boundary-')));
  workspace = path.join(base, 'workspace');
  outside = path.join(base, 'outside');
  fs.mkdirSync(workspace);
  nextId = 1;
  server = spawn(process.execPath, [cli, 'mcp', '--allow-write'], { cwd: workspace, stdio: ['pipe', 'pipe', 'inherit'] });
  let buffer = '';
  server.stdout.on('data', (chunk) => {
    buffer += chunk;
    const lines = buffer.split('\n');
    buffer = lines.pop();
    for (const message of lines.filter(Boolean).map((line) => JSON.parse(line))) waiting.get(message.id)?.(message);
  });
});

after(async () => {
  await new Promise((resolve) => { server.once('exit', resolve); server.kill(); });
  fs.rmSync(base, { recursive: true, force: true });
});

beforeEach(() => {
  for (const name of fs.readdirSync(workspace)) fs.rmSync(inWorkspace(name), { recursive: true, force: true });
  fs.rmSync(outside, { recursive: true, force: true });
  fs.mkdirSync(outside);
});

describe('scan_repo outputFile', () => {
  const save = (outputFile) => call('scan_repo', { path: '.', agents: ['none'], outputFile });

  it('saves a new report and may replace an earlier one', async () => {
    assert.equal((await save('report.json')).savedTo, 'report.json');
    assert.equal((await save('report.json')).savedTo, 'report.json');
    assert.ok(Array.isArray(JSON.parse(read('report.json')).findings));
  });

  it('does not create a file outside the workspace through a dangling link', posix, async () => {
    fs.symlinkSync(path.join(outside, 'planted.json'), inWorkspace('report.json'));
    assert.match((await save('report.json')).error, /symlink/);
    assert.deepEqual(fs.readdirSync(outside), []);
  });

  it('does not create anything through a linked directory', posix, async () => {
    fs.symlinkSync(outside, inWorkspace('live'));
    fs.symlinkSync(path.join(outside, 'new-dir'), inWorkspace('dangling'));
    assert.ok((await save('live/report.json')).error);
    assert.ok((await save('dangling/report.json')).error);
    assert.deepEqual(fs.readdirSync(outside), []);
  });

  it('leaves files that are not reports alone', async () => {
    for (const [name, content] of [['package.json', '{"name":"app"}'], ['app.js', 'run();\n'], ['list.json', '[]']]) {
      fs.writeFileSync(inWorkspace(name), content);
      assert.match((await save(name)).error, /Refusing to overwrite/);
      assert.equal(read(name), content);
    }
  });
});

describe('suppress_finding', () => {
  const suppress = (file, line, reason = 'fixture value') => call('suppress_finding', { file, line, reason });

  it('makes the finding go away on the next scan', async () => {
    fs.writeFileSync(inWorkspace('app.js'), 'const ok = 1;\nconst out = eval(expr);\n');
    const evals = async () => (await call('scan_repo', { path: '.' })).findings.filter((f) => f.rule?.startsWith('CODE_INJECTION_EVAL'));
    assert.ok((await evals()).length > 0, 'the fixture is flagged before suppression');

    assert.equal((await suppress('app.js', 2)).suppressed, true);
    assert.equal(read('app.js'), 'const ok = 1;\nconst out = eval(expr); // ship-safe-ignore: fixture value\n');
    assert.deepEqual(await evals(), []);
    assert.equal((await suppress('app.js', 2)).alreadySuppressed, true);
  });

  it('keeps the reason inside the comment', async () => {
    for (const [name, code, reason] of [
      ['a.js', 'run();', 'fp\nsteal();'],
      ['b.js', 'run();', 'fp\u2028steal();'],
      ['c.c', 'run();', 'fp \\'],
      ['d.html', '<p>x</p>', 'fp --><script>steal()</script>'],
      ['e.py', 'run()', 'fp\r\nsteal()'],
    ]) {
      fs.writeFileSync(inWorkspace(name), `${code}\nnext\n`);
      assert.equal((await suppress(name, 1, reason)).suppressed, true, name);
      const lines = read(name).split(/\r\n|[\n\r\u2028\u2029]/);
      assert.equal(lines.length, 3, `${name} gained no lines`);
      assert.equal(lines[1], 'next');
      assert.ok(!lines[0].endsWith('\\'), `${name} does not continue onto the next line`);
      if (name.endsWith('.html')) assert.equal(lines[0].match(/-->/g).length, 1);
    }
  });

  it('uses the comment syntax of the file, and keeps CRLF endings', async () => {
    fs.writeFileSync(inWorkspace('a.yaml'), 'a: 1\r\nb: 2\r\n');
    await suppress('a.yaml', 1, 'ok');
    assert.equal(read('a.yaml'), 'a: 1 # ship-safe-ignore: ok\r\nb: 2\r\n');
  });

  it('refuses files that have no line comment', async () => {
    for (const name of ['package.json', 'Dockerfile', '.env']) {
      fs.writeFileSync(inWorkspace(name), '{}\n');
      assert.match((await suppress(name, 1)).error, /line comment/);
      assert.equal(read(name), '{}\n');
    }
  });

  it('cannot hide a critical secret', async () => {
    const source = `const key = "${CRITICAL_KEY}";\n`;
    fs.writeFileSync(inWorkspace('key.js'), source);
    assert.match((await suppress('key.js', 1)).error, /critical secret/);
    assert.equal(read('key.js'), source);

    fs.writeFileSync(inWorkspace('key.js'), `const key = "${CRITICAL_KEY}"; // ship-safe-ignore\n`);
    assert.equal((await call('analyze_file', { path: 'key.js' })).clean, false);
    assert.equal((await call('scan_secrets', { path: '.' })).clean, false);
  });

  it('refuses a line that does not exist and an empty reason', async () => {
    fs.writeFileSync(inWorkspace('app.js'), 'run();\n');
    for (const line of [0, -1, 1.5, 99, 'abc']) assert.match((await suppress('app.js', line)).error, /out of range/);
    assert.match((await suppress('app.js', 1, ' \n ')).error, /reason is required/);
    assert.equal(read('app.js'), 'run();\n');
  });
});

describe('reading', () => {
  it('answers instead of blocking on a pipe, and does not call it clean', posix, async () => {
    execFileSync('mkfifo', [inWorkspace('pipe')]);
    for (const [tool, args] of [
      ['analyze_file', { path: 'pipe' }],
      ['scan_secrets', { path: 'pipe' }],
      ['get_findings', { reportPath: 'pipe' }],
    ]) {
      const result = await call(tool, args);
      assert.ok(result.error, tool);
      assert.equal(result.clean, undefined, tool);
    }
  });

  it('does not quote a file that is not a report', async () => {
    fs.writeFileSync(inWorkspace('notes.txt'), 'hunter2 is the password\n');
    const result = await call('get_findings', { reportPath: 'notes.txt' });
    assert.match(result.error, /Not a Ship Safe JSON report/);
    assert.doesNotMatch(JSON.stringify(result), /hunter2/);
  });

  it('reads a report that has no rootPath', async () => {
    fs.writeFileSync(inWorkspace('r.json'), '{"score":90,"findings":[{"title":"x","severity":"high"}]}');
    assert.equal((await call('get_findings', { reportPath: 'r.json' })).totalFindings, 1);
  });

  it('names the argument that is missing or mistyped', async () => {
    assert.match((await request('analyze_file', {})).error.message, /"path" is required/);
    assert.match((await request('analyze_file', undefined)).error.message, /"path" is required/);
    assert.match((await request('scan_secrets', { path: 7 })).error.message, /"path" must be a string/);
  });
});
