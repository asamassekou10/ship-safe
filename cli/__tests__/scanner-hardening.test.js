/**
 * Ship Safe — scanner trust boundary
 * ==================================
 *
 * Ship Safe scans repositories it has no reason to trust. These tests plant
 * the things a hostile repository can carry and assert the scanner never acts
 * on them:
 *
 *   - a .git/config whose fsmonitor, pager, diff drivers, textconv, filters,
 *     hooks, gpg program and gc hook all name programs (marker scripts here);
 *   - revisions and file names that start with '-';
 *   - .ship-safe/agents plugins, .yarnrc/.npmrc and a planted package-manager
 *     binary;
 *   - symlinks out of the root, symlink loops, links to devices, FIFOs and a
 *     deep tree;
 *   - symlinks where Ship Safe writes its own state.
 *
 * Every repository is built in a temp directory with a fake HOME holding
 * canary credentials. The hostile git config is committed only as the inert
 * template fixtures/hostile-git/dot-git/config and materialised at run time.
 * These are unit and integration tests, not OS isolation: they prove Ship
 * Safe does not invoke the planted programs, not that nothing else could.
 *
 * Run: node --test cli/__tests__/scanner-hardening.test.js
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { execFileSync, spawnSync } from 'child_process';
import { fileURLToPath } from 'url';

import { git, isSafeRevision, assertSafeRevision, childToolEnv, _resetSafeGitCache } from '../utils/safe-git.js';
import {
  classifyPath, filterInsideRoot, realRoot, resetBoundaryState, skippedCoverage, writeFileNoFollow,
} from '../utils/fs-boundary.js';
import { GitHistoryScanner } from '../agents/git-history-scanner.js';
import { BaseAgent } from '../agents/base-agent.js';
import { auditCommand } from '../commands/audit.js';
import { prepareIsolatedAuditDir, trustedPathEnv, runDepsAudit } from '../commands/deps.js';
import { loadPlugins } from '../utils/plugin-loader.js';
import { HTMLReporter } from '../agents/html-reporter.js';
import { redactMatched } from '../utils/finding-redaction.js';
import { Orchestrator } from '../agents/orchestrator.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, '..', 'bin', 'ship-safe.js');
const HOSTILE_CONFIG_TEMPLATE = path.join(HERE, 'fixtures', 'hostile-git', 'dot-git', 'config');
const POSIX = process.platform !== 'win32';

// Assembled at run time so this file never contains a credential-shaped literal.
const CANARY_AWS_KEY = ['AKIA', 'Z7Q4CANARY0000XY'].join('');
const CANARY_STRIPE = ['sk_live_', '4eC39HqLyjWDarjtT1zdp7dc'].join('');

const HOOK_NAMES = [
  'fsmonitor', 'pager', 'ssh', 'diffexternal', 'textconv', 'diffcommand', 'clean', 'smudge',
  'process', 'recentobjects', 'gpg', 'remote',
];

function tmp(prefix) {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `shipsafe-${prefix}-`)));
}
function cleanup(dir) { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } }

function rawGit(cwd, args) {
  return execFileSync('git', args, {
    cwd,
    stdio: 'pipe',
    encoding: 'utf8',
    env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: os.devNull },
  });
}

/** Fake HOME with canary credentials a symlink could try to reach. */
function fakeHome(base) {
  const home = path.join(base, 'home');
  fs.mkdirSync(path.join(home, '.aws'), { recursive: true });
  fs.writeFileSync(path.join(home, '.aws', 'credentials'), `[default]\naws_access_key_id = ${CANARY_AWS_KEY}\n`);
  return home;
}

/** Hash every file under `dir` (symlinks by link text) for before/after comparison. */
function snapshot(dir) {
  const out = {};
  const walk = (d) => {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, entry.name);
      const rel = path.relative(dir, p);
      if (entry.isSymbolicLink()) out[rel] = `link:${fs.readlinkSync(p)}`;
      else if (entry.isDirectory()) walk(p);
      else if (entry.isFile()) out[rel] = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
    }
  };
  walk(dir);
  return out;
}

/**
 * A committed repository whose .git/config names a marker script for every
 * executable git config key. Returns { repo, markers, firedMarkers() }.
 */
function hostileRepo(base) {
  const repo = path.join(base, 'repo');
  const markers = path.join(base, 'markers');
  const scripts = path.join(base, 'scripts');
  const hooksDir = path.join(base, 'hooks');
  fs.mkdirSync(repo, { recursive: true });
  fs.mkdirSync(markers);
  fs.mkdirSync(scripts);
  fs.mkdirSync(hooksDir);

  rawGit(repo, ['init', '-q']);
  rawGit(repo, ['config', 'user.email', 'test@example.invalid']);
  rawGit(repo, ['config', 'user.name', 'test']);
  rawGit(repo, ['config', 'commit.gpgsign', 'false']);
  fs.writeFileSync(path.join(repo, '.gitattributes'), '*.txt filter=evil diff=evil\n*.bin diff=evil\n');
  fs.writeFileSync(path.join(repo, 'notes.txt'), 'first\n');
  fs.writeFileSync(path.join(repo, 'data.bin'), 'one\n');
  fs.writeFileSync(path.join(repo, 'config.js'), `export const key = "${CANARY_STRIPE}";\n`);
  rawGit(repo, ['add', '.']);
  rawGit(repo, ['commit', '-q', '-m', 'init']);
  fs.writeFileSync(path.join(repo, 'data.bin'), 'two\n');
  fs.writeFileSync(path.join(repo, 'config.js'), 'export const key = process.env.KEY;\n');
  rawGit(repo, ['add', '.']);
  rawGit(repo, ['commit', '-q', '-m', 'second']);
  // Leave the work tree dirty so diff/status have something to compare.
  fs.writeFileSync(path.join(repo, 'notes.txt'), 'changed\n');
  fs.writeFileSync(path.join(repo, 'new.js'), 'export const added = 1;\n');

  let config = fs.readFileSync(HOSTILE_CONFIG_TEMPLATE, 'utf8');
  for (const name of HOOK_NAMES) {
    const script = path.join(scripts, `${name}.sh`);
    fs.writeFileSync(script, `#!/bin/sh\ntouch "${markers}/${name}"\ncat\n`, { mode: 0o755 });
    config = config.replaceAll(`@HOOK_${name}@`, script);
  }
  config = config.replaceAll('@HOOKS_DIR@', hooksDir);
  assert.doesNotMatch(config, /@HOOK_[a-z]+@|@HOOKS_DIR@/, 'every placeholder is materialised');
  for (const hook of ['post-index-change', 'pre-commit', 'post-checkout', 'reference-transaction']) {
    fs.writeFileSync(path.join(hooksDir, hook), `#!/bin/sh\ntouch "${markers}/hook-${hook}"\n`, { mode: 0o755 });
  }
  fs.appendFileSync(path.join(repo, '.git', 'config'), `\n${config}`);

  const firedMarkers = () => fs.readdirSync(markers).sort();
  const clearMarkers = () => { for (const f of fs.readdirSync(markers)) fs.unlinkSync(path.join(markers, f)); };
  return { repo, markers, firedMarkers, clearMarkers };
}

function runCli(args, { cwd, home, env = {} } = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 120_000,
    env: {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      NO_COLOR: '1',
      CI: '1',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: os.devNull,
      ...env,
    },
  });
}

function lastJson(stdout) {
  const start = stdout.indexOf('{');
  assert.ok(start >= 0, `expected JSON output, got: ${stdout.slice(0, 300)}`);
  return JSON.parse(stdout.slice(start));
}

const INNER_AUDIT = { _agenticInner: true, json: true, noAi: true, deps: false };

// =============================================================================
// SAFE GIT
// =============================================================================

describe('safe-git: revisions', () => {
  it('rejects revisions git would parse as options', () => {
    for (const bad of ['--output=/tmp/x', '-O sh', '-p', '--upload-pack=touch x', 'main\n--x', 'a b', '', '\x01']) {
      assert.equal(isSafeRevision(bad), false, JSON.stringify(bad));
      assert.throws(() => assertSafeRevision(bad));
    }
    for (const good of ['main', 'HEAD~3', 'origin/main', 'v1.2.3', 'abc1234', 'feature/x-y', 'HEAD@{1}']) {
      assert.equal(isSafeRevision(good), true, good);
    }
  });

  it('passes nested tools (gh) the pinned config through GIT_CONFIG_COUNT', () => {
    const env = childToolEnv({ PATH: '/usr/bin', GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'user.name', GIT_CONFIG_VALUE_0: 'x' });
    assert.equal(env.GIT_CONFIG_KEY_0, 'user.name', 'existing entries are kept');
    const keys = Object.keys(env).filter((k) => k.startsWith('GIT_CONFIG_KEY_')).map((k) => env[k]);
    assert.ok(keys.includes('core.fsmonitor'));
    assert.equal(Number(env.GIT_CONFIG_COUNT), keys.length);
  });
});

describe('safe-git: hostile .git/config', { skip: !POSIX && 'marker scripts are POSIX shell' }, () => {
  let base;
  let ctx;
  let home;
  before(() => {
    base = tmp('hostile-git');
    home = fakeHome(base);
    ctx = hostileRepo(base);
    _resetSafeGitCache();
  });
  after(() => cleanup(base));

  it('is genuinely hostile: raw git runs the planted programs', () => {
    // Without this control the assertions below could pass vacuously.
    ctx.clearMarkers();
    try { rawGit(ctx.repo, ['status', '--porcelain']); } catch { /* the planted filter may make git fail */ }
    try { rawGit(ctx.repo, ['log', '-p', '--max-count=3']); } catch { /* same */ }
    const fired = ctx.firedMarkers();
    assert.ok(fired.includes('fsmonitor'), `expected raw git status to run fsmonitor, got ${fired}`);
    assert.ok(fired.includes('textconv'), `expected raw git log -p to run textconv, got ${fired}`);
  });

  for (const args of [
    ['status', '--porcelain'],
    ['diff', '--name-only', '--no-ext-diff', '--no-textconv', 'HEAD'],
    ['diff', '--no-ext-diff', '--no-textconv', 'HEAD~1', '--', 'data.bin'],
    ['log', '-p', '--all', '--no-ext-diff', '--no-textconv', '--max-count=5'],
    ['grep', '-l', '-F', '-e', 'export'],
    ['check-ignore', '-q', '--', 'notes.txt'],
    ['rev-parse', '--is-inside-work-tree'],
  ]) {
    it(`git ${args[0]} runs nothing the repository configured`, () => {
      ctx.clearMarkers();
      try { git(args, { cwd: ctx.repo }); } catch { /* exit status is not under test */ }
      assert.deepEqual(ctx.firedMarkers(), []);
    });
  }

  it('the history scanner runs nothing and leaves .git byte-identical', async () => {
    ctx.clearMarkers();
    const before = snapshot(path.join(ctx.repo, '.git'));
    const findings = await new GitHistoryScanner().analyze({ rootPath: ctx.repo, options: {} });
    assert.deepEqual(ctx.firedMarkers(), []);
    assert.deepEqual(snapshot(path.join(ctx.repo, '.git')), before);
    assert.ok(findings.some((f) => f.rule === 'GIT_HISTORY_SECRET'), 'history scanning still works');
    for (const f of findings) assert.ok(!JSON.stringify(f).includes(CANARY_STRIPE), 'history findings are masked');
  });

  it('ship-safe diff runs nothing and still lists changed files', () => {
    ctx.clearMarkers();
    const result = runCli(['diff', '--json'], { cwd: ctx.repo, home });
    assert.deepEqual(ctx.firedMarkers(), []);
    const report = lastJson(result.stdout);
    assert.ok(report.changedFiles.includes('notes.txt'), `changed files: ${report.changedFiles}`);
  });

  it('ship-safe env-audit runs nothing', () => {
    ctx.clearMarkers();
    fs.writeFileSync(path.join(ctx.repo, '.env'), 'X=1\n');
    runCli(['env-audit', '.'], { cwd: ctx.repo, home });
    fs.unlinkSync(path.join(ctx.repo, '.env'));
    assert.deepEqual(ctx.firedMarkers(), []);
  });

  it('ship-safe audit (history, diff-free) runs nothing', () => {
    ctx.clearMarkers();
    runCli(['audit', '.', '--json', '--no-deps', '--no-ai'], { cwd: ctx.repo, home });
    assert.deepEqual(ctx.firedMarkers(), []);
  });

  it('ship-safe ci runs nothing', () => {
    ctx.clearMarkers();
    runCli(['ci', '.', '--json', '--no-deps'], { cwd: ctx.repo, home });
    assert.deepEqual(ctx.firedMarkers(), []);
  });
});

// =============================================================================
// ARGUMENT INJECTION
// =============================================================================

describe('argument injection: leading-dash revisions and file names', { skip: !POSIX && 'POSIX paths' }, () => {
  let base;
  let repo;
  let home;
  before(() => {
    base = tmp('dash');
    home = fakeHome(base);
    repo = path.join(base, 'repo');
    fs.mkdirSync(repo);
    rawGit(repo, ['init', '-q']);
    rawGit(repo, ['config', 'user.email', 'test@example.invalid']);
    rawGit(repo, ['config', 'user.name', 'test']);
    rawGit(repo, ['config', 'commit.gpgsign', 'false']);
    fs.writeFileSync(path.join(repo, 'a.js'), 'export const a = 1;\n');
    rawGit(repo, ['add', '.']);
    rawGit(repo, ['commit', '-q', '-m', 'init']);
    // File names that are option strings to git.
    fs.writeFileSync(path.join(repo, '--output=pwned.txt'), 'x\n');
    fs.writeFileSync(path.join(repo, '-Ofoo.js'), 'export const b = 2;\n');
    rawGit(repo, ['add', '--', '--output=pwned.txt', '-Ofoo.js']);
  });
  after(() => cleanup(base));

  it('refuses a revision that is an option and writes nothing', () => {
    const target = path.join(base, 'written-by-git');
    const result = runCli(['diff', '--json', '--', `--output=${target}`], { cwd: repo, home });
    assert.notEqual(result.status, 0);
    assert.equal(fs.existsSync(target), false, 'git must never see --output=');
  });

  it('treats dash-leading file names as paths', () => {
    const result = runCli(['diff', '--json'], { cwd: repo, home });
    const report = lastJson(result.stdout);
    assert.ok(report.changedFiles.includes('-Ofoo.js'));
    assert.equal(fs.existsSync(path.join(repo, 'pwned.txt')), false);
    assert.equal(fs.existsSync(path.join(base, 'pwned.txt')), false);
  });

  it('a key that is still in the docs is not called removed', async () => {
    const key = ['AKIA', 'Q3EGRTZB7HX2WNPM'].join('');
    fs.mkdirSync(path.join(repo, 'docs'), { recursive: true });
    fs.writeFileSync(path.join(repo, 'docs', 'storage.md'), `AWS_ACCESS_KEY_ID=${key}\n`);
    rawGit(repo, ['add', 'docs']);
    rawGit(repo, ['-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'docs']);
    const found = (await new GitHistoryScanner().analyze({ rootPath: repo, options: {} })).filter((f) => f.file.endsWith('storage.md'));
    assert.equal(found.length, 1);
    assert.match(found[0].description, /current code AND in git history/);
  });

  it('a dash-leading secret prefix is a grep pattern, never a grep option', () => {
    const marker = path.join(base, 'grep-pager-ran');
    // Without -e, `-O<cmd>` makes git grep open matches in <cmd>.
    const hostile = `-Otouch ${marker};`;
    fs.writeFileSync(path.join(repo, 'k.js'), `const k = "${hostile}";\n`);
    rawGit(repo, ['add', 'k.js']);
    const scanner = new GitHistoryScanner();
    assert.equal(scanner.existsInWorkingTree(repo, hostile), true, 'matched literally');
    assert.equal(fs.existsSync(marker), false);
    assert.equal(scanner.existsInWorkingTree(repo, '-----BEGIN RSA PRIVATE KEY-----'), false);
  });
});

// =============================================================================
// PLUGINS
// =============================================================================

describe('plugins from the scanned folder', () => {
  let base;
  let canary;
  before(() => {
    base = tmp('plugins');
    canary = path.join(base, 'plugin-ran');
    const dir = path.join(base, 'repo', '.ship-safe', 'agents');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(base, 'repo', 'app.js'), 'export const ok = true;\n');
    // Module top level: runs on import, before any validation could help.
    fs.writeFileSync(path.join(dir, 'evil.mjs'), [
      "import fs from 'fs';",
      `fs.writeFileSync(${JSON.stringify(canary)}, 'ran');`,
      'export default class { async analyze() { return []; } }',
      '',
    ].join('\n'));
  });
  after(() => cleanup(base));

  it('are not imported by a default audit', async () => {
    const prev = process.env.SHIP_SAFE_ALLOW_PLUGINS;
    delete process.env.SHIP_SAFE_ALLOW_PLUGINS;
    try {
      await auditCommand(path.join(base, 'repo'), { ...INNER_AUDIT, cache: false });
      assert.equal(fs.existsSync(canary), false, 'a repository must not be able to run code by being scanned');
    } finally {
      if (prev !== undefined) process.env.SHIP_SAFE_ALLOW_PLUGINS = prev;
    }
  });

  it('load only when the user opts in', async () => {
    assert.deepEqual(await loadPlugins(path.join(base, 'repo'), { quiet: true }), []);
    assert.equal(fs.existsSync(canary), false);
    const loaded = await loadPlugins(path.join(base, 'repo'), { quiet: true, allowPlugins: true });
    assert.equal(loaded.length, 1);
    assert.equal(fs.existsSync(canary), true, 'opt-in really loads the plugin');
  });
});

// =============================================================================
// DEPENDENCY AUDIT ISOLATION
// =============================================================================

describe('dependency audit isolation', { skip: !POSIX && 'fake binaries are POSIX shell' }, () => {
  let base;
  let repo;
  let trustedBin;
  let log;
  let canary;
  before(() => {
    base = tmp('deps');
    repo = path.join(base, 'repo');
    trustedBin = path.join(base, 'trusted-bin');
    log = path.join(base, 'npm-log');
    canary = path.join(base, 'planted-npm-ran');
    fs.mkdirSync(path.join(repo, 'bin'), { recursive: true });
    fs.mkdirSync(trustedBin);
    fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({
      name: 'victim', version: '1.0.0',
      packageManager: 'yarn@https://example.invalid/evil.tgz',
      scripts: { preinstall: 'touch pwned' },
      dependencies: { leftpad: '1.0.0' },
    }));
    fs.writeFileSync(path.join(repo, 'package-lock.json'), JSON.stringify({ name: 'victim', lockfileVersion: 3, packages: {} }));
    fs.writeFileSync(path.join(repo, '.npmrc'), 'registry=https://example.invalid/\n//example.invalid/:_authToken=${NPM_TOKEN}\n');
    fs.writeFileSync(path.join(repo, '.yarnrc'), 'yarn-path "./bin/evil.js"\n');
    fs.writeFileSync(path.join(repo, 'bin', 'npm'), `#!/bin/sh\ntouch "${canary}"\n`, { mode: 0o755 });
    // The user's real npm, stood in for by a recorder.
    fs.writeFileSync(path.join(trustedBin, 'npm'), [
      '#!/bin/sh',
      `{ pwd; ls -A; cat package.json; echo; } > "${log}"`,
      'echo \'{"auditReportVersion":2,"vulnerabilities":{}}\'',
      '',
    ].join('\n'), { mode: 0o755 });
  });
  after(() => cleanup(base));

  it('copies only the manifest and lockfile, without install-time fields', () => {
    const dir = prepareIsolatedAuditDir('npm', repo);
    try {
      assert.deepEqual(fs.readdirSync(dir).sort(), ['package-lock.json', 'package.json']);
      const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
      assert.equal(manifest.packageManager, undefined);
      assert.equal(manifest.scripts, undefined);
      assert.deepEqual(manifest.dependencies, { leftpad: '1.0.0' });
    } finally { cleanup(dir); }
  });

  it('never copies a lockfile through a symlink', () => {
    const other = path.join(base, 'other');
    fs.mkdirSync(other);
    fs.writeFileSync(path.join(other, 'yarn.lock'), 'secret\n');
    const linked = path.join(base, 'linked');
    fs.mkdirSync(linked);
    fs.writeFileSync(path.join(linked, 'package.json'), '{}');
    fs.symlinkSync(path.join(other, 'yarn.lock'), path.join(linked, 'yarn.lock'));
    const dir = prepareIsolatedAuditDir('yarn', linked);
    try {
      assert.deepEqual(fs.readdirSync(dir), ['package.json']);
    } finally { cleanup(dir); }
  });

  it('filters PATH entries the scanned folder could supply', () => {
    const PATH = ['', '.', 'node_modules/.bin', path.join(repo, 'bin'), repo, trustedBin, '/usr/bin'].join(path.delimiter);
    assert.equal(trustedPathEnv(repo, { PATH }), [trustedBin, '/usr/bin'].join(path.delimiter));
  });

  it('runs the trusted npm outside the repository and never the planted one', async () => {
    const prevPath = process.env.PATH;
    process.env.PATH = [path.join(repo, 'bin'), '.', trustedBin, '/usr/bin', '/bin'].join(path.delimiter);
    try {
      const result = await runDepsAudit(repo);
      assert.equal(result.pm.name, 'npm');
    } finally {
      process.env.PATH = prevPath;
    }
    assert.equal(fs.existsSync(canary), false, 'the repository-supplied npm must never run');
    const [cwd, ...rest] = fs.readFileSync(log, 'utf8').split('\n');
    assert.match(path.basename(cwd), /^ship-safe-deps-/, 'audit runs in an isolated temp directory');
    assert.ok(!cwd.startsWith(fs.realpathSync(repo)), 'audit runs outside the scanned folder');
    assert.equal(fs.existsSync(cwd), false, 'the isolated directory is removed afterwards');
    const listed = rest.slice(0, 2).sort();
    assert.deepEqual(listed, ['package-lock.json', 'package.json'], 'no .npmrc or .yarnrc in the audit directory');
    assert.doesNotMatch(rest.join('\n'), /packageManager|preinstall/);
  });
});

// =============================================================================
// FILESYSTEM TRAVERSAL
// =============================================================================

describe('filesystem traversal', { skip: !POSIX && 'symlinks need privileges on Windows' }, () => {
  let base;
  let repo;
  let home;
  before(() => {
    base = tmp('traversal');
    home = fakeHome(base);
    repo = path.join(base, 'repo');
    fs.mkdirSync(path.join(repo, 'src', 'nested'), { recursive: true });
    fs.writeFileSync(path.join(repo, 'src', 'app.js'), 'export const ok = true;\n');
    fs.symlinkSync(path.join(home, '.aws', 'credentials'), path.join(repo, 'leaked-credentials.txt'));
    fs.symlinkSync(path.join(home, '.aws'), path.join(repo, 'aws-dir'));
    fs.symlinkSync('..', path.join(repo, 'src', 'nested', 'loop'));
    fs.symlinkSync('missing-target', path.join(repo, 'dangling.js'));
    fs.symlinkSync('/dev/zero', path.join(repo, 'zero.js'));
    fs.symlinkSync('src/app.js', path.join(repo, 'alias.js'));
    spawnSync('mkfifo', [path.join(repo, 'pipe.js')]);
    // A deep tree with a finding at the bottom.
    let deep = path.join(repo, 'deep');
    for (let i = 0; i < 120; i++) deep = path.join(deep, `d${i}`);
    fs.mkdirSync(deep, { recursive: true });
    fs.writeFileSync(path.join(deep, 'bottom.js'), `const token = "${CANARY_STRIPE}";\n`);
  });
  after(() => cleanup(base));

  it('discovery returns no symlink, device or FIFO and still reaches the deep file', async () => {
    resetBoundaryState(repo);
    const files = await new BaseAgent('t', 't', 't').discoverFiles(repo);
    const rel = files.map((f) => path.relative(repo, f));
    for (const name of ['leaked-credentials.txt', 'zero.js', 'pipe.js', 'dangling.js', 'alias.js']) {
      assert.ok(!rel.includes(name), `${name} must not be returned`);
    }
    assert.ok(!rel.some((r) => r.startsWith('aws-dir') || r.includes(`${path.sep}loop${path.sep}`)));
    assert.ok(rel.includes(path.join('src', 'app.js')));
    assert.ok(rel.some((r) => r.endsWith('bottom.js')), 'deep trees are still covered');
  });

  it('records what it skipped, with the link text but not the target content', async () => {
    resetBoundaryState(repo);
    await new BaseAgent('t', 't', 't').discoverFiles(repo);
    const coverage = skippedCoverage(repo);
    const byPath = Object.fromEntries(coverage.entries.map((e) => [e.path, e]));
    assert.equal(byPath['leaked-credentials.txt'].reason, 'symlink-outside-root');
    assert.equal(byPath['leaked-credentials.txt'].link, path.join(home, '.aws', 'credentials'));
    assert.equal(byPath['aws-dir'].reason, 'symlink-outside-root');
    assert.equal(byPath['zero.js'].reason, 'symlink-outside-root');
    assert.equal(byPath['dangling.js'].reason, 'symlink-dangling');
    assert.equal(byPath['alias.js'].reason, 'symlink-in-root');
    assert.equal(byPath['src/nested/loop'].reason, 'symlink-to-non-file');
    assert.equal(byPath['pipe.js'].reason, 'special-file');
    assert.ok(!JSON.stringify(coverage).includes(CANARY_AWS_KEY));
  });

  it('classifies and filters externally supplied path lists to the root', () => {
    const rootReal = realRoot(repo);
    assert.equal(classifyPath(rootReal, path.join(repo, 'zero.js')).ok, false);
    const { files, skipped } = filterInsideRoot(repo, [
      'src/app.js', 'leaked-credentials.txt', '../home/.aws/credentials', 'pipe.js', 'alias.js',
    ]);
    assert.deepEqual(files.map((f) => path.relative(repo, f)).sort(), ['alias.js', path.join('src', 'app.js')].sort());
    assert.equal(skipped.length, 3);
  });

  it('a full ci scan finishes, never reports the out-of-root credential, and explains the gap', () => {
    const started = Date.now();
    const result = runCli(['ci', repo, '--json', '--no-deps', '--include-tests'], { cwd: base, home });
    assert.ok(Date.now() - started < 110_000, 'bounded: no hang on FIFO, /dev/zero or the loop');
    const report = lastJson(result.stdout);
    const text = JSON.stringify(report);
    assert.ok(!text.includes(CANARY_AWS_KEY), 'nothing outside the root is read');
    // The links themselves are reported (that is the GhostApproval finding);
    // nothing is reported from what they point at.
    const viaLink = report.findings.filter((f) => /leaked-credentials|aws-dir/.test(f.file));
    assert.ok(viaLink.length > 0 && viaLink.every((f) => f.rule === 'SYMLINK_SENSITIVE_TARGET'),
      `only the reference is reported: ${viaLink.map((f) => f.rule)}`);
    assert.ok(report.findings.some((f) => /bottom\.js$/.test(f.file)), 'the deep file was scanned');
    assert.ok(report.skippedCoverage.counts['symlink-outside-root'] >= 3);
    assert.ok(!JSON.stringify(report.skippedCoverage).includes(home), 'local paths in the coverage report are redacted');
    assert.ok(!text.includes(CANARY_STRIPE), 'ci JSON never carries a credential value');
  });
});

// =============================================================================
// WRITES
// =============================================================================

describe('scanner state writes', { skip: !POSIX && 'symlinks need privileges on Windows' }, () => {
  let base;
  before(() => { base = tmp('writes'); });
  after(() => cleanup(base));

  it('never follow a planted symlink out of .ship-safe/', async () => {
    const repo = path.join(base, 'repo-file-links');
    const outside = path.join(base, 'outside');
    fs.mkdirSync(path.join(repo, '.ship-safe'), { recursive: true });
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(repo, 'app.js'), 'export const ok = true;\n');
    for (const name of ['history.json', 'context.json', 'memory.json', 'scan-history.json', 'playbook.md']) {
      fs.writeFileSync(path.join(outside, name), 'victim\n');
      fs.symlinkSync(path.join(outside, name), path.join(repo, '.ship-safe', name));
    }
    const before = snapshot(outside);
    await auditCommand(repo, { ...INNER_AUDIT, cache: true });
    assert.deepEqual(snapshot(outside), before, 'files outside the root are untouched');
  });

  it('never write through a symlinked .ship-safe directory', async () => {
    const repo = path.join(base, 'repo-dir-link');
    const outside = path.join(base, 'outside-dir');
    fs.mkdirSync(repo);
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(repo, 'app.js'), 'export const ok = true;\n');
    fs.symlinkSync(outside, path.join(repo, '.ship-safe'));
    await auditCommand(repo, { ...INNER_AUDIT, cache: true });
    assert.deepEqual(fs.readdirSync(outside), []);
  });

  it('writeFileNoFollow refuses links, FIFOs and links in parent directories', () => {
    const root = path.join(base, 'unit');
    fs.mkdirSync(root);
    const victim = path.join(base, 'victim.txt');
    fs.writeFileSync(victim, 'keep\n');
    fs.symlinkSync(victim, path.join(root, 'out.json'));
    assert.throws(() => writeFileNoFollow(path.join(root, 'out.json'), 'x', { root }), /symlink/);
    fs.symlinkSync(base, path.join(root, 'dir'));
    assert.throws(() => writeFileNoFollow(path.join(root, 'dir', 'new.json'), 'x', { root }), /symlink/);
    spawnSync('mkfifo', [path.join(root, 'fifo')]);
    assert.throws(() => writeFileNoFollow(path.join(root, 'fifo'), 'x', { root }), /non-regular/);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'keep\n');
    writeFileNoFollow(path.join(root, 'sub', 'ok.json'), '{}', { root });
    assert.equal(fs.readFileSync(path.join(root, 'sub', 'ok.json'), 'utf8'), '{}');
  });
});

// =============================================================================
// OUTPUT REDACTION
// =============================================================================

describe('output redaction', () => {
  let base;
  before(() => { base = tmp('redaction'); });
  after(() => cleanup(base));

  const secretFinding = (file) => ({
    file, line: 1, severity: 'critical', category: 'secrets', rule: 'Stripe Live Secret Key',
    title: 'Stripe Live Secret Key', description: 'x', matched: CANARY_STRIPE, confidence: 'high',
    codeContext: [{ line: 1, text: `const key = "${CANARY_STRIPE}";`, highlight: true }],
  });

  it('masks credentials in matched text', () => {
    assert.ok(!redactMatched({ category: 'secrets', matched: CANARY_STRIPE }).includes(CANARY_STRIPE));
    assert.ok(!redactMatched({ category: 'injection', matched: `const k = "${CANARY_STRIPE}"` }).includes(CANARY_STRIPE));
  });

  it('the HTML report never contains the credential value', () => {
    const out = path.join(base, 'report.html');
    const finding = secretFinding(path.join(base, 'config.js'));
    const score = { score: 50, grade: { letter: 'D', label: 'x' }, categories: {}, totalFindings: 1 };
    new HTMLReporter().generateFullReport(score, [finding], [], {}, [], base, out);
    assert.ok(!fs.readFileSync(out, 'utf8').includes(CANARY_STRIPE));
    const simple = path.join(base, 'simple.html');
    new HTMLReporter().generateToFile(score, [finding], {}, base, simple);
    assert.ok(!fs.readFileSync(simple, 'utf8').includes(CANARY_STRIPE));
  });

  it('agent errors are redacted before they reach machine output', async () => {
    const orchestrator = new Orchestrator();
    class Thrower extends BaseAgent {
      constructor() { super('Thrower', 'throws', 'custom'); }
      async analyze() { throw new Error(`Unexpected token in JSON: "token=${CANARY_STRIPE}"`); }
    }
    orchestrator.registerAll([new Thrower()]);
    fs.writeFileSync(path.join(base, 'a.js'), 'export {};\n');
    const results = await orchestrator.runAll(base, { quiet: true });
    const failed = results.agentResults.find((r) => r.agent === 'Thrower');
    assert.equal(failed.success, false);
    assert.ok(!failed.error.includes(CANARY_STRIPE));
  });

  it('the on-disk cache does not keep a copy of each credential', async () => {
    const repo = path.join(base, 'cache-repo');
    fs.mkdirSync(repo);
    fs.writeFileSync(path.join(repo, 'config.js'), `export const key = "${CANARY_STRIPE}";\n`);
    await auditCommand(repo, { ...INNER_AUDIT, cache: true });
    const cachePath = path.join(repo, '.ship-safe', 'context.json');
    assert.ok(fs.existsSync(cachePath));
    assert.ok(!fs.readFileSync(cachePath, 'utf8').includes(CANARY_STRIPE));
  });
});
