/**
 * Ship Safe — known-vulnerable MCP server versions (MCP_SERVER_KNOWN_VULN)
 * ========================================================================
 *
 * What these tests guard, in order of how badly it would hurt to get wrong:
 *
 *   1. Date-style and semver versions never sort past each other. The npm
 *      reference servers went 2026.8.31 -> 1.0.0, so a numeric comparison
 *      would call the oldest builds patched.
 *   2. Only an exact pin or a lockfile entry can make the rule say "affected".
 *      `npx pkg`, `uvx pkg`, `@latest` and ranges are unresolved.
 *   3. A patched version reports nothing.
 *
 * Run: node --test cli/__tests__/mcp-server-versions.test.js
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import os from 'os';
import path from 'path';

import {
  assessMcpConfig,
  comparatorFor,
  packagesInArgv,
  parseNpmSpec,
  parsePypiSpec,
  serverArgv,
  npmLockfileVersion,
  pypiLockfileVersion,
} from '../utils/mcp-server-versions.js';
import { compareVersions, loadAdvisoryTable } from '../utils/agent-advisories.js';
import { MCPSecurityAgent } from '../agents/mcp-security-agent.js';

const FS = '@modelcontextprotocol/server-filesystem';
const EVERYTHING = '@modelcontextprotocol/server-everything';
const MEMORY = '@modelcontextprotocol/server-memory';

function tempProject(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-mcpver-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, typeof content === 'string' ? content : JSON.stringify(content, null, 2));
  }
  return dir;
}

async function scan(dir, rel = '.mcp.json') {
  const agent = new MCPSecurityAgent();
  const file = path.join(dir, rel);
  const findings = await agent.analyze({ rootPath: dir, files: [file], recon: {}, options: { checkGlobalAgents: false } });
  return findings.filter((f) => f.rule === 'MCP_SERVER_KNOWN_VULN');
}

function oneServer(command, args) {
  return { mcpServers: { target: args ? { command, args } : { command } } };
}

// =============================================================================
// COMPARATORS
// =============================================================================

describe('version schemes', () => {
  const npm = comparatorFor('mcp-reference-npm');
  const pypi = comparatorFor('mcp-reference-pypi');

  it('documents the trap: a plain numeric comparison puts 2026.8.31 above 2.4.0', () => {
    assert.equal(compareVersions('2026.8.31', '2.4.0'), 1);
  });

  it('orders the npm date line before the semver line', () => {
    assert.equal(npm('2026.8.31', '2.4.0'), -1, 'date strings must not sort above semver');
    assert.equal(npm('2.4.0', '2026.8.31'), 1, 'semver must not sort below date strings');
    assert.equal(npm('2025.1.14', '1.0.0'), -1);
    assert.equal(npm('2026.8.31', '1.0.0'), -1);
  });

  it('orders the 2024 0.x line before both', () => {
    assert.equal(npm('0.6.2', '2025.1.14'), -1);
    assert.equal(npm('0.6.2', '1.0.0'), -1);
    assert.equal(pypi('0.6.2', '2025.1.14'), -1);
  });

  it('orders within a line numerically', () => {
    assert.equal(npm('2.3.0', '2.4.0'), -1);
    assert.equal(npm('2.10.0', '2.4.0'), 1);
    assert.equal(npm('2025.12.18', '2026.1.14'), -1);
    assert.equal(pypi('2026.11.11', '2026.11.18'), -1);
    assert.equal(pypi('2026.11.4', '2026.11.18'), -1, 'a single-digit day is not compared as text');
    assert.equal(pypi('2026.11.18', '2026.11.18'), 0);
  });

  it('refuses to place a semver version for mcp-server-git, which never shipped one', () => {
    assert.equal(pypi('2.4.0', '2026.11.18'), null);
    assert.equal(pypi('2026.11.18', '2.4.0'), null);
  });

  it('refuses versions that are not exact releases', () => {
    assert.equal(npm('2.4.0-beta.1', '2.4.0'), null);
    assert.equal(npm('latest', '2.4.0'), null);
    assert.equal(npm('^2.0.0', '2.4.0'), null);
    assert.equal(pypi('2026.11.*', '2026.11.18'), null);
    assert.equal(npm('500.0.0', '2.4.0'), null, 'no release line of the package lives there');
  });

  it('returns null for an unknown scheme', () => {
    assert.equal(comparatorFor('semver-ish'), null);
  });
});

// =============================================================================
// SPECS AND INVOCATIONS
// =============================================================================

describe('package specs', () => {
  it('treats only a plain x.y.z npm version as a pin', () => {
    assert.deepEqual(parseNpmSpec(`${FS}@2.3.0`), { name: FS, requested: '2.3.0', pinned: '2.3.0' });
    assert.equal(parseNpmSpec(FS).pinned, null);
    assert.equal(parseNpmSpec(`${FS}@latest`).pinned, null);
    assert.equal(parseNpmSpec(`${FS}@^2.3.0`).pinned, null);
    assert.equal(parseNpmSpec(`${FS}@2`).pinned, null);
    assert.equal(parseNpmSpec('-y'), null);
  });

  it('treats == and uv\'s @ as Python pins, and ranges as unpinned', () => {
    assert.equal(parsePypiSpec('mcp-server-git==2026.11.11').pinned, '2026.11.11');
    assert.equal(parsePypiSpec('mcp-server-git@2026.11.11').pinned, '2026.11.11');
    assert.equal(parsePypiSpec('MCP_Server.Git==2026.11.11').name, 'mcp-server-git');
    assert.equal(parsePypiSpec('mcp-server-git>=2026.11.18').pinned, null);
    assert.equal(parsePypiSpec('mcp-server-git~=2026.11').pinned, null);
    assert.equal(parsePypiSpec('mcp-server-git==2026.11.*').pinned, null);
    assert.equal(parsePypiSpec('mcp-server-git').pinned, null);
  });
});

describe('invocations', () => {
  it('reads npx, npm exec, -p and the Windows cmd /c wrapper', () => {
    assert.equal(packagesInArgv(['npx', '-y', `${FS}@2.3.0`, '/data'])[0].pinned, '2.3.0');
    assert.equal(packagesInArgv(['npx', '--yes', '--package', `${FS}@2.3.0`, 'mcp-server-filesystem'])[0].pinned, '2.3.0');
    assert.equal(packagesInArgv(['npx', `--package=${FS}@2.3.0`, 'mcp-server-filesystem'])[0].pinned, '2.3.0');
    assert.equal(packagesInArgv(['npm', 'exec', '--', `${FS}@2.3.0`])[0].pinned, '2.3.0');
    assert.equal(packagesInArgv(serverArgv({ command: 'cmd', args: ['/c', 'npx', '-y', `${FS}@2.3.0`] }))[0].pinned, '2.3.0');
    assert.equal(packagesInArgv(serverArgv({ command: `npx -y ${FS}@2.3.0 /data` }))[0].pinned, '2.3.0');
  });

  it('reads uvx, uvx --from, uv tool run and pipx run', () => {
    assert.equal(packagesInArgv(['uvx', 'mcp-server-git==2026.11.11'])[0].pinned, '2026.11.11');
    assert.equal(packagesInArgv(['uvx', '--python', '3.12', '--from', 'mcp-server-git==2026.11.11', 'mcp-server-git'])[0].pinned, '2026.11.11');
    assert.equal(packagesInArgv(['uv', 'tool', 'run', 'mcp-server-git@2026.11.11'])[0].pinned, '2026.11.11');
    assert.equal(packagesInArgv(['pipx', 'run', '--spec', 'mcp-server-git==2026.11.11', 'mcp-server-git'])[0].pinned, '2026.11.11');
  });

  it('lets a lockfile govern npx and uv run, but not uvx, pipx or dlx', () => {
    assert.equal(packagesInArgv(['npx', '-y', FS])[0].lockfile, true);
    assert.equal(packagesInArgv(['uv', 'run', 'mcp-server-git'])[0].lockfile, true);
    assert.equal(packagesInArgv(['python', '-m', 'mcp_server_git'])[0].lockfile, true);
    assert.equal(packagesInArgv(['uvx', 'mcp-server-git'])[0].lockfile, false);
    assert.equal(packagesInArgv(['pipx', 'run', 'mcp-server-git'])[0].lockfile, false);
    assert.equal(packagesInArgv(['pnpm', 'dlx', FS])[0].lockfile, false);
  });

  it('prefers the pin when uv run names the package twice', () => {
    const found = packagesInArgv(['uv', 'run', '--with', 'mcp-server-git==2026.11.11', 'mcp-server-git']);
    assert.equal(found.length, 1);
    assert.equal(found[0].pinned, '2026.11.11');
  });

  it('ignores servers it does not launch through a package runner', () => {
    assert.deepEqual(packagesInArgv(['docker', 'run', '-i', '--rm', 'mcp/git']), []);
    assert.deepEqual(packagesInArgv(['mcp-server-git', '--repository', '.']), []);
    assert.equal(serverArgv({ url: 'https://example.com/mcp' }), null);
  });
});

// =============================================================================
// LOCKFILES
// =============================================================================

describe('lockfiles', () => {
  it('reads package-lock v3 and v1 shapes', () => {
    const v3 = tempProject({ 'package-lock.json': { lockfileVersion: 3, packages: { [`node_modules/${FS}`]: { version: '2.3.0' } } } });
    const v1 = tempProject({ 'package-lock.json': { lockfileVersion: 1, dependencies: { [FS]: { version: '2026.8.31' } } } });
    try {
      assert.deepEqual(npmLockfileVersion(v3, FS), { version: '2.3.0', lockfile: 'package-lock.json' });
      assert.deepEqual(npmLockfileVersion(v1, FS), { version: '2026.8.31', lockfile: 'package-lock.json' });
      assert.equal(npmLockfileVersion(v3, EVERYTHING), null);
    } finally {
      fs.rmSync(v3, { recursive: true, force: true });
      fs.rmSync(v1, { recursive: true, force: true });
    }
  });

  it('reads uv.lock and exact requirements.txt pins only', () => {
    const uv = tempProject({ 'uv.lock': 'version = 1\n\n[[package]]\nname = "mcp"\nversion = "1.20.0"\n\n[[package]]\nname = "mcp-server-git"\nversion = "2026.11.11"\nsource = { registry = "https://pypi.org/simple" }\n' });
    const reqPinned = tempProject({ 'requirements.txt': '# tools\nmcp-server-git==2026.11.4  # pinned\n' });
    const reqRange = tempProject({ 'requirements.txt': 'mcp-server-git>=2026.11.4\n' });
    try {
      assert.deepEqual(pypiLockfileVersion(uv, 'mcp-server-git'), { version: '2026.11.11', lockfile: 'uv.lock' });
      assert.deepEqual(pypiLockfileVersion(reqPinned, 'mcp-server-git'), { version: '2026.11.4', lockfile: 'requirements.txt' });
      assert.equal(pypiLockfileVersion(reqRange, 'mcp-server-git'), null);
    } finally {
      for (const d of [uv, reqPinned, reqRange]) fs.rmSync(d, { recursive: true, force: true });
    }
  });
});

// =============================================================================
// ASSESSMENT AGAINST THE SHIPPED TABLE
// =============================================================================

describe('assessMcpConfig — shipped table', () => {
  const table = loadAdvisoryTable();
  const assess = (command, args, projectDir = null) => assessMcpConfig(oneServer(command, args), { table, projectDir })[0];

  it('flags mcp-server-git 2026.11.11 with the 18 Nov, 27 Nov and 5 Dec advisories, worst first', () => {
    const r = assess('uvx', ['mcp-server-git==2026.11.11', '--repository', '.']);
    assert.equal(r.state, 'reachable');
    assert.equal(r.severity, 'critical');
    assert.equal(r.advisories[0].severity, 'critical');
    const ids = r.advisories.map((a) => a.ghsa);
    assert.ok(ids.includes('GHSA-h2g3-rwxm-xfm3'), 'gc.recentObjectsHook');
    assert.ok(ids.includes('GHSA-87qg-cmw8-jc5m'), 'promisor lazy fetch');
    assert.ok(ids.includes('GHSA-pm7p-vphh-2cg7'), 'empty filter driver name');
    assert.ok(ids.includes('GHSA-8wv7-r664-7594'), 'diff.submodule');
    assert.ok(ids.includes('GHSA-6663-fm5v-gqm5'), 'Git LFS filter, fixed 2026.11.27');
    assert.ok(!ids.includes('GHSA-6hqx-gqrx-c5r2'), 'core.fsmonitor was fixed in 2026.11.11 itself');
    assert.ok(ids.includes('GHSA-3r4g-w7c3-fqrx'), 'gpg.program, fixed 2026.12.5');
    assert.ok(!ids.includes('GHSA-33p6-82cm-6c2c'), 'affects 2026.11.27 exactly');
    assert.equal(r.patchedIn, '2026.12.25');
  });

  it('flags mcp-server-git 2026.11.18 for the 27 Nov round but not the 18 Nov one', () => {
    const r = assess('uvx', ['mcp-server-git==2026.11.18']);
    assert.equal(r.state, 'reachable');
    const ids = r.advisories.map((a) => a.ghsa);
    assert.ok(!ids.includes('GHSA-h2g3-rwxm-xfm3'));
    assert.ok(ids.includes('GHSA-6663-fm5v-gqm5'));
  });

  it('flags mcp-server-git 2026.11.27, which 11.1.0 reported as outside every advisory', () => {
    const r = assess('uvx', ['mcp-server-git==2026.11.27']);
    assert.equal(r.state, 'reachable');
    assert.equal(r.severity, 'critical');
    assert.ok(r.advisories.some((a) => a.ghsa === 'GHSA-33p6-82cm-6c2c'), 'the exact 2026.11.27 range');
  });

  it('stops at each fix: 2026.12.5, 2026.12.18, then 2026.12.25', () => {
    const ids = (version) => assess('uvx', [`mcp-server-git==${version}`]).advisories.map((a) => a.ghsa).sort();
    assert.deepEqual(ids('2026.12.5'), ['GHSA-3vc8-qc33-7g2j', 'GHSA-wmqp-mjqx-wrvr']);
    assert.deepEqual(ids('2026.12.18'), ['GHSA-wmqp-mjqx-wrvr']);
    assert.equal(assess('uvx', ['mcp-server-git==2026.12.25']).state, 'configured');
  });

  it('tracks mcp-server-fetch and server-memory', () => {
    const fetchIds = (version) => assess('uvx', [`mcp-server-fetch==${version}`]).advisories.map((a) => a.ghsa);
    assert.deepEqual(fetchIds('2026.12.5'), ['GHSA-hv7x-73r7-c6pf']);
    assert.equal(assess('uvx', ['mcp-server-fetch==2026.12.11']).state, 'configured');
    assert.equal(assess('python', ['-m', 'mcp_server_fetch']).state, 'unresolved');

    assert.equal(assess('npx', ['-y', `${MEMORY}@2.2.2`]).state, 'reachable');
    assert.equal(assess('npx', ['-y', `${MEMORY}@2026.8.31`]).state, 'reachable', 'date builds predate 2.2.3');
    assert.equal(assess('npx', ['-y', `${MEMORY}@2.2.3`]).state, 'configured');
  });

  it('flags the old date-style server-filesystem builds even though they sort numerically above 2.4.0', () => {
    const r = assess('npx', ['-y', `${FS}@2026.8.31`, '/data']);
    assert.equal(r.state, 'reachable');
    assert.ok(r.advisories.some((a) => a.ghsa === 'GHSA-rq2p-q7c4-6g27'));
    assert.ok(r.advisories.some((a) => a.ghsa === 'GHSA-4gxg-m5jx-9j57'), 'the exact 2026.8.31 range');
    assert.equal(r.patchedIn, '2.5.0', 'the fix is on the semver line, not a later date');
  });

  it('flags server-filesystem up to 2.5.0', () => {
    const vulnerable = assess('npx', ['-y', `${FS}@2.3.0`]);
    assert.equal(vulnerable.state, 'reachable');
    assert.ok(vulnerable.advisories.some((a) => a.ghsa === 'GHSA-rq2p-q7c4-6g27'));
    const patched = assess('npx', ['-y', `${FS}@2.4.0`]);
    assert.ok(!patched.advisories.some((a) => a.ghsa === 'GHSA-rq2p-q7c4-6g27'));
    assert.deepEqual(assess('npx', ['-y', `${FS}@2.4.2`]).advisories.map((a) => a.ghsa), ['GHSA-rppc-7pwm-qf4p']);
    assert.equal(assess('npx', ['-y', `${FS}@2.5.0`]).state, 'configured');
  });

  it('flags server-everything 2.0.0 for GHSA-mvf5-2qqv-rg3c and 2.3.0 only for later ones', () => {
    const old = assess('npx', ['-y', `${EVERYTHING}@2.0.0`]);
    assert.ok(old.advisories.some((a) => a.ghsa === 'GHSA-mvf5-2qqv-rg3c'));
    const recent = assess('npx', ['-y', `${EVERYTHING}@2.3.0`]);
    assert.deepEqual(recent.advisories.map((a) => a.ghsa), ['GHSA-669j-gr7x-36h5', 'GHSA-38j4-j742-j7r3']);
    assert.equal(assess('npx', ['-y', `${EVERYTHING}@2.4.1`]).state, 'configured');
  });

  it('reports unpinned npx, uvx, @latest and ranges as unresolved, never affected', () => {
    for (const [command, args] of [
      ['npx', ['-y', FS, '/data']],
      ['npx', ['-y', `${FS}@latest`]],
      ['npx', ['-y', `${FS}@^2.0.0`]],
      ['uvx', ['mcp-server-git']],
      ['uvx', ['--from', 'mcp-server-git>=2026.11.18', 'mcp-server-git']],
    ]) {
      const r = assess(command, args);
      assert.equal(r.state, 'unresolved', `${command} ${args.join(' ')}`);
      assert.deepEqual(r.advisories, []);
    }
  });

  it('reports a version on no known release line as unresolved', () => {
    const r = assess('uvx', ['mcp-server-git==2.4.0']);
    assert.equal(r.state, 'unresolved');
    assert.match(r.reason, /not on a release line/);
  });

  it('resolves an unpinned npx from the project lockfile, but never an unpinned uvx', () => {
    const dir = tempProject({
      'package-lock.json': { lockfileVersion: 3, packages: { [`node_modules/${FS}`]: { version: '2.3.0' } } },
      'uv.lock': '[[package]]\nname = "mcp-server-git"\nversion = "2026.11.11"\n',
    });
    try {
      const npx = assess('npx', ['-y', FS], dir);
      assert.equal(npx.state, 'reachable');
      assert.equal(npx.versionSource, 'lockfile');
      assert.equal(npx.lockfile, 'package-lock.json');

      assert.equal(assess('uvx', ['mcp-server-git'], dir).state, 'unresolved',
        'uvx builds its own environment; the project lock does not decide what it runs');
      assert.equal(assess('uv', ['run', 'mcp-server-git'], dir).state, 'reachable');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('lets an explicit pin win over the lockfile', () => {
    const dir = tempProject({ 'package-lock.json': { lockfileVersion: 3, packages: { [`node_modules/${FS}`]: { version: '2.3.0' } } } });
    try {
      const r = assess('npx', ['-y', `${FS}@2.5.0`], dir);
      assert.equal(r.state, 'configured');
      assert.equal(r.versionSource, 'pin');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('assesses nothing from a table that failed to load', () => {
    const empty = { tableVersion: 'unavailable', entries: [], mcpServerPackages: [], mcpServerAdvisories: [] };
    assert.deepEqual(assessMcpConfig(oneServer('npx', ['-y', `${FS}@2.3.0`]), { table: empty }), []);
  });
});

// =============================================================================
// THE RULE
// =============================================================================

describe('MCP_SERVER_KNOWN_VULN', () => {
  it('fires with advisory IDs on a pinned vulnerable server', async () => {
    const dir = tempProject({ '.mcp.json': oneServer('uvx', ['mcp-server-git==2026.11.11', '--repository', '.']) });
    try {
      const findings = await scan(dir);
      assert.equal(findings.length, 1);
      const [f] = findings;
      assert.equal(f.severity, 'critical');
      assert.equal(f.confidence, 'high');
      assert.equal(f.reachability, 'reachable');
      assert.equal(f.resolvedVersion, '2026.11.11');
      assert.equal(f.versionSource, 'pin');
      assert.match(f.description, /GHSA-/);
      assert.match(f.fix, /2026\.12\.25 or later/);
      assert.equal(f.line, 3, 'points at the server entry');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reports an unpinned server as unresolved at low severity, not as vulnerable', async () => {
    const dir = tempProject({ '.mcp.json': oneServer('npx', ['-y', FS, '/data']) });
    try {
      const [f] = await scan(dir);
      assert.equal(f.severity, 'low');
      assert.equal(f.reachability, 'unresolved');
      assert.match(f.description, /not a report that it is vulnerable/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('stays silent on patched pins and on servers it has no advisories for', async () => {
    const dir = tempProject({
      '.mcp.json': {
        mcpServers: {
          git: { command: 'uvx', args: ['mcp-server-git==2026.12.25'] },
          fs: { command: 'npx', args: ['-y', `${FS}@2.5.0`] },
          other: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-sequential-thinking@2.0.0'] },
          remote: { url: 'https://example.com/mcp' },
        },
      },
    });
    try {
      assert.deepEqual(await scan(dir), []);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reads .cursor/mcp.json and .vscode/mcp.json, with the lockfile at the project root', async () => {
    const dir = tempProject({
      '.cursor/mcp.json': oneServer('npx', ['-y', FS]),
      '.vscode/mcp.json': { servers: { everything: { type: 'stdio', command: 'npx', args: ['-y', `${EVERYTHING}@2.0.0`] } } },
      'package-lock.json': { lockfileVersion: 3, packages: { [`node_modules/${FS}`]: { version: '2.3.0' } } },
    });
    try {
      const cursor = await scan(dir, '.cursor/mcp.json');
      assert.equal(cursor[0].reachability, 'reachable');
      assert.equal(cursor[0].versionSource, 'lockfile');
      assert.equal(cursor[0].confidence, 'medium');

      const vscode = await scan(dir, '.vscode/mcp.json');
      assert.equal(vscode[0].reachability, 'reachable');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('does not borrow a lockfile for Claude Desktop config, which is not launched from the project', async () => {
    const dir = tempProject({
      'claude_desktop_config.json': oneServer('npx', ['-y', FS]),
      'package-lock.json': { lockfileVersion: 3, packages: { [`node_modules/${FS}`]: { version: '2.3.0' } } },
    });
    try {
      const [f] = await scan(dir, 'claude_desktop_config.json');
      assert.equal(f.reachability, 'unresolved');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('does not throw on a config that is not strict JSON', async () => {
    const dir = tempProject({
      '.mcp.json': '{\n  "mcpServers": {\n    "fs": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem"] } // comment\n  }\n}\n',
    });
    try {
      assert.deepEqual(await scan(dir), []);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
