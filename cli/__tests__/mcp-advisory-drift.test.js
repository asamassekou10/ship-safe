import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  addRows,
  compareTable,
  fetchAdvisories,
  hasDrift,
  parseRange,
  readTable,
  renderReport,
  toRows,
} from '../../scripts/mcp-advisory-drift.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const TODAY = '2026-12-27';
const SOURCE = 'https://github.com/modelcontextprotocol/servers/security/advisories/';

// Tests never touch the network: upstream is a fixture.
function advisory(overrides = {}) {
  const { range = '< 2026.12.5', patched = '2026.12.5', name = 'mcp-server-git', ecosystem = 'pip', ...rest } = overrides;
  return {
    ghsa_id: 'GHSA-aaaa-bbbb-cccc',
    cve_id: null,
    severity: 'high',
    summary: 'something ran',
    published_at: '2026-12-05T10:00:00Z',
    withdrawn_at: null,
    vulnerabilities: [{ package: { ecosystem, name }, vulnerable_version_range: range, patched_versions: patched }],
    ...rest,
  };
}

const EMPTY = {
  recordedAt: '2026-12-03',
  mcpServerPackages: [{ package: 'mcp-server-git' }],
  mcpServerAdvisories: [],
};

test('ranges become structured, and an unclear one is refused rather than guessed', () => {
  assert.deepEqual(parseRange('< 2026.12.5'), { lt: '2026.12.5' });
  assert.deepEqual(parseRange('>= 1.0.0, < 2.2.2'), { gte: '1.0.0', lt: '2.2.2' });
  assert.deepEqual(parseRange('2026.11.27'), { exact: ['2026.11.27'] });
  assert.deepEqual(parseRange('= 2026.11.27'), { exact: ['2026.11.27'] });
  for (const bad of ['', null, 'all versions', '< 2.0.0-beta.1', '1.0.0, 2.0.0', '< 1.0.0, < 2.0.0', '^2.0.0']) {
    assert.equal(parseRange(bad), null, String(bad));
  }
});

test('an advisory that cannot be converted is reported, never dropped', () => {
  for (const bad of [
    advisory({ range: 'all versions' }),
    advisory({ patched: null }),
    advisory({ severity: 'unknown' }),
    advisory({ ecosystem: 'maven' }),
    advisory({ vulnerabilities: [] }),
    advisory({ ghsa_id: 'nope' }),
  ]) {
    const { rows, problems } = toRows([bad], TODAY);
    assert.equal(rows.length, 0);
    assert.equal(problems.length, 1);
    assert.ok(hasDrift(compareTable(EMPTY, [bad], TODAY)));
  }
});

test('several ranges for one package become one row', () => {
  const { rows } = toRows([advisory({
    vulnerabilities: [
      { package: { ecosystem: 'npm', name: '@x/y' }, vulnerable_version_range: '< 2.4.0', patched_versions: '2.4.0' },
      { package: { ecosystem: 'npm', name: '@x/y' }, vulnerable_version_range: '>= 2025.1.14, <= 2026.8.31', patched_versions: null },
    ],
  })], TODAY);
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].affected, [{ lt: '2.4.0' }, { gte: '2025.1.14', lte: '2026.8.31' }]);
  assert.equal(rows[0].patchedIn, '2.4.0');
});

test('missing, changed, withdrawn and untracked are told apart', () => {
  const row = toRows([advisory()], TODAY).rows[0];
  const table = { ...EMPTY, mcpServerAdvisories: [row] };

  assert.equal(compareTable(EMPTY, [advisory()], TODAY).missing.length, 1);
  assert.equal(hasDrift(compareTable(table, [advisory()], TODAY)), false);
  assert.deepEqual(
    compareTable(table, [advisory({ severity: 'critical', range: '<= 2026.12.5', patched: '2026.12.11' })], TODAY).changed[0].fields,
    ['severity', 'patchedIn', 'affected'],
  );
  assert.equal(compareTable(table, [advisory({ withdrawn_at: '2026-12-20T00:00:00Z' })], TODAY).withdrawn.length, 1);
  assert.deepEqual(compareTable(EMPTY, [advisory({ name: 'mcp-server-new' })], TODAY).untracked, ['mcp-server-new']);
});

test('a row a person already transcribed is not reported as unreadable every week', () => {
  const row = toRows([advisory()], TODAY).rows[0];
  const table = { ...EMPTY, mcpServerAdvisories: [row] };
  assert.equal(hasDrift(compareTable(table, [advisory({ range: 'all versions' })], TODAY)), false);
});

test('added rows land in the shipped table and leave the rest alone', () => {
  const text = fs.readFileSync(path.join(root, 'cli/data/agent-advisories.json'), 'utf8');
  const { rows } = toRows([advisory(), advisory({ ghsa_id: 'GHSA-dddd-eeee-ffff', name: 'not-tracked' })], TODAY);
  const before = JSON.parse(text);
  const after = JSON.parse(addRows(text, rows, '2027-01-04'));

  assert.equal(after.mcpServerAdvisories.length, before.mcpServerAdvisories.length + 1, 'only the tracked package');
  assert.deepEqual(after.mcpServerAdvisories.slice(0, -1), before.mcpServerAdvisories);
  assert.deepEqual(after.entries, before.entries, 'agent entries keep their own dates');
  assert.equal(after.mcpServerAdvisories.at(-1).source, `${SOURCE}GHSA-aaaa-bbbb-cccc`);
  assert.equal(after.mcpServerAdvisories.at(-1).ecosystem, undefined);
  assert.equal(after.recordedAt, '2027-01-04');
  assert.equal(after.tableVersion, '2027.01.04');
});

test('upstream text cannot mention people or break out of the report table', () => {
  const report = renderReport(EMPTY, compareTable(EMPTY, [advisory({
    summary: 'bad ` @someone | [x](https://evil.example)\n# heading \u202e',
  })], TODAY));
  const line = report.split('\n').find((l) => l.includes('GHSA-aaaa-bbbb-cccc'));
  assert.match(line, /`bad ' @someone \/ \[x\]\(https:\/\/evil\.example\) # heading` \|$/);
  assert.doesNotMatch(report, /^# heading/m);
});

test('fetching follows pages, retries without a refused token, and fails on nothing', async () => {
  const reply = (status, body, link) => ({ ok: status === 200, status, json: async () => body, headers: new Headers(link ? { link } : {}) });
  const next = '<https://api.github.com/x?after=2>; rel="next"';

  const seen = [];
  const paged = await fetchAdvisories({
    token: 't',
    fetchImpl: async (url, { headers }) => {
      seen.push(headers.Authorization ?? null);
      if (headers.Authorization) return reply(403, {});
      return url.includes('after=2') ? reply(200, [2]) : reply(200, [1], next);
    },
  });
  assert.deepEqual(paged, [1, 2]);
  assert.deepEqual(seen, ['Bearer t', null, null]);

  await assert.rejects(fetchAdvisories({ token: null, fetchImpl: async () => reply(200, []) }), /no advisories/);
  await assert.rejects(fetchAdvisories({ token: null, fetchImpl: async () => reply(500, {}) }), /500/);
  await assert.rejects(
    fetchAdvisories({ token: null, fetchImpl: async () => reply(200, [1], '<https://evil.example/>; rel="next"') }),
    /pagination/,
  );
});

test('the shipped table tracks every reference server with advisories', () => {
  const tracked = readTable().mcpServerPackages.map((pkg) => pkg.package).sort();
  assert.deepEqual(tracked, [
    '@modelcontextprotocol/server-everything',
    '@modelcontextprotocol/server-filesystem',
    '@modelcontextprotocol/server-memory',
    'mcp-server-fetch',
    'mcp-server-git',
  ]);
});

test('both drift workflows can open issues and cannot write to the repository', () => {
  for (const name of ['mcp-advisory-drift.yml', 'hermes-baseline-drift.yml']) {
    const workflow = fs.readFileSync(path.join(root, '.github/workflows', name), 'utf8');
    assert.match(workflow, /schedule:/);
    assert.match(workflow, /issues: write/);
    assert.match(workflow, /scripts\/report-drift-issue\.sh/);
    assert.doesNotMatch(workflow, /contents: write|pull-requests: write|git push|--add\b/, name);
  }
});

test('the issue script opens, updates, leaves alone and closes', { skip: process.platform === 'win32' }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipsafe-drift-'));
  try {
    // A stand-in gh that answers the two reads and logs every write.
    fs.writeFileSync(path.join(dir, 'gh'), `#!/usr/bin/env bash
if [ "$1" = api ]; then
  case "$*" in
    *"issues?"*) printf '%s' "$FAKE_NUMBER" ;;
    *) printf '%s\\n' "$FAKE_BODY" ;;
  esac
else
  echo "$1 $2" >> "$FAKE_LOG"
fi
`, { mode: 0o755 });
    const report = path.join(dir, 'report.md');
    fs.writeFileSync(report, 'line one\nline two\n');

    const run = (number, body, drifted) => {
      const log = path.join(dir, 'log');
      fs.rmSync(log, { force: true });
      const result = spawnSync('bash', [path.join(root, 'scripts/report-drift-issue.sh'), 'Title', report, drifted], {
        encoding: 'utf8',
        env: { ...process.env, PATH: `${dir}${path.delimiter}${process.env.PATH}`, REPO: 'o/r', FAKE_NUMBER: number, FAKE_BODY: body, FAKE_LOG: log },
      });
      assert.equal(result.status, 0, result.stderr);
      return fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n') : [];
    };

    assert.deepEqual(run('', '', 'true'), ['issue create']);
    assert.deepEqual(run('7', 'older report', 'true'), ['issue edit', 'issue comment']);
    assert.deepEqual(run('7', 'line one\r\nline two', 'true'), [], 'unchanged report stays quiet');
    assert.deepEqual(run('7', 'line one\nline two', 'false'), ['issue close']);
    assert.deepEqual(run('', '', 'false'), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
