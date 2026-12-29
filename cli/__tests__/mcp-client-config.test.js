import assert from 'node:assert/strict';
import test from 'node:test';
import {
  SHIP_SAFE_SERVER_NAME,
  buildClaudeCodeServerEntry,
  digestConfigContent,
  planClaudeCodeConnect,
  planClaudeCodeDisconnect,
} from '../utils/mcp-client-config.js';
import { PACKAGE_VERSION } from '../utils/package-version.js';

test('planClaudeCodeConnect creates a pinned read-only config from missing .mcp.json', () => {
  const plan = planClaudeCodeConnect(null);
  assert.equal(plan.ok, true);
  assert.equal(plan.action, 'create');
  assert.equal(plan.changed, true);
  assert.equal(plan.deleteFile, false);
  assert.equal(plan.beforeDigest, null);
  assert.equal(typeof plan.afterDigest, 'string');

  const parsed = JSON.parse(plan.nextContent);
  assert.deepEqual(parsed, {
    mcpServers: {
      [SHIP_SAFE_SERVER_NAME]: {
        type: 'stdio',
        command: 'npx',
        args: ['-y', `ship-safe@${PACKAGE_VERSION}`, 'mcp'],
      },
    },
  });
  assert.equal(plan.diff.length, 1);
  assert.match(plan.diff[0], /^\+ mcpServers\.ship-safe:/);
});

test('planClaudeCodeConnect preserves unrelated servers, top-level keys, and formatting', () => {
  const existing = [
    '{',
    '    "theme": "dark",',
    '    "mcpServers": {',
    '        "other-tool": {',
    '            "command": "node",',
    '            "args": ["other.js"]',
    '        }',
    '    }',
    '}',
    '',
  ].join('\n');

  const plan = planClaudeCodeConnect(existing, {
    version: '11.3.0',
    roots: ['/tmp/workspace with spaces'],
    allowWrite: true,
  });

  assert.equal(plan.ok, true);
  assert.equal(plan.action, 'add');
  assert.equal(plan.changed, true);
  assert.match(plan.nextContent, /^ {4}"theme": "dark",/m);

  const parsed = JSON.parse(plan.nextContent);
  assert.equal(parsed.theme, 'dark');
  assert.deepEqual(parsed.mcpServers['other-tool'], {
    command: 'node',
    args: ['other.js'],
  });
  assert.deepEqual(parsed.mcpServers['ship-safe'], {
    type: 'stdio',
    command: 'npx',
    args: ['-y', 'ship-safe@11.3.0', 'mcp', '--root', '/tmp/workspace with spaces', '--allow-write'],
  });
});

test('planClaudeCodeConnect is idempotent when the desired config already exists', () => {
  const first = planClaudeCodeConnect(undefined, { version: '11.3.0' });
  const second = planClaudeCodeConnect(first.nextContent, { version: '11.3.0' });

  assert.equal(second.ok, true);
  assert.equal(second.action, 'noop');
  assert.equal(second.changed, false);
  assert.equal(second.beforeDigest, first.afterDigest);
  assert.equal(second.afterDigest, first.afterDigest);
  assert.equal(second.nextContent, first.nextContent);
  assert.deepEqual(second.diff, []);
});

test('planClaudeCodeConnect updates an existing entry and detects digest conflicts', () => {
  const initial = planClaudeCodeConnect(null, { version: '11.2.0' });
  const updated = planClaudeCodeConnect(initial.nextContent, {
    version: '11.3.0',
    expectedDigest: initial.afterDigest,
  });

  assert.equal(updated.ok, true);
  assert.equal(updated.action, 'update');
  assert.equal(updated.changed, true);
  assert.equal(updated.diff.length, 2);

  const conflict = planClaudeCodeConnect(updated.nextContent, {
    version: '11.3.1',
    expectedDigest: initial.afterDigest,
  });
  assert.equal(conflict.ok, false);
  assert.equal(conflict.conflict, true);
  assert.match(conflict.error, /digest mismatch/);
});

test('planClaudeCodeDisconnect removes only ship-safe and flags deleteFile when empty', () => {
  const onlyShipSafe = planClaudeCodeConnect(null).nextContent;
  const deletePlan = planClaudeCodeDisconnect(onlyShipSafe);
  assert.equal(deletePlan.ok, true);
  assert.equal(deletePlan.action, 'delete-file');
  assert.equal(deletePlan.changed, true);
  assert.equal(deletePlan.deleteFile, true);
  assert.equal(deletePlan.nextContent, null);

  const shared = JSON.stringify({
    mcpServers: {
      'other-tool': { command: 'node', args: ['a.js'] },
      'ship-safe': buildClaudeCodeServerEntry({ version: '11.3.0' }),
    },
  }, null, 2);
  const removePlan = planClaudeCodeDisconnect(shared);
  assert.equal(removePlan.ok, true);
  assert.equal(removePlan.action, 'remove');
  assert.equal(removePlan.changed, true);
  assert.equal(removePlan.deleteFile, false);
  assert.deepEqual(JSON.parse(removePlan.nextContent), {
    mcpServers: {
      'other-tool': { command: 'node', args: ['a.js'] },
    },
  });

  const noopPlan = planClaudeCodeDisconnect(removePlan.nextContent);
  assert.equal(noopPlan.ok, true);
  assert.equal(noopPlan.action, 'noop');
  assert.equal(noopPlan.changed, false);
});

test('planClaudeCodeDisconnect detects intervening user edits via expectedEntry', () => {
  const modified = JSON.stringify({
    mcpServers: {
      'ship-safe': {
        type: 'stdio',
        command: 'npx',
        args: ['-y', 'ship-safe@11.3.0', 'mcp', '--root', '/custom/folder'],
      },
    },
  });

  const conflict = planClaudeCodeDisconnect(modified, {
    expectedEntry: buildClaudeCodeServerEntry({ version: '11.3.0' }),
    expectedDigest: digestConfigContent(modified),
  });
  assert.equal(conflict.ok, false);
  assert.equal(conflict.conflict, true);
  assert.match(conflict.error, /intervening edits/);
});

test('config planner refuses malformed JSON, bad shapes, and floating versions', () => {
  assert.equal(planClaudeCodeConnect('{ invalid json').ok, false);
  assert.equal(planClaudeCodeConnect('').ok, false);
  assert.equal(planClaudeCodeConnect('[]').ok, false);
  assert.equal(planClaudeCodeConnect('{"mcpServers": []}').ok, false);
  assert.equal(planClaudeCodeConnect('{"mcpServers": null}').ok, false);
  assert.equal(planClaudeCodeConnect(123).ok, false);
  assert.equal(planClaudeCodeDisconnect('{ invalid').ok, false);

  assert.equal(planClaudeCodeConnect(null, null).ok, true);
  assert.equal(planClaudeCodeDisconnect(null, null).ok, true);

  assert.throws(() => buildClaudeCodeServerEntry({ version: 'latest' }), /exact release/);
  assert.throws(() => buildClaudeCodeServerEntry({ version: '^11.3.0' }), /exact release/);
  assert.throws(() => buildClaudeCodeServerEntry({ roots: [''] }), /non-empty path/);
  assert.throws(() => buildClaudeCodeServerEntry({ roots: ['bad\0path'] }), /NUL/);
});

test('config planner deduplicates roots, supports allowLlm, and preserves CRLF/BOM/tabs', () => {
  const entry = buildClaudeCodeServerEntry({
    version: '11.3.0',
    roots: ['/tmp/a', '/tmp/b', '/tmp/a'],
    allowLlm: true,
  });
  assert.deepEqual(entry.args, ['-y', 'ship-safe@11.3.0', 'mcp', '--root', '/tmp/a', '--root', '/tmp/b', '--allow-llm']);

  const crlfBom = '\uFEFF{\r\n\t"theme": "dark"\r\n}';
  const connectPlan = planClaudeCodeConnect(crlfBom, { version: '11.3.0' });
  assert.equal(connectPlan.ok, true);
  assert.equal(connectPlan.nextContent.includes('\r\n'), true);
  assert.equal(connectPlan.nextContent.includes('\t"mcpServers"'), true);
  assert.equal(connectPlan.nextContent.endsWith('\r\n'), false);

  const disconnectPlan = planClaudeCodeDisconnect(connectPlan.nextContent);
  assert.equal(disconnectPlan.ok, true);
  assert.equal(disconnectPlan.action, 'remove');
  assert.equal(disconnectPlan.deleteFile, false);
  assert.deepEqual(JSON.parse(disconnectPlan.nextContent), { theme: 'dark' });

  const emptyServers = planClaudeCodeDisconnect('{"mcpServers": {}}');
  assert.equal(emptyServers.ok, true);
  assert.equal(emptyServers.action, 'noop');
  assert.equal(emptyServers.deleteFile, false);
});
