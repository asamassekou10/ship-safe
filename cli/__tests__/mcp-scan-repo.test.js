import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { getShipSafeStatus, scanRepo, suppressFinding } from '../commands/mcp.js';
import { createMcpPolicy } from '../utils/mcp-policy.js';

const writable = () => createMcpPolicy({ allowWrite: true });

test('MCP status distinguishes availability from lifecycle protection', () => {
  const status = getShipSafeStatus();

  assert.equal(status.integration, 'mcp');
  assert.equal(status.state, 'available');
  assert.equal(status.protected, false);
  assert.match(status.badge, /available/i);
});

test('MCP scan_repo returns a scored report', async () => {
  const rootPath = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-mcp-'));

  try {
    fs.writeFileSync(path.join(rootPath, 'package.json'), JSON.stringify({ name: 'mcp-fixture' }));
    fs.writeFileSync(path.join(rootPath, 'app.js'), 'export const ready = true;\n');

    const report = await scanRepo({ path: rootPath, agents: [] }, createMcpPolicy({ root: [rootPath] }));

    assert.equal(report.error, undefined);
    assert.equal(report.rootPath, '.');
    assert.equal(JSON.stringify(report).includes(rootPath), false, 'MCP reports must not expose the absolute checkout path');
    assert.equal(typeof report.score, 'number');
    assert.match(report.grade, /^[A-F]$/);
    assert.equal(typeof report.totalFindings, 'number');
    assert.match(report.summary, /Score: \d+(?:\.\d+)?\/100/);
  } finally {
    fs.rmSync(rootPath, { recursive: true, force: true });
  }
});

test('MCP suppress_finding refuses paths outside the workspace', () => {
  const outsidePath = path.join(os.tmpdir(), `ship-safe-outside-${Date.now()}.js`);
  const original = 'const value = true;\n';
  fs.writeFileSync(outsidePath, original);

  try {
    const result = suppressFinding({ file: outsidePath, line: 1, reason: 'test' }, writable());

    assert.match(result.error, /outside the folders/);
    assert.equal(fs.readFileSync(outsidePath, 'utf8'), original);
  } finally {
    fs.rmSync(outsidePath, { force: true });
  }
});

test('MCP suppress_finding refuses symlinked paths outside the workspace', () => {
  const linkPath = path.join(process.cwd(), `.ship-safe-test-link-${Date.now()}`);
  fs.symlinkSync(os.tmpdir(), linkPath, 'dir');

  try {
    const result = suppressFinding({
      file: path.join(linkPath, 'target.js'),
      line: 1,
      reason: 'test',
    }, writable());

    assert.match(result.error, /outside the folders/);
  } finally {
    fs.rmSync(linkPath, { force: true });
  }
});
