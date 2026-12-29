import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import { spawn } from 'node:child_process';
import path from 'node:path';
import test from 'node:test';
import { PACKAGE_VERSION } from '../utils/package-version.js';

function runMcpRequests(cliPath, cwd, requests) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliPath, 'mcp'], { cwd });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('MCP stdio request timed out'));
    }, 30000);

    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.on('error', error => { clearTimeout(timer); reject(error); });
    child.on('close', code => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });

    child.stdin.end(`${requests.map(req => JSON.stringify(req)).join('\n')}\n`);
  });
}

test('Claude Code quickstart doc covers pinned stdio setup, boundaries, and removal', () => {
  const doc = fs.readFileSync(path.resolve('docs/integrations/claude-code.md'), 'utf8');
  // Any exact version, so a release can update the guide without editing this test.
  const pins = doc.match(/ship-safe@[\w.-]+/g) ?? [];
  assert.ok(pins.length > 0, 'the guide pins a Ship Safe version');
  for (const pin of pins) assert.match(pin, /^ship-safe@\d+\.\d+\.\d+$/);
  assert.match(doc, /Pending approval/);
  assert.match(doc, /\.mcp\.json/);
  assert.match(doc, /ship_safe_status/);
  assert.match(doc, /--root/);
  assert.match(doc, /--allow-write/);
  assert.match(doc, /--allow-llm/);
  assert.match(doc, /PreToolUse/);
  assert.match(doc, /claude mcp remove ship-safe/);
  assert.match(doc, /https:\/\/code\.claude\.com\/docs\/en\/mcp/);
});

test('Claude Code quickstart fixture passes initialize, ship_safe_status, and clean scan_secrets', async () => {
  const cliPath = path.resolve('cli/bin/ship-safe.js');
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-claude-quickstart-'));

  fs.writeFileSync(
    path.join(workspace, '.mcp.json'),
    JSON.stringify({
      mcpServers: {
        'ship-safe': {
          type: 'stdio',
          command: 'npx',
          args: ['-y', `ship-safe@${PACKAGE_VERSION}`, 'mcp'],
        },
      },
    }),
  );
  fs.writeFileSync(
    path.join(workspace, 'sample-fixture.js'),
    'export const greeting = "synthetic-inert-fixture";\n',
  );

  try {
    const result = await runMcpRequests(cliPath, workspace, [
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: {},
          clientInfo: { name: 'claude-code-quickstart-test', version: '1.0.0' },
        },
      },
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'ship_safe_status', arguments: {} },
      },
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'scan_secrets', arguments: { path: 'sample-fixture.js' } },
      },
    ]);

    assert.equal(result.code, 0, result.stderr);
    const responses = result.stdout
      .trim()
      .split('\n')
      .map(line => JSON.parse(line));

    assert.equal(responses.length, 3);
    assert.equal(responses[0].id, 1);
    assert.equal(responses[0].result.serverInfo.name, 'ship-safe');

    const status = JSON.parse(responses[1].result.content[0].text);
    assert.equal(status.state, 'available');
    assert.equal(status.protected, false);
    assert.equal(status.permissions.write, false);
    assert.equal(status.permissions.llm, false);
    assert.ok(Array.isArray(status.permissions.roots) && status.permissions.roots.length >= 1);

    const scan = JSON.parse(responses[2].result.content[0].text);
    assert.equal(scan.error, undefined);
    assert.deepEqual(scan.findings, []);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});
