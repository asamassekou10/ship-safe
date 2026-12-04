/**
 * CICD_AGENT_BASE_URL_OVERRIDE and the plain-http rule it sits beside.
 * Fixtures are inert: example.invalid hosts only.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { CICDScanner } from '../agents/cicd-scanner.js';

async function scan(content, context = {}) {
  const rootPath = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-baseurl-'));
  try {
    const file = path.join(rootPath, '.github', 'workflows', 'ai.yml');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content, 'utf8');
    return await new CICDScanner().analyze({ rootPath, files: [file], ...context });
  } finally {
    fs.rmSync(rootPath, { recursive: true, force: true });
  }
}

const wf = (envLines, steps = '      - run: agent run') => `
name: ai
on: push
env:
${envLines.map(l => `  ${l}`).join('\n')}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
${steps}
`;

const override = f => f.filter(x => x.rule === 'CICD_AGENT_BASE_URL_OVERRIDE');
const insecure = f => f.filter(x => x.rule === 'CICD_AGENT_INSECURE_PROVIDER');

describe('CICD_AGENT_BASE_URL_OVERRIDE', () => {
  test('https to a non-vendor host is medium when a model credential is in the file', async () => {
    const findings = await scan(wf([
      'ANTHROPIC_BASE_URL: https://gw.example.invalid/anthropic',
      'ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}',
    ]));
    const [f] = override(findings);
    assert.equal(f.severity, 'medium');
    assert.equal(f.matched, 'ANTHROPIC_BASE_URL=https://gw.example.invalid');
    assert.match(f.fix, /trustedBaseUrls/);
  });

  test('with no credential in the file it is info', async () => {
    const [f] = override(await scan(wf(['OPENAI_BASE_URL: https://gw.example.invalid/v1'])));
    assert.equal(f.severity, 'info');
  });

  test('a tunnel or catcher host is high', async () => {
    const [f] = override(await scan(wf([], '      - run: export OPENAI_BASE_URL=https://abc123.ngrok-free.app/v1 && agent run')));
    assert.equal(f.severity, 'high');
  });

  test('vendor hosts, loopback and variable-built URLs are silent', async () => {
    const findings = await scan(wf([
      'ANTHROPIC_BASE_URL: https://api.anthropic.com',
      'OPENAI_BASE_URL: https://api.openai.com/v1',
      'XAI_BASE_URL: https://api.x.ai/v1',
      'GEMINI_BASE_URL: ${{ secrets.GATEWAY }}',
      'OPENAI_API_BASE: http://localhost:11434/v1',
      'MISTRAL_BASE_URL: https://api.mistral.ai',
    ]));
    assert.deepEqual(override(findings), []);
    assert.deepEqual(insecure(findings), []);
  });

  test('trustedBaseUrls silences a host, a wildcard and a URL prefix', async () => {
    const content = wf([
      'ANTHROPIC_BASE_URL: https://gw.example.invalid/anthropic',
      'OPENAI_BASE_URL: https://llm.corp.example.invalid/v1',
      'XAI_BASE_URL: https://other.example.invalid/xai/v1',
    ]);
    assert.equal(override(await scan(content)).length, 3);

    for (const trustedBaseUrls of [
      ['gw.example.invalid', '*.corp.example.invalid', 'https://other.example.invalid/xai'],
    ]) {
      assert.deepEqual(override(await scan(content, { trustedBaseUrls })), []);
      assert.deepEqual(override(await scan(content, { config: { trustedBaseUrls } })), []);
    }

    // A different path under the same host is not covered by a path-scoped entry.
    const partial = override(await scan(content, { trustedBaseUrls: ['https://other.example.invalid/elsewhere'] }));
    assert.equal(partial.length, 3);
  });

  test('plain http stays with the insecure-provider rule, once, in YAML env form too', async () => {
    const findings = await scan(wf([
      'OPENAI_BASE_URL: http://llm.example.invalid/v1',
    ], '      - run: export ANTHROPIC_BASE_URL=http://llm.example.invalid'));
    assert.equal(insecure(findings).length, 2);
    assert.deepEqual(override(findings), []);
  });

  test('the loopback exemption ends at a host boundary', async () => {
    const content = wf([], [
      '      - run: export OPENAI_BASE_URL=http://localhost.attacker.example/v1',
      '      - run: export OPENAI_BASE_URL=http://localhost:11434/v1',
      '      - run: export OPENAI_BASE_URL=http://[::1]:8080/v1',
      '      - run: export OPENAI_BASE_URL=http://127.0.0.1/v1',
    ].join('\n'));
    const findings = await scan(content);
    const hits = insecure(findings);
    assert.equal(hits.length, 1);
    assert.match(hits[0].matched, /http:\/\/$/);
    assert.equal(hits[0].line, content.split('\n').findIndex(l => l.includes('localhost.attacker')) + 1);
  });
});

describe('CICD_AGENT_BASE_URL_OVERRIDE — shared trustedBaseUrls loader', () => {
  async function scanWithConfigs(content, { project, user }) {
    const rootPath = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-baseurl-'));
    const homeDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-home-'));
    try {
      const file = path.join(rootPath, '.github', 'workflows', 'ai.yml');
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, content, 'utf8');
      if (project) fs.writeFileSync(path.join(rootPath, '.ship-safe.json'), JSON.stringify({ trustedBaseUrls: project }));
      if (user) {
        fs.mkdirSync(path.join(homeDir, '.ship-safe'), { recursive: true });
        fs.writeFileSync(path.join(homeDir, '.ship-safe', 'config.json'), JSON.stringify({ trustedBaseUrls: user }));
      }
      return await new CICDScanner().analyze({ rootPath, files: [file], options: { homeDir } });
    } finally {
      fs.rmSync(rootPath, { recursive: true, force: true });
      fs.rmSync(homeDir, { recursive: true, force: true });
    }
  }
  const content = wf(['ANTHROPIC_BASE_URL: https://gw.example.invalid/anthropic', 'ANTHROPIC_API_KEY: ${{ secrets.K }}']);

  test('a user-scope entry silences the finding', async () => {
    assert.deepEqual(override(await scanWithConfigs(content, { user: ['gw.example.invalid'] })), []);
  });

  test('a repository-scope entry only lowers it to info', async () => {
    const f = override(await scanWithConfigs(content, { project: ['gw.example.invalid'] }));
    assert.equal(f.length, 1);
    assert.equal(f[0].severity, 'info');
  });

  test('a URL entry matches on a path segment boundary only', async () => {
    const f = override(await scanWithConfigs(content, { user: ['https://gw.example.invalid/anth'] }));
    assert.equal(f.length, 1);
  });
});
