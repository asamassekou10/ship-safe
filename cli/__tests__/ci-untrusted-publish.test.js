/**
 * CICD_PUBLISH_UNTRUSTED_TRIGGER
 * ==============================
 *
 * Publish jobs reachable from `pull_request_target`, `issue_comment` or
 * `workflow_run`. GitHub stopped accepting npm trusted-publishing tokens from
 * `issue_comment` on 2 Oct 2026; SlugFest (13 Oct) showed what a loosely bound
 * publisher is worth. Fixtures are inert.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { CICDScanner } from '../agents/cicd-scanner.js';

const RULE = 'CICD_PUBLISH_UNTRUSTED_TRIGGER';

async function run(content) {
  const rootPath = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-publish-'));
  try {
    const file = path.join(rootPath, '.github', 'workflows', 'release.yml');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content, 'utf8');
    const findings = await new CICDScanner().analyze({ rootPath, files: [file] });
    return findings.filter(f => f.rule === RULE);
  } finally {
    fs.rmSync(rootPath, { recursive: true, force: true });
  }
}

describe('CICD_PUBLISH_UNTRUSTED_TRIGGER', () => {
  test('issue_comment with a stored token and no commenter check is critical', async () => {
    const [f, ...rest] = await run(`
name: Release
on:
  issue_comment:
    types: [created]
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - run: npm publish
        env:
          NODE_AUTH_TOKEN: \${{ secrets.NPM_TOKEN }}
`);
    assert.equal(rest.length, 0);
    assert.equal(f.severity, 'critical');
    assert.equal(f.line, 10);
    assert.match(f.title, /issue_comment/);
  });

  test('a commenter check lowers issue_comment to medium but does not clear it', async () => {
    const [f] = await run(`
name: Release
on: [issue_comment]
jobs:
  publish:
    if: contains(fromJSON('["OWNER","MEMBER"]'), github.event.comment.author_association)
    runs-on: ubuntu-latest
    steps:
      - run: pnpm publish --no-git-checks
`);
    assert.equal(f.severity, 'medium');
  });

  test('pull_request_target with a publish step is critical when a token is in scope', async () => {
    const [f] = await run(`
on: pull_request_target
jobs:
  p:
    runs-on: ubuntu-latest
    steps:
      - run: npm publish
        env:
          NPM_TOKEN: \${{ secrets.NPM_TOKEN }}
`);
    assert.equal(f.severity, 'critical');
    assert.match(f.title, /pull_request_target/);
  });

  test('workflow_run: medium by default, high with an unverified artifact, low when restricted to pushes', async () => {
    const base = guard => `
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  publish:
    ${guard}
    runs-on: ubuntu-latest
    steps:
      - run: npm publish --provenance
`;
    assert.equal((await run(base("if: github.event.workflow_run.conclusion == 'success'")))[0].severity, 'medium');
    assert.equal((await run(base("if: github.event.workflow_run.event == 'push'")))[0].severity, 'low');

    const [artifact] = await run(`
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
        with:
          run-id: \${{ github.event.workflow_run.id }}
      - run: npm publish ./pkg.tgz
`);
    assert.equal(artifact.severity, 'high');
  });

  test('a release or tag-push publish is not reported', async () => {
    assert.deepEqual(await run(`
on:
  release:
    types: [published]
  push:
    tags: ['v*']
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - run: npm publish --provenance
`), []);
  });

  test('a risky trigger with no publish step is not reported, nor is prose that mentions one', async () => {
    assert.deepEqual(await run(`
on:
  issue_comment:
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - name: npm publish docs
        run: echo "run npm publish later"
      - run: npm publish --dry-run
`), []);
  });

  test('a publish job pinned by `if:` to a safe event is not reported', async () => {
    assert.deepEqual(await run(`
on:
  push:
    tags: ['v*']
  issue_comment:
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
  publish:
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    steps:
      - run: npm publish --provenance
`), []);
  });

  test('publish actions and the changesets publish input are recognised', async () => {
    const findings = await run(`
on: issue_comment
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
  b:
    runs-on: ubuntu-latest
    steps:
      - uses: changesets/action@v1
        with:
          publish: pnpm release
  c:
    runs-on: ubuntu-latest
    steps:
      - uses: changesets/action@v1
        with:
          version: pnpm version
`);
    assert.equal(findings.length, 2);
  });
});
