/**
 * The README states numbers. They have to be the numbers in the repository.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');
const readme = read('README.md');

describe('README claims', () => {
  it('names the Action version that ships with it', () => {
    const { version } = JSON.parse(read('package.json'));
    assert.deepEqual([...readme.matchAll(/ship-safe@v([\d.]+)/g)].map((m) => m[1]), [version]);
  });

  it('gives the same real-app counts as the benchmark', () => {
    const { apps } = JSON.parse(read('benchmarks/real-apps/results.json'));
    for (const [group, label] of [[apps.filter((a) => a.role !== 'vulnerable'), 'maintained apps'], [apps.filter((a) => a.role === 'vulnerable'), 'apps built to be vulnerable']]) {
      const all = group.flatMap((a) => a.criticals);
      const count = (name) => all.filter((c) => c.label === name).length;
      const row = `| ${group.length} ${label} | ${all.length} | ${count('real')} | ${count('look')} | ${count('false')} |`;
      assert.ok(readme.includes(row), `README should say: ${row}`);
      assert.ok(read('benchmarks/real-apps/README.md').includes(row), `benchmark README should say: ${row}`);
    }
  });

  it('gives the same library counts as the false-positive benchmark', () => {
    const { clean } = JSON.parse(read('benchmarks/false-positives/results/latest.json'));
    for (const p of clean.filter((c) => c.id !== 'hermes-agent')) {
      assert.ok(readme.includes(`| [${p.id}](https://github.com/${p.repo}) | ${p.findings} | ${p.critical} | ${p.grade} |`), p.id);
    }
  });

  it('links only to files that exist', () => {
    for (const file of ['README.md', 'docs/agents.md', 'docs/llm-providers.md', 'benchmarks/real-apps/README.md', 'CHANGELOG.md']) {
      for (const [, target] of read(file).matchAll(/\]\((?!https?:|#|mailto:)([^)#\s]+)/g)) {
        assert.ok(fs.existsSync(path.join(root, path.dirname(file), target)), `${file} links to ${target}`);
      }
    }
  });
});
