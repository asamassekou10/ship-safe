/**
 * Runs the Hermes checks on Hermes itself, at a pinned commit.
 *
 * Rules written from memory of an API can pass their own fixtures and still
 * match nothing real. This fails when Ship Safe stops reading Hermes's skills,
 * plugins or adapters, when a name a rule depends on is gone, or when a
 * finding appears that nobody has reviewed.
 *
 *   node benchmarks/hermes-source/run.mjs [--source <checkout>]
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { HermesSecurityAgent } from '../../cli/agents/hermes-security-agent.js';
import { WorkspaceTrustAgent } from '../../cli/agents/workspace-trust-agent.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const expected = JSON.parse(fs.readFileSync(path.join(here, 'expected.json'), 'utf8'));
const at = process.argv.indexOf('--source');
const root = path.resolve(at > 0 ? process.argv[at + 1] : path.join(here, 'source'));
const git = (...args) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', ...args], { cwd: root, encoding: 'utf8', maxBuffer: 1 << 28 });

if (!fs.existsSync(path.join(root, '.git'))) {
  fs.mkdirSync(root, { recursive: true });
  git('init', '-q');
  git('fetch', '-q', '--depth', '1', `https://github.com/${expected.repo}.git`, expected.commit);
  git('checkout', '-q', 'FETCH_HEAD');
}

const problems = [];
const head = git('rev-parse', 'HEAD').trim();
if (head !== expected.commit) problems.push(`checkout is ${head}, expected ${expected.commit}`);

const files = git('ls-files').trim().split('\n');
const agent = new HermesSecurityAgent();
const absolute = files.map((f) => path.join(root, f));
const read = new Set(agent._findHermesFiles(absolute).map((f) => path.relative(root, f).replace(/\\/g, '/')));

for (const [name, pattern] of Object.entries(expected.mustRead)) {
  const all = files.filter((f) => new RegExp(pattern).test(f));
  const missed = all.filter((f) => !read.has(f));
  console.log(`${name}: read ${all.length - missed.length} of ${all.length}`);
  if (all.length === 0) problems.push(`${name}: the pattern matches nothing`);
  if (missed.length > 0) problems.push(`${name}: not read: ${missed.slice(0, 5).join(', ')}`);
}

const source = absolute.filter((f, i) => /\.(?:py|ya?ml)$/.test(f) && !files[i].startsWith('tests/') && fs.statSync(f).isFile())
  .map((f) => fs.readFileSync(f, 'utf8')).join('\n');
for (const name of expected.names) if (!source.includes(name)) problems.push(`${name} is not in Hermes any more`);

const context = { rootPath: root, files: absolute, recon: {}, options: {} };
const findings = [
  ...await agent.analyze(context),
  ...(await new WorkspaceTrustAgent().analyze({ ...context, files: [], options: { standalone: true } }))
    .filter((f) => ['critical', 'high', 'medium'].includes(f.severity)),
].map((f) => `${f.rule} ${path.relative(root, f.file).replace(/\\/g, '/')}`);
const reviewed = new Set(expected.reviewedFindings.map((f) => `${f.rule} ${f.file}`));
console.log(`findings: ${findings.length}, reviewed: ${findings.filter((f) => reviewed.has(f)).length}`);
for (const f of findings) if (!reviewed.has(f)) problems.push(`not reviewed: ${f}`);

for (const p of problems) console.error(`FAIL ${p}`);
process.exitCode = problems.length > 0 ? 1 : 0;
