/**
 * Real apps: is a critical finding worth someone's time?
 * ======================================================
 *
 * Runs `ship-safe audit` on popular apps at pinned commits and compares every
 * critical with a label a person wrote after reading the code:
 *
 *   real    a weakness someone outside can use
 *   look    not proven, but a careful reviewer would want to see it
 *   false   wrong, or nothing to act on
 *
 * A critical with no label fails the run, so a rule change cannot add noise
 * without someone reading it. A finding labelled `real` that is no longer
 * reported fails it too, so quiet cannot be bought by missing things.
 *
 *   node benchmarks/real-apps/run.mjs --clone            fetch the pinned apps
 *   node benchmarks/real-apps/run.mjs                    compare with labels
 *   node benchmarks/real-apps/run.mjs --role vulnerable  one group only
 *   node benchmarks/real-apps/run.mjs --write            also save results.json
 *   --source <dir>   checkouts live elsewhere, one folder per id
 *   --reports <dir>  also keep the full report of each app
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { execFile, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const cli = path.resolve(here, '..', '..', 'cli', 'bin', 'ship-safe.js');
const readJson = (name) => JSON.parse(fs.readFileSync(path.join(here, name), 'utf8'));
const option = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : null; };

const corpus = readJson('corpus.json');
const labels = readJson('labels.json').labels;
const source = path.resolve(option('--source') || path.join(here, 'source'));
const apps = corpus.apps.filter((a) => !option('--role') || a.role === option('--role'));

if (process.argv.includes('--clone')) {
  for (const app of apps) {
    const dest = path.join(source, app.id);
    if (fs.existsSync(dest)) continue;
    process.stderr.write(`cloning ${app.repo}\n`);
    fs.mkdirSync(dest, { recursive: true });
    const git = (...args) => execFileSync('git', args, { cwd: dest, stdio: ['ignore', 'ignore', 'inherit'] });
    git('init', '-q');
    git('fetch', '-q', '--depth', '1', `https://github.com/${app.repo}.git`, app.commit);
    git('checkout', '-q', 'FETCH_HEAD');
  }
}

function audit(app) {
  const dir = path.join(source, app.id);
  if (!fs.existsSync(dir)) throw new Error(`${app.id} is not in ${source}. Run with --clone first.`);
  const at = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8' }).trim();
  if (at !== app.commit) throw new Error(`${app.id} is at ${at}, not the pinned ${app.commit}.`);
  return new Promise((resolve, reject) => {
    // Dependency advisories change by the day, so they are left out here.
    execFile(process.execPath, [cli, 'audit', dir, '--json', '--no-ai', '--no-deps', '--no-cache'], { maxBuffer: 1 << 28 }, (error, stdout) => {
      try { resolve(JSON.parse(stdout.slice(stdout.indexOf('{')))); } catch { reject(new Error(`${app.id}: no report (${error?.message})`)); }
    });
  });
}

const results = [];
const queue = [...apps];
await Promise.all(Array.from({ length: 4 }, async () => {
  for (let app = queue.shift(); app; app = queue.shift()) {
    const report = await audit(app);
    if (option('--reports')) {
      fs.mkdirSync(option('--reports'), { recursive: true });
      fs.writeFileSync(path.join(option('--reports'), `${app.id}.json`), JSON.stringify(report));
    }
    const at = (severity) => report.findings.filter((f) => f.severity === severity).map((f) => {
      const key = `${f.rule || f.title}|${path.relative(path.join(source, app.id), path.resolve(source, app.id, f.file)).replaceAll('\\', '/')}:${f.line}`;
      return { key, label: labels[app.id]?.[key]?.label || 'unlabelled' };
    });
    // Labelled as a critical once, and high now: its rule may not be critical any more.
    const labelledHigh = at('high').filter((c) => c.label !== 'unlabelled');
    results.push({ id: app.id, role: app.role, findings: report.findings.length, high: report.findings.filter((f) => f.severity === 'high').length, criticals: at('critical'), labelledHigh });
  }
}));
results.sort((a, b) => apps.findIndex((x) => x.id === a.id) - apps.findIndex((x) => x.id === b.id));

const count = (list, label) => list.filter((c) => c.label === label).length;
let failed = false;
for (const role of [...new Set(apps.map((a) => a.role))]) {
  const group = results.filter((r) => r.role === role);
  console.log(`\n${role}`);
  for (const r of group) {
    console.log(`  ${r.id.padEnd(15)} ${String(r.findings).padStart(5)} findings, ${r.criticals.length} critical: ${count(r.criticals, 'real')} real, ${count(r.criticals, 'look')} worth a look, ${count(r.criticals, 'false')} false`);
    for (const c of r.criticals.filter((x) => x.label === 'unlabelled')) { console.log(`    no label: ${c.key}`); failed = true; }
    const found = new Set([...r.criticals, ...r.labelledHigh].map((c) => c.key));
    if (r.labelledHigh.length) console.log(`    high now: ${count(r.labelledHigh, 'real')} real, ${count(r.labelledHigh, 'look')} worth a look, ${count(r.labelledHigh, 'false')} false`);
    for (const [key, { label }] of Object.entries(labels[r.id] ?? {})) {
      if (label === 'real' && !found.has(key)) { console.log(`    no longer reported: ${key}`); failed = true; }
    }
  }
  const all = group.flatMap((r) => r.criticals);
  const useful = count(all, 'real') + count(all, 'look');
  console.log(`  total: ${useful} of ${all.length} criticals useful, ${group.reduce((n, r) => n + r.high, 0)} high`);
}
if (process.argv.includes('--write')) fs.writeFileSync(path.join(here, 'results.json'), `${JSON.stringify({ version: '1.0', apps: results }, null, 2)}\n`);
process.exitCode = failed ? 1 : 0;
