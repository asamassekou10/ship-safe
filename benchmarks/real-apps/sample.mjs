/**
 * The high findings to read by hand: 40 of them, picked by a hash of each
 * finding, so nobody chooses and anyone gets the same ones.
 *
 *   npm run benchmark:real-apps -- --reports /tmp/reports
 *   node benchmarks/real-apps/sample.mjs /tmp/reports
 */
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const { apps } = JSON.parse(fs.readFileSync(path.join(here, 'corpus.json'), 'utf8'));
const labelled = JSON.parse(fs.readFileSync(path.join(here, 'high-sample.json'), 'utf8')).sample;
const hash = (text) => createHash('sha256').update(text).digest('hex');

const all = apps.filter((a) => a.role !== 'vulnerable').flatMap((app) => {
  const { findings } = JSON.parse(fs.readFileSync(path.join(process.argv[2], `${app.id}.json`), 'utf8'));
  return findings.filter((f) => f.severity === 'high').map((f) => ({ app: app.id, rule: f.rule || f.title, at: `${f.file}:${f.line}` }));
});
const sample = all.map((f) => ({ ...f, order: hash(`${f.app}|${f.rule}|${f.at}`) }))
  .sort((a, b) => (a.order < b.order ? -1 : 1)).slice(0, 40);
console.log(`${all.length} high findings, 40 picked`);
for (const f of sample) {
  const known = labelled.find((x) => x.app === f.app && x.rule === f.rule && x.at === f.at);
  console.log(`${known?.label ?? 'NEW'}\t${f.app}\t${f.rule}\t${f.at}`);
}
