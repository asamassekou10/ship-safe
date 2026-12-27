#!/usr/bin/env node
/**
 * Compare the pinned MCP server advisories with what upstream has published.
 *
 * `cli/data/agent-advisories.json` lists the known-vulnerable versions of the
 * reference MCP servers. A version missing from it is reported as outside every
 * advisory, so a table that falls behind goes quiet instead of failing. In the
 * three weeks after 11.1.0, upstream published 36 advisories it did not have.
 *
 * Without flags this only reports. `--add` appends the missing rows to the
 * local table for a person to review and commit; the scheduled workflow never
 * passes it. Rows that differ from upstream are reported and never rewritten.
 *
 * Usage:
 *   node scripts/mcp-advisory-drift.mjs          # markdown report
 *   node scripts/mcp-advisory-drift.mjs --json   # machine-readable
 *   node scripts/mcp-advisory-drift.mjs --add    # add missing rows locally
 *
 * Exit codes: 0 table is current, 1 drift found, 2 error.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TABLE = path.resolve(HERE, '../cli/data/agent-advisories.json');
const REPO = 'modelcontextprotocol/servers';
const API = `https://api.github.com/repos/${REPO}/security-advisories?state=published&per_page=100`;

const GHSA = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/;
const VERSION = '\\d+(?:\\.\\d+){1,3}';
const SEVERITIES = ['low', 'medium', 'high', 'critical'];
const ECOSYSTEMS = { npm: 'npm', pip: 'pypi' };
const OPERATORS = { '<': 'lt', '<=': 'lte', '>': 'gt', '>=': 'gte' };

export function readTable(file = TABLE) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

/**
 * Turn an advisory's range text into the table's structured form, or null when
 * any part of it is not understood. A range is never guessed at: a wrong one
 * either hides a vulnerable version or accuses a patched one.
 */
export function parseRange(text) {
  const range = {};
  for (const part of String(text ?? '').split(',')) {
    const match = part.trim().match(new RegExp(`^(<=|>=|<|>|=)?\\s*(${VERSION})$`));
    if (!match) return null;
    const [, operator, version] = match;
    if (!operator || operator === '=') {
      if (String(text).includes(',')) return null;
      return { exact: [version] };
    }
    const key = OPERATORS[operator];
    if (key in range) return null;
    range[key] = version;
  }
  return range;
}

/** Upstream text is untrusted: one line, no control or bidi characters. */
function cleanText(text) {
  return String(text ?? '')
    .replace(/[\p{Cc}\p{Cf}\u2028\u2029]+/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 300);
}

/**
 * Convert upstream advisories to table rows, one per advisory and package.
 * Anything that cannot be converted lands in `problems`, never dropped.
 */
export function toRows(advisories, recordedAt) {
  const rows = [];
  const problems = [];

  for (const advisory of advisories) {
    const ghsa = String(advisory.ghsa_id ?? '');
    if (!GHSA.test(ghsa)) {
      problems.push({ ghsa: null, reason: 'advisory with an unreadable GHSA ID' });
      continue;
    }
    if (advisory.withdrawn_at) continue;
    if (!SEVERITIES.includes(advisory.severity)) {
      problems.push({ ghsa, reason: 'unknown severity' });
      continue;
    }

    const byPackage = new Map();
    for (const vulnerability of advisory.vulnerabilities ?? []) {
      const name = String(vulnerability.package?.name ?? '');
      const ecosystem = ECOSYSTEMS[vulnerability.package?.ecosystem];
      if (!ecosystem || !/^[@A-Za-z0-9][\w./-]*$/.test(name)) {
        problems.push({ ghsa, reason: 'unsupported package or ecosystem' });
        continue;
      }
      if (!byPackage.has(name)) byPackage.set(name, { ecosystem, items: [] });
      byPackage.get(name).items.push(vulnerability);
    }
    if (!advisory.vulnerabilities?.length) problems.push({ ghsa, reason: 'no affected package listed' });

    for (const [name, { ecosystem, items }] of byPackage) {
      const affected = items.map((item) => parseRange(item.vulnerable_version_range));
      const patches = [...new Set(items.map((item) => item.patched_versions).filter(Boolean))];
      if (affected.includes(null)) {
        problems.push({ ghsa, package: name, reason: `unreadable version range for ${name}` });
        continue;
      }
      if (patches.length !== 1 || !new RegExp(`^${VERSION}$`).test(patches[0])) {
        problems.push({ ghsa, package: name, reason: `no single patched version for ${name}` });
        continue;
      }
      rows.push({
        id: `${name.split('/').pop()}-${ghsa}`,
        package: name,
        ecosystem,
        ghsa,
        cve: /^CVE-\d{4}-\d{4,}$/.test(advisory.cve_id ?? '') ? advisory.cve_id : null,
        severity: advisory.severity,
        summary: cleanText(advisory.summary),
        affected,
        patchedIn: patches[0],
        source: `https://github.com/${REPO}/security/advisories/${ghsa}`,
        publishedAt: String(advisory.published_at ?? '').slice(0, 10),
        recordedAt,
      });
    }
  }
  return { rows, problems };
}

/** Order-independent form of a row's ranges, so formatting is not drift. */
function rangeKey(affected) {
  return affected
    .map((range) => Object.keys(range).sort().map((key) => `${key}:${[].concat(range[key]).join('|')}`).join(','))
    .sort()
    .join(';');
}

export function compareTable(table, advisories, recordedAt) {
  const { rows, problems } = toRows(advisories, recordedAt);
  const keyOf = (row) => `${row.package} ${row.ghsa}`;
  const pinned = new Map((table.mcpServerAdvisories ?? []).map((row) => [keyOf(row), row]));
  const tracked = new Set((table.mcpServerPackages ?? []).map((pkg) => pkg.package));

  const missing = rows.filter((row) => !pinned.has(keyOf(row)));
  const changed = [];
  for (const row of rows) {
    const ours = pinned.get(keyOf(row));
    if (!ours) continue;
    const fields = ['severity', 'patchedIn', 'cve'].filter((field) => (ours[field] ?? null) !== row[field]);
    if (rangeKey(ours.affected) !== rangeKey(row.affected)) fields.push('affected');
    if (fields.length > 0) changed.push({ ghsa: row.ghsa, package: row.package, fields });
  }

  // Rows we cite from this repository that upstream no longer publishes. Rows
  // sourced from the global advisory database are not in this feed.
  const live = new Set(advisories.filter((a) => !a.withdrawn_at).map((a) => a.ghsa_id));
  const withdrawn = [...pinned.values()]
    .filter((row) => row.source.includes(`/${REPO}/`) && !live.has(row.ghsa))
    .map((row) => ({ ghsa: row.ghsa, package: row.package }));

  return {
    missing,
    changed,
    withdrawn,
    // A person has already transcribed these; repeating them weekly is noise.
    problems: problems.filter((item) => !pinned.has(keyOf(item))),
    untracked: [...new Set(rows.map((row) => row.package).filter((name) => !tracked.has(name)))].sort(),
  };
}

export function hasDrift(result) {
  return ['missing', 'changed', 'withdrawn', 'problems', 'untracked'].some((key) => result[key].length > 0);
}

/** Every published advisory, following GitHub's pagination links. */
export async function fetchAdvisories({ token = process.env.GITHUB_TOKEN, fetchImpl = fetch } = {}) {
  const advisories = [];
  let url = API;
  let auth = token;

  for (let page = 0; url; page++) {
    if (page === 50) throw new Error('GitHub API returned more than 50 pages');
    const headers = {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'ship-safe-advisory-drift',
    };
    if (auth) headers.Authorization = `Bearer ${auth}`;
    const response = await fetchImpl(url, { headers });
    // The list is public, but a token scoped to another repository can be
    // refused where no token at all would be accepted.
    if (auth && [401, 403, 404].includes(response.status)) {
      auth = null;
      page--;
      continue;
    }
    if (!response.ok) throw new Error(`GitHub API ${response.status} for ${REPO} advisories`);
    advisories.push(...await response.json());

    const next = (response.headers.get('link') ?? '').match(/<([^>]+)>;\s*rel="next"/)?.[1] ?? null;
    if (next && new URL(next).origin !== 'https://api.github.com') throw new Error('Unexpected pagination link');
    url = next;
  }

  // An empty answer would otherwise read as every row having been withdrawn.
  if (advisories.length === 0) throw new Error(`GitHub API returned no advisories for ${REPO}`);
  return advisories;
}

export function renderReport(table, result) {
  const lines = ['## MCP server advisory drift', '', `Table recorded: **${table.recordedAt}**`, ''];
  if (!hasDrift(result)) {
    lines.push('Every published advisory is in the table. Nothing to review.');
    return lines.join('\n');
  }

  const link = (ghsa) => `[${ghsa}](https://github.com/${REPO}/security/advisories/${ghsa})`;
  if (result.missing.length > 0) {
    const order = [...result.missing].sort((a, b) => SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity));
    lines.push(`### ${result.missing.length} published but not in the table`, '');
    lines.push('Versions these cover currently get no known-vulnerability finding from them.', '');
    lines.push('| severity | advisory | package | fixed in | summary |', '| --- | --- | --- | --- | --- |');
    for (const row of order.slice(0, 100)) {
      // A code span, so upstream text cannot mention people or add links.
      const summary = row.summary.replace(/`/g, "'").replace(/\|/g, '/');
      lines.push(`| ${row.severity} | ${link(row.ghsa)} | \`${row.package}\` | ${row.patchedIn} | \`${summary}\` |`);
    }
    if (order.length > 100) lines.push('', `...and ${order.length - 100} more.`);
    lines.push('');
  }
  if (result.changed.length > 0) {
    lines.push('### Changed upstream since they were recorded', '');
    for (const row of result.changed) lines.push(`- ${link(row.ghsa)} \`${row.package}\`: ${row.fields.join(', ')}`);
    lines.push('');
  }
  if (result.withdrawn.length > 0) {
    lines.push('### In the table but no longer published', '');
    for (const row of result.withdrawn) lines.push(`- ${link(row.ghsa)} \`${row.package}\``);
    lines.push('');
  }
  if (result.untracked.length > 0) {
    lines.push('### Packages with no version scheme', '');
    for (const name of result.untracked) lines.push(`- \`${name}\``);
    lines.push('');
  }
  if (result.problems.length > 0) {
    lines.push('### Could not be read automatically', '');
    for (const item of result.problems) lines.push(`- ${item.ghsa ? link(item.ghsa) : 'unknown'}: ${item.reason}`);
    lines.push('');
  }
  lines.push(
    'Nothing has been updated. Run `node scripts/mcp-advisory-drift.mjs --add` locally, ' +
      'review the rows against their advisories, and open a pull request.',
  );
  return lines.join('\n');
}

function formatRow(row) {
  const fields = Object.entries(row).filter(([key]) => key !== 'ecosystem');
  const body = fields.map(([key, value]) => {
    const text = key === 'affected'
      ? `[${value.map((range) => `{ ${Object.entries(range).map(([op, v]) => `"${op}": ${JSON.stringify(v)}`).join(', ')} }`).join(', ')}]`
      : JSON.stringify(value);
    return `      ${JSON.stringify(key)}: ${text}`;
  });
  return `    {\n${body.join(',\n')}\n    }`;
}

/**
 * Append rows to the table text without reformatting what is already there, so
 * the diff a reviewer reads contains the new rows and nothing else.
 */
export function addRows(text, rows, recordedAt) {
  const tracked = new Set(JSON.parse(text).mcpServerPackages.map((pkg) => pkg.package));
  const addable = rows.filter((row) => tracked.has(row.package));
  if (addable.length === 0) return text;

  const end = text.lastIndexOf('\n  ]');
  if (end === -1) throw new Error('Could not find the end of mcpServerAdvisories');
  const updated = `${text.slice(0, end)},\n${addable.map(formatRow).join(',\n')}${text.slice(end)}`
    .replace(/"tableVersion": "[^"]*"/, () => `"tableVersion": "${recordedAt.replaceAll('-', '.')}"`)
    .replace(/"recordedAt": "[^"]*"/, () => `"recordedAt": "${recordedAt}"`);

  const before = JSON.parse(text).mcpServerAdvisories.length;
  if (JSON.parse(updated).mcpServerAdvisories.length !== before + addable.length) {
    throw new Error('Rows did not land in mcpServerAdvisories');
  }
  return updated;
}

const invokedDirectly =
  Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;

if (invokedDirectly) {
  try {
    const today = new Date().toISOString().slice(0, 10);
    const advisories = await fetchAdvisories();
    let table = readTable();
    let result = compareTable(table, advisories, today);
    if (process.argv.includes('--add')) {
      fs.writeFileSync(TABLE, addRows(fs.readFileSync(TABLE, 'utf8'), result.missing, today));
      table = readTable();
      result = compareTable(table, advisories, today);
    }
    process.stdout.write(`${process.argv.includes('--json') ? JSON.stringify(result, null, 2) : renderReport(table, result)}\n`);
    process.exitCode = hasDrift(result) ? 1 : 0;
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 2;
  }
}
