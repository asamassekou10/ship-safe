/**
 * Deps Command
 * ============
 *
 * Audit project dependencies for known CVEs using the package manager's
 * built-in audit tool (npm, yarn, pnpm, pip-audit, bundler-audit).
 *
 * USAGE:
 *   npx ship-safe deps [path]    Audit dependencies in the project
 *   npx ship-safe deps . --fix   Also run the package manager fix command
 *
 * SUPPORTED PACKAGE MANAGERS:
 *   npm     →  npm audit --json
 *   yarn    →  yarn audit --json (NDJSON format)
 *   pnpm    →  pnpm audit --json
 *   pip     →  pip-audit --format json  (requires: pip install pip-audit)
 *   bundler →  bundle-audit check       (requires: gem install bundler-audit)
 *
 * EXIT CODES:
 *   0 - No vulnerabilities found (or tool not available)
 *   1 - Vulnerabilities found
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import { execFileSync, execSync } from 'child_process';
import chalk from 'chalk';
import ora from 'ora';
import * as output from '../utils/output.js';
import { projectFiles } from '../utils/left-out.js';
import { SKIP_DIRS, isExampleFile, isTestFile } from '../utils/patterns.js';
import { fetchSafeUrl } from '../utils/remote-fetch.js';

// =============================================================================
// MAIN COMMAND
// =============================================================================

export async function depsCommand(targetPath = '.', options = {}) {
  const absolutePath = path.resolve(targetPath);

  if (!fs.existsSync(absolutePath)) {
    output.error(`Path does not exist: ${absolutePath}`);
    process.exit(1);
  }

  console.log();
  output.header('Dependency Audit');
  console.log();

  // ── 1. Detect package manager ─────────────────────────────────────────────
  const pm = detectPackageManager(absolutePath);

  if (!pm) {
    console.log(chalk.gray('  No supported package manifest found.'));
    console.log(chalk.gray('  Supported: package.json (npm/yarn/pnpm), requirements.txt (pip), Gemfile (bundler)'));
    console.log();
    return;
  }

  console.log(chalk.gray(`  Package manager: ${chalk.white(pm.name)}   Manifest: ${chalk.white(pm.manifest)}`));
  console.log();

  // ── 2. Run audit ──────────────────────────────────────────────────────────
  const spinner = ora({ text: `Running ${pm.name} audit...`, color: 'cyan' }).start();
  let vulns = [];

  try {
    vulns = runAudit(pm, absolutePath);
    spinner.stop();
  } catch (err) {
    spinner.stop();
    if (err.code === 'ENOENT' || /not found|not recognized|command not found/i.test(err.message)) {
      output.warning(`${pm.name} is not installed or not in PATH.`);
      if (pm.installHint) {
        console.log(chalk.gray(`  Install it with: `) + chalk.cyan(pm.installHint));
      }
      console.log();
      return;
    }
    output.error(`Audit failed: ${err.message}`);
    console.log(chalk.gray(`  Try running manually: `) + chalk.cyan(pm.auditCommand));
    console.log();
    process.exit(1);
  }

  // ── 3. No vulnerabilities ─────────────────────────────────────────────────
  if (vulns.length === 0) {
    output.success(`No known vulnerabilities in your ${pm.name} dependencies!`);
    console.log();
    process.exit(0);
  }

  // ── 4. Enrich with EPSS scores ──────────────────────────────────────────
  const cves = vulns.map(v => v.cve).filter(Boolean);
  if (cves.length > 0) {
    const epssSpinner = ora({ text: 'Fetching EPSS exploit probability scores...', color: 'cyan' }).start();
    try {
      const epssData = await fetchEPSS(cves);
      for (const v of vulns) {
        if (v.cve && epssData[v.cve]) {
          v.epss = epssData[v.cve].epss;
          v.percentile = epssData[v.cve].percentile;
        }
      }
      epssSpinner.succeed(chalk.gray(`EPSS scores fetched for ${Object.keys(epssData).length} CVE(s)`));
    } catch {
      epssSpinner.stop();
      // EPSS is optional — continue without it
    }
  }

  // ── 5. Display findings ───────────────────────────────────────────────────
  printDepFindings(vulns, pm);

  // ── 6. Optionally fix ─────────────────────────────────────────────────────
  if (options.fix) {
    // --fix is an explicit, active operation in the user's own project: it
    // runs the package manager in place, which installs packages and runs
    // their lifecycle scripts. The audit above never does.
    console.log();
    console.log(chalk.cyan(`  Running: ${pm.fixCommand}`));
    try {
      execSync(pm.fixCommand, { cwd: absolutePath, stdio: 'inherit' }); // ship-safe-ignore — command is a hardcoded package manager command, not user input
    } catch {
      output.warning('Fix command exited with errors — some vulnerabilities may require manual updates.');
    }
  }

  process.exit(1);
}

// =============================================================================
// PACKAGE MANAGER DETECTION
// =============================================================================

/** The first package manager here, for the `deps` command. */
function detectPackageManager(rootPath) {
  return detectPackageManagers(rootPath)[0] ?? null;
}

function detectPackageManagers(rootPath) {
  return [detectNode(rootPath), detectPython(rootPath), detectRuby(rootPath)].filter(Boolean);
}

function detectNode(rootPath) {
  // Node.js — detect specific lock file first for accuracy
  if (fs.existsSync(path.join(rootPath, 'pnpm-lock.yaml'))) {
    return {
      name: 'pnpm',
      manifest: 'package.json',
      auditCommand: 'pnpm audit --json',
      fixCommand: 'pnpm audit --fix',
      type: 'npm-v2'
    };
  }

  if (fs.existsSync(path.join(rootPath, 'yarn.lock'))) {
    return {
      name: 'yarn',
      manifest: 'package.json',
      auditCommand: 'yarn audit --json',
      fixCommand: 'yarn upgrade',
      type: 'yarn'
    };
  }

  if (fs.existsSync(path.join(rootPath, 'package.json'))) {
    return {
      name: 'npm',
      manifest: 'package.json',
      auditCommand: 'npm audit --json',
      fixCommand: 'npm audit fix',
      type: 'npm-v2'
    };
  }

  return null;
}

function detectPython(rootPath) {
  if (fs.existsSync(path.join(rootPath, 'requirements.txt'))) {
    return {
      name: 'pip-audit',
      manifest: 'requirements.txt',
      // --no-deps --disable-pip: audit the pinned requirements as written.
      // Without them pip-audit installs the requirements into a temporary
      // virtualenv to resolve them, which runs each sdist's setup.py and
      // honours --index-url lines in the file: repository code execution.
      auditCommand: 'pip-audit --format json --no-deps --disable-pip -r requirements.txt',
      auditArgs: ['--format', 'json', '--no-deps', '--disable-pip', '-r', 'requirements.txt'],
      binary: 'pip-audit',
      fixCommand: 'pip-audit --fix -r requirements.txt',
      type: 'pip',
      installHint: 'pip install pip-audit'
    };
  }

  return null;
}

function detectRuby(rootPath) {
  if (fs.existsSync(path.join(rootPath, 'Gemfile.lock'))) {
    return {
      name: 'bundler-audit',
      manifest: 'Gemfile.lock',
      auditCommand: 'bundle-audit check',
      auditArgs: ['check'],
      binary: 'bundle-audit',
      fixCommand: 'bundle update',
      type: 'bundler',
      installHint: 'gem install bundler-audit'
    };
  }

  return null;
}

// =============================================================================
// RUNNING THE AUDIT
// =============================================================================

/**
 * Files each Node package manager needs to audit from the lockfile alone.
 * Only these are copied into the isolated directory, and never through a
 * symlink.
 */
const ISOLATED_AUDIT_FILES = {
  npm: ['package.json', 'package-lock.json', 'npm-shrinkwrap.json'],
  yarn: ['package.json', 'yarn.lock'],
  pnpm: ['package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml'],
};

const MAX_AUDIT_INPUT_BYTES = 50 * 1024 * 1024;

/**
 * package.json fields that make a package manager run or fetch code before it
 * gets to the audit: lifecycle scripts, and the packageManager/devEngines pins
 * that Corepack and pnpm act on by downloading the named version.
 */
const UNSAFE_MANIFEST_FIELDS = ['scripts', 'packageManager', 'devEngines', 'pnpm', 'config'];

function sanitizeManifest(buffer) {
  try {
    const manifest = JSON.parse(buffer.toString('utf8'));
    if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return buffer;
    for (const field of UNSAFE_MANIFEST_FIELDS) delete manifest[field];
    return Buffer.from(JSON.stringify(manifest, null, 2));
  } catch {
    return buffer;
  }
}

/**
 * Copy the manifest and lockfile into a fresh temp directory.
 *
 * Running a package manager in the scanned folder hands that folder control of
 * the package manager. Yarn 1 runs the file named by `yarn-path` in .yarnrc,
 * Yarn 2+ runs `yarnPath` from .yarnrc.yml, Corepack and pnpm download and run
 * the version pinned in package.json, and a project .npmrc can redirect the
 * registry and interpolate environment variables (tokens) into the auth header
 * it sends there. None of those files are copied, so none of them apply.
 */
export function prepareIsolatedAuditDir(pmName, rootPath) {
  const names = ISOLATED_AUDIT_FILES[pmName];
  if (!names) return null;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ship-safe-deps-'));
  for (const name of names) {
    const src = path.join(rootPath, name);
    let st;
    try { st = fs.lstatSync(src); } catch { continue; }
    if (!st.isFile() || st.size > MAX_AUDIT_INPUT_BYTES) continue;
    let data = fs.readFileSync(src);
    if (name === 'package.json') data = sanitizeManifest(data);
    fs.writeFileSync(path.join(dir, name), data, { mode: 0o600 });
  }
  return dir;
}

/**
 * PATH with every entry that could resolve inside the scanned folder removed:
 * empty entries (POSIX reads them as the current directory), relative entries,
 * and absolute entries under the root.
 */
export function trustedPathEnv(rootPath, env = process.env) {
  const exclude = path.resolve(rootPath);
  const kept = String(env.PATH ?? env.Path ?? '').split(path.delimiter).filter((dir) => {
    if (!dir || !path.isAbsolute(dir)) return false;
    const resolved = path.resolve(dir);
    return resolved !== exclude && !resolved.startsWith(`${exclude}${path.sep}`);
  });
  return kept.join(path.delimiter);
}

/** Environment for a package-manager audit of `rootPath`. */
export function auditEnv(rootPath, env = process.env) {
  const next = { ...env, PATH: trustedPathEnv(rootPath, env) };
  if (process.platform === 'win32' && env.Path !== undefined) next.Path = next.PATH;
  next.npm_config_ignore_scripts = 'true';
  next.npm_config_update_notifier = 'false';
  next.npm_config_audit = 'true';
  next.COREPACK_ENABLE_AUTO_PIN = '0';
  next.COREPACK_ENABLE_DOWNLOAD_PROMPT = '0';
  return next;
}

/**
 * Run the package manager audit and return normalized vulnerability list.
 * Catches exit code 1 (vulnerabilities found) which is NOT a real error.
 *
 * Node package managers run against an isolated copy of the manifest and
 * lockfile; pip-audit and bundle-audit read their lockfile in place without
 * installing anything. In every case PATH is filtered so the scanned folder
 * cannot supply the binary.
 */
function runAudit(pm, rootPath) {
  const isolated = pm.type === 'npm-v2' || pm.type === 'yarn'
    ? prepareIsolatedAuditDir(pm.name, rootPath)
    : null;
  const cwd = isolated || rootPath;
  const env = auditEnv(rootPath);

  let stdout;
  try {
    // No shell on POSIX. Windows needs one to run npm.cmd and friends; the
    // command there is a fixed string with nothing interpolated.
    stdout = pm.binary && process.platform !== 'win32'
      ? execFileSync(pm.binary, pm.auditArgs, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024, timeout: 120_000 }).toString()
      : execSync(pm.auditCommand, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024, timeout: 120_000 }).toString(); // ship-safe-ignore — command is a hardcoded package manager audit command, not user input
  } catch (err) {
    // npm/yarn/pnpm exit with code 1 when vulns found — that's expected
    if (err.stdout?.length) {
      stdout = err.stdout.toString();
    } else {
      throw err;
    }
  } finally {
    if (isolated) {
      try { fs.rmSync(isolated, { recursive: true, force: true }); } catch { /* temp cleanup is best effort */ }
    }
  }

  switch (pm.type) {
    case 'npm-v2': return parseNpmAudit(stdout);
    case 'yarn':   return parseYarnAudit(stdout);
    case 'pip':    return parsePipAudit(stdout);
    case 'bundler': return parseBundlerAudit(stdout);
    default: return [];
  }
}

// =============================================================================
// AUDIT PARSERS
// =============================================================================

/**
 * Parse npm audit v7+ JSON (auditReportVersion: 2).
 * Also works for pnpm which uses the same format.
 */
function parseNpmAudit(jsonStr) {
  let data;
  try {
    data = JSON.parse(jsonStr);
  } catch {
    throw new Error('the answer was not JSON');
  }
  // No lockfile, or no network. That is not the same as no problems.
  if (data.error || (!data.vulnerabilities && !data.advisories)) throw new Error(`${data.error?.code ?? ''} ${data.error?.summary ?? 'no answer'}`);

  const vulns = [];

  if (data.auditReportVersion === 2) {
    // npm v7+ format
    for (const [name, vuln] of Object.entries(data.vulnerabilities || {})) {
      // Find the advisory details (via array may contain objects or strings)
      const advisory = Array.isArray(vuln.via)
        ? vuln.via.find(v => typeof v === 'object')
        : null;

      vulns.push({
        name,
        range: vuln.range || 'unknown',
        severity: vuln.severity || 'unknown',
        title: advisory?.title || name,
        cve: advisory?.cves?.[0] || null,
        url: advisory?.url || null,
        fix: vuln.fixAvailable
          ? (typeof vuln.fixAvailable === 'object'
            ? `npm install ${vuln.fixAvailable.name}@${vuln.fixAvailable.version}`
            : 'npm audit fix')
          : null,
        isDirect: vuln.isDirect ?? false
      });
    }
  } else {
    // npm v6 format (legacy)
    for (const [, adv] of Object.entries(data.advisories || {})) {
      vulns.push({
        name: adv.module_name,
        range: adv.vulnerable_versions,
        severity: adv.severity,
        title: adv.title,
        cve: adv.cves?.[0] || null,
        url: adv.url || null,
        fix: adv.patched_versions !== '<0.0.0'
          ? `npm install ${adv.module_name}@"${adv.patched_versions}"`
          : null,
        isDirect: true
      });
    }
  }

  // Deduplicate by package name (transitive deps appear multiple times)
  const seen = new Set();
  return vulns.filter(v => {
    const key = `${dependencyName(v)}:${v.severity}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Parse yarn audit output (NDJSON — one JSON object per line).
 */
function parseYarnAudit(ndjsonStr) {
  const vulns = [];
  const seen = new Set();
  let answered = false;

  for (const line of ndjsonStr.split('\n')) {
    if (!line.trim()) continue;
    let obj;
    try { obj = JSON.parse(line); } catch { continue; }

    if (obj.type === 'auditSummary') answered = true;
    if (obj.type !== 'auditAdvisory') continue;
    const adv = obj.data?.advisory;
    if (!adv) continue;

    const key = `${adv.module_name}:${adv.severity}`;
    if (seen.has(key)) continue;
    seen.add(key);

    vulns.push({
      name: adv.module_name,
      range: adv.vulnerable_versions,
      severity: adv.severity,
      title: adv.title,
      cve: adv.cves?.[0] || null,
      url: adv.url || null,
      fix: adv.patched_versions !== '<0.0.0'
        ? `yarn upgrade ${adv.module_name}`
        : null,
      isDirect: true
    });
  }

  if (!answered && !vulns.length) throw new Error('no answer');
  return vulns;
}

/**
 * Parse pip-audit JSON output.
 * Format: [{ name, version, vulns: [{ id, fix_versions, description }] }]
 */
function parsePipAudit(jsonStr) {
  let data;
  try {
    data = JSON.parse(jsonStr);
  } catch {
    throw new Error('the answer was not JSON');
  }

  const vulns = [];
  // Newer versions put the list under `dependencies`.
  for (const pkg of (Array.isArray(data) ? data : data?.dependencies ?? [])) {
    for (const vuln of (pkg.vulns || [])) {
      const fixVersion = vuln.fix_versions?.[0];
      vulns.push({
        name: pkg.name,
        range: `==${pkg.version}`,
        severity: 'high', // pip-audit doesn't reliably report CVSS severity
        title: (vuln.description || vuln.id).slice(0, 100),
        cve: vuln.id.startsWith('CVE-') ? vuln.id : null,
        url: `https://osv.dev/vulnerability/${vuln.id}`,
        fix: fixVersion ? `pip install "${pkg.name}>=${fixVersion}"` : null,
        isDirect: true
      });
    }
  }

  return vulns;
}

/**
 * Parse bundler-audit text output (plain text format).
 */
function parseBundlerAudit(text) {
  if (!/^Name:|no vulnerabilities found/im.test(text)) throw new Error('no answer');
  const vulns = [];
  const blocks = text.split(/\n(?=Name:)/);

  for (const block of blocks) {
    const name = block.match(/^Name:\s*(.+)/m)?.[1]?.trim();
    const version = block.match(/Version:\s*(.+)/m)?.[1]?.trim();
    const cve = block.match(/CVE:\s*(.+)/m)?.[1]?.trim();
    const title = block.match(/Title:\s*(.+)/m)?.[1]?.trim();
    const solution = block.match(/Solution:\s*(.+)/m)?.[1]?.trim();

    if (name) {
      vulns.push({
        name,
        range: version ? `==${version}` : 'unknown',
        severity: 'high',
        title: title || cve || name,
        cve: cve || null,
        url: cve ? `https://www.cve.org/CVERecord?id=${cve}` : null,
        fix: solution ? `bundle update ${name}` : null,
        isDirect: true
      });
    }
  }

  return vulns;
}

// =============================================================================
// EPSS (Exploit Prediction Scoring System)
// =============================================================================

/**
 * Fetch EPSS scores from FIRST.org API for a list of CVEs.
 * Returns { 'CVE-2023-1234': { epss: 0.942, percentile: 0.99 }, ... }
 * API docs: https://www.first.org/epss/api
 */
async function fetchEPSS(cves) {
  if (cves.length === 0) return {};

  // API accepts up to 100 CVEs per request — batch if needed
  const results = {};
  const batches = [];
  for (let i = 0; i < cves.length; i += 100) {
    batches.push(cves.slice(i, i + 100));
  }

  for (const batch of batches) {
    const endpoint = new URL('https://api.first.org/data/v1/epss');
    endpoint.searchParams.set('cve', batch.join(','));
    const response = await fetchSafeUrl(endpoint, {
      headers: { 'Accept': 'application/json' },
      signal: AbortSignal.timeout(10000),
    });

    if (!response.ok) continue;

    const json = await response.json();
    for (const entry of (json.data || [])) {
      results[entry.cve] = {
        epss: parseFloat(entry.epss),
        percentile: parseFloat(entry.percentile),
      };
    }
  }

  return results;
}

// =============================================================================
// OUTPUT
// =============================================================================

/** Return the package identifier used by all audit report formats. */
export function dependencyName(vulnerability) {
  return vulnerability?.package || vulnerability?.name || vulnerability?.id || 'unknown';
}

const SEVERITY_ORDER = { critical: 0, high: 1, moderate: 2, medium: 2, low: 3, unknown: 4 };
const SEVERITY_COLOR = {
  critical: chalk.red.bold,
  high: chalk.red,
  moderate: chalk.yellow,
  medium: chalk.yellow,
  low: chalk.gray,
  unknown: chalk.gray
};

function printDepFindings(vulns, pm) {
  // Sort by severity
  const sorted = [...vulns].sort((a, b) =>
    (SEVERITY_ORDER[a.severity] ?? 4) - (SEVERITY_ORDER[b.severity] ?? 4)
  );

  const counts = {};
  for (const v of vulns) {
    counts[v.severity] = (counts[v.severity] || 0) + 1;
  }

  console.log(chalk.red.bold(`  Dependency Vulnerabilities (${vulns.length})`));
  console.log(chalk.red('  ' + '─'.repeat(58)));
  console.log();

  for (const v of sorted) {
    const sevColor = SEVERITY_COLOR[v.severity] || chalk.gray;
    const sevLabel = `[${v.severity.toUpperCase()}]`;

    console.log(
      `  ${sevColor(sevLabel.padEnd(12))}` +
      chalk.white(dependencyName(v)) +
      chalk.gray(`@${v.range}`)
    );
    console.log(chalk.gray(`              ${v.title}`));
    if (v.cve) {
      console.log(chalk.gray(`              ${v.cve}`) + (v.url ? chalk.gray(`  ${v.url}`) : ''));
    }
    if (v.epss != null) {
      const pct = (v.epss * 100).toFixed(1);
      const epssColor = v.epss >= 0.5 ? chalk.red.bold
        : v.epss >= 0.1 ? chalk.yellow
        : chalk.gray;
      const label = v.epss >= 0.5 ? ' — actively exploited in the wild'
        : v.epss >= 0.1 ? ' — elevated exploit activity'
        : '';
      console.log(epssColor(`              EPSS: ${pct}% exploit probability`) + chalk.gray(label));
    }
    if (v.fix) {
      console.log(chalk.gray('              Fix: ') + chalk.cyan(v.fix));
    }
    console.log();
  }

  console.log(chalk.cyan('='.repeat(60)));
  console.log(chalk.red.bold(`  ⚠ Found ${vulns.length} vulnerable package(s)`));
  for (const [sev, count] of Object.entries(counts).sort(([a], [b]) => (SEVERITY_ORDER[a] ?? 4) - (SEVERITY_ORDER[b] ?? 4))) {
    const color = SEVERITY_COLOR[sev] || chalk.gray;
    console.log(color(`    • ${sev}: ${count}`));
  }
  console.log(chalk.gray(`  Run: `) + chalk.cyan(pm.fixCommand) + chalk.gray('   to apply automatic fixes'));
  console.log(chalk.cyan('='.repeat(60)));
  console.log();
}

// =============================================================================
// INTERNAL: run audit and return normalized vulns (used by score command)
// =============================================================================

/**
 * Run the dependency audit for a given path and return normalized vulnerabilities.
 * Every package manager found is asked. `checked` names the manifests that were
 * checked, and `notChecked` the ones that were not, with the reason: no known
 * problem and no answer must not look the same.
 * Does not print anything — used programmatically by other commands.
 */
export async function runDepsAudit(rootPath) {
  const managers = detectPackageManagers(rootPath);
  const result = { pm: managers[0] ?? null, vulns: [], checked: [], notChecked: [...otherManifests(rootPath, managers), ...inSubfolders(rootPath)] };
  for (const pm of managers) {
    try {
      result.vulns.push(...runAudit(pm, rootPath));
      result.checked.push(pm.manifest);
    } catch (error) {
      result.notChecked.unshift({ manifest: pm.manifest, why: whyNot(pm, error) });
    }
  }
  return result;
}

function whyNot(pm, error) {
  if (error?.code === 'ENOENT' || error?.status === 127 || /not found|not recognized/i.test(error?.message ?? '')) {
    return `${pm.name} is not installed${pm.installHint ? `, run \`${pm.installHint}\`` : ''}`;
  }
  if (/ENOLOCK|lockfile/i.test(error?.message ?? '')) return 'there is no lockfile';
  return `${pm.name} gave no answer${pm.type === 'pip' ? '. It needs a fixed version for every package' : ', is the network reachable?'}`;
}

/** Manifests this command has no checker for. */
const NO_CHECKER = { 'composer.lock': 'PHP', 'composer.json': 'PHP', 'go.mod': 'Go', 'pom.xml': 'Java', 'build.gradle': 'Java', 'build.gradle.kts': 'Kotlin', 'Cargo.toml': 'Rust', 'pubspec.yaml': 'Dart', 'mix.exs': 'Elixir', 'Package.swift': 'Swift' };
const PYTHON_MANIFESTS = ['uv.lock', 'poetry.lock', 'Pipfile.lock', 'Pipfile', 'pyproject.toml'];

function otherManifests(rootPath, managers) {
  const has = (name) => fs.existsSync(path.join(rootPath, name));
  const found = [];
  const languages = new Set();
  for (const [manifest, language] of Object.entries(NO_CHECKER)) {
    if (languages.has(language) || !has(manifest)) continue;
    languages.add(language);
    found.push({ manifest, why: `Ship Safe has no check for ${language} packages` });
  }
  if (!managers.some((m) => m.type === 'pip')) {
    const manifest = PYTHON_MANIFESTS.find((name) => has(name) && (name !== 'pyproject.toml' || /^\s*dependencies\s*=|\.dependencies\]/m.test(readText(path.join(rootPath, name)))));
    if (manifest) found.push({ manifest, why: 'only requirements.txt is read for Python' });
  }
  if (!has('Gemfile.lock') && has('Gemfile')) found.push({ manifest: 'Gemfile', why: 'there is no Gemfile.lock' });
  try { if (fs.readdirSync(rootPath).some((n) => /\.(?:cs|fs|vb)proj$|\.sln$/.test(n))) found.push({ manifest: '.NET project', why: 'Ship Safe has no check for .NET packages' }); } catch { /* named as unread */ }
  return found;
}

const LOCKED = {
  'package-lock.json': 'JavaScript', 'npm-shrinkwrap.json': 'JavaScript', 'yarn.lock': 'JavaScript', 'pnpm-lock.yaml': 'JavaScript', 'bun.lock': 'JavaScript', 'bun.lockb': 'JavaScript',
  'requirements.txt': 'Python', ...Object.fromEntries(PYTHON_MANIFESTS.map((name) => [name, 'Python'])), 'Gemfile.lock': 'Ruby', Gemfile: 'Ruby', ...NO_CHECKER,
};

/**
 * Packages below the top folder, which the package managers were not asked
 * about. `api/requirements.txt` next to a clean `package.json` is common, and
 * saying nothing about it reads as "no known problems". A `package.json` with
 * no lockfile of its own is part of the project above it, so it is not listed.
 */
function inSubfolders(rootPath) {
  const folders = new Map();
  for (const rel of projectFiles(rootPath)) {
    const at = rel.lastIndexOf('/');
    if (at === -1 || !Object.hasOwn(LOCKED, rel.slice(at + 1)) || rel.split('/').some((part) => SKIP_DIRS.has(part))) continue;
    const file = path.join(rootPath, rel);
    if (isTestFile(file, rootPath) || isExampleFile(file, rootPath)) continue;
    if (!folders.has(rel.slice(0, at))) folders.set(rel.slice(0, at), new Set());
    folders.get(rel.slice(0, at)).add(rel.slice(at + 1));
  }
  const found = new Map();
  for (const [folder, names] of folders) {
    const languages = new Set();
    for (const [name, language] of Object.entries(LOCKED)) {
      if (languages.has(language) || !names.has(name)) continue;
      // A `pyproject.toml` is often only the settings of a formatter.
      if (name === 'pyproject.toml' && !/^\s*dependencies\s*=|\.dependencies\]/m.test(readText(path.join(rootPath, folder, name)))) continue;
      languages.add(language);
      if (!found.has(language)) found.set(language, []);
      found.get(language).push(`${folder}/${name}`);
    }
  }
  return [...found].map(([language, files]) => ({
    manifest: `${files.slice(0, 3).join(', ')}${files.length > 3 ? ` and ${files.length - 3} more ${language} ones` : ''}`,
    why: NO_CHECKER_LANGUAGES.has(language) ? `Ship Safe has no check for ${language} packages` : 'only the top folder is checked, so run Ship Safe on that folder too',
  }));
}

const NO_CHECKER_LANGUAGES = new Set(Object.values(NO_CHECKER));

function readText(file) {
  try { return fs.readFileSync(file, 'utf-8'); } catch { return ''; }
}
