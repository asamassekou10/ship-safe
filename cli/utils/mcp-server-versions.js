/**
 * Known-Vulnerable MCP Server Versions
 * ====================================
 *
 * Answers one question about an MCP config entry: which version of a reference
 * MCP server will it launch, and is that version named by a published
 * advisory?
 *
 * The answer has the same three states as the agent advisory table:
 *
 *   'reachable'  — the version was resolved from an exact pin in the config or
 *                  from the project's lockfile, and an advisory covers it
 *   'unresolved' — the config launches the package but nothing fixes the
 *                  version (`npx pkg`, `uvx pkg`, `@latest`, a range), or the
 *                  version is not on a release line the package ever shipped
 *   'configured' — the version was resolved and no advisory in the table
 *                  covers it. Outside the table is not the same as safe.
 *
 * "Could not tell" is never reported as fine, and never reported as
 * vulnerable either: an unpinned `npx` most likely fetches the newest release,
 * so calling it affected would be a false positive that teaches people to
 * ignore the rule.
 *
 * Nothing here executes anything or contacts a registry. Versions come only
 * from the config text and from lockfiles on disk.
 */

import path from 'path';
import { readRegularFile } from './fs-boundary.js';

import { loadAdvisoryTable, isAffected } from './agent-advisories.js';

// =============================================================================
// VERSION SCHEMES
// =============================================================================

/**
 * The reference servers have had more than one versioning scheme, and the
 * schemes do not sort against each other numerically:
 *
 *   npm  @modelcontextprotocol/server-filesystem, server-everything, server-memory
 *        0.1.0 .. 0.6.2           (Nov–Dec 2024)
 *        2025.1.14 .. 2026.8.31   (date-style)
 *        1.0.0, 2.0.0 .. 2.6.x    (semver, from 11 Oct 2026)
 *
 *   PyPI mcp-server-git, mcp-server-fetch
 *        0.1.0 .. 0.6.2           (Nov–Dec 2024)
 *        2025.1.14 .. 2026.12.25  (date-style; no semver line exists)
 *
 * A plain numeric comparison puts 2026.8.31 above 2.4.0, which would report
 * the oldest npm builds as patched. Each scheme therefore names its release
 * lines in the order they shipped, and a version is compared by line first.
 * A version that fits no line the package ever used is not compared at all,
 * so it surfaces as unresolved rather than being guessed into an order.
 */
const LINE_MATCHERS = {
  legacy: (major) => major === 0,
  date: (major) => major >= 2024 && major <= 2099,
  semver: (major) => major >= 1 && major < 100,
};

export const VERSION_SCHEMES = Object.freeze({
  'mcp-reference-npm': Object.freeze(['legacy', 'date', 'semver']),
  'mcp-reference-pypi': Object.freeze(['legacy', 'date']),
});

/** Exact release versions only: no ranges, tags, wildcards or prereleases. */
const EXACT_VERSION = /^\d+(?:\.\d+){1,3}$/;

function parseScheme(version, lines) {
  const text = String(version ?? '').trim();
  if (!EXACT_VERSION.test(text)) return null;
  const parts = text.split('.').map(Number);
  const rank = lines.findIndex((line) => LINE_MATCHERS[line](parts[0]));
  if (rank === -1) return null;
  return [rank, ...parts];
}

/**
 * A comparator for one package's versioning scheme, or null for an unknown
 * scheme. The comparator returns -1, 0 or 1, and null when either side cannot
 * be placed on one of the scheme's release lines.
 */
export function comparatorFor(schemeName) {
  const lines = VERSION_SCHEMES[schemeName];
  if (!lines) return null;

  return (a, b) => {
    const left = parseScheme(a, lines);
    const right = parseScheme(b, lines);
    if (!left || !right) return null;
    for (let i = 0; i < Math.max(left.length, right.length); i++) {
      const diff = (left[i] ?? 0) - (right[i] ?? 0);
      if (diff !== 0) return diff < 0 ? -1 : 1;
    }
    return 0;
  };
}

// =============================================================================
// PACKAGE SPECS
// =============================================================================

/** PEP 503 name normalisation. */
function normalizePypiName(name) {
  return String(name).toLowerCase().replace(/[-_.]+/g, '-');
}

/**
 * Split an npm spec into name and requested version.
 *
 * `@scope/name@2.3.0` pins; `@scope/name`, `@scope/name@latest` and
 * `@scope/name@^2.0.0` do not. Only a plain x.y.z counts as a pin, because
 * anything else is resolved by the registry at launch time.
 */
export function parseNpmSpec(spec) {
  const text = String(spec ?? '').trim();
  if (!text || text.startsWith('-')) return null;
  const at = text.indexOf('@', text.startsWith('@') ? 1 : 0);
  const name = at === -1 ? text : text.slice(0, at);
  const requested = at === -1 ? null : text.slice(at + 1);
  const pinned = requested && /^\d+\.\d+\.\d+$/.test(requested) ? requested : null;
  return { name, requested, pinned };
}

/**
 * Split a Python requirement into name and requested version.
 *
 * `mcp-server-git==2026.11.18` and uv's `mcp-server-git@2026.11.18` pin.
 * `>=`, `~=`, `==2026.11.*` and a bare name do not.
 */
export function parsePypiSpec(spec) {
  const text = String(spec ?? '').trim().replace(/^["']|["']$/g, '');
  if (!text || text.startsWith('-')) return null;
  const match = text.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$/);
  if (!match) return null;
  const name = normalizePypiName(match[1]);
  const rest = match[2].split(';')[0].trim();
  if (!rest) return { name, requested: null, pinned: null };

  const exact = rest.match(/^(?:===?|@)\s*([0-9][0-9A-Za-z.!+*-]*)$/);
  const pinned = exact && EXACT_VERSION.test(exact[1]) ? exact[1] : null;
  return { name, requested: rest, pinned };
}

// =============================================================================
// INVOCATIONS
// =============================================================================

/** The argv an MCP config entry runs, or null when it is not a stdio server. */
export function serverArgv(server) {
  if (!server || typeof server !== 'object') return null;

  let argv;
  if (Array.isArray(server.command)) {
    // opencode-style: the whole argv in one array.
    argv = server.command.map(String);
  } else if (typeof server.command === 'string' && server.command.trim()) {
    const args = Array.isArray(server.args) ? server.args.map(String) : [];
    argv = args.length > 0 ? [server.command.trim(), ...args] : server.command.trim().split(/\s+/);
  } else {
    return null;
  }

  // `cmd /c npx ...` is the documented Windows form.
  const head = commandName(argv[0]);
  if ((head === 'cmd') && /^\/c$/i.test(argv[1] ?? '')) argv = argv.slice(2);
  return argv.length > 0 ? argv : null;
}

function commandName(token) {
  return path.basename(String(token ?? '')).toLowerCase().replace(/\.(?:cmd|exe|bat|ps1)$/, '');
}

const NPX_VALUE_FLAGS = new Set(['--package', '-p', '--call', '-c', '--cache', '--registry', '--userconfig', '--prefix', '-w', '--workspace']);
const UV_VALUE_FLAGS = new Set([
  '--from', '--with', '--with-editable', '--with-requirements', '--python', '-p',
  '--index', '--index-url', '--extra-index-url', '--default-index', '--find-links', '-f',
  '--constraints', '--constraint', '-c', '--overrides', '--env-file', '--directory',
  '--project', '--config-file', '--cache-dir', '--package', '--extra', '--group',
]);
const PIPX_VALUE_FLAGS = new Set(['--spec', '--python', '--pip-args', '--index-url', '-i']);

/**
 * Walk an argv after its runner words: collect the values of the flags we
 * care about and return the first positional.
 */
function scanArgs(args, valueFlags, wanted) {
  const values = {};
  let positional = null;
  let positionalIndex = -1;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      positional = args[i + 1] ?? null;
      positionalIndex = i + 1;
      break;
    }
    if (arg.startsWith('-')) {
      const eq = arg.indexOf('=');
      const flag = eq === -1 ? arg : arg.slice(0, eq);
      let value = null;
      if (eq !== -1) value = arg.slice(eq + 1);
      else if (valueFlags.has(flag)) value = args[++i] ?? null;
      if (value !== null && wanted.includes(flag)) (values[flag] ??= []).push(value);
      continue;
    }
    positional = arg;
    positionalIndex = i;
    break;
  }

  return { values, positional, rest: positionalIndex === -1 ? [] : args.slice(positionalIndex + 1) };
}

/**
 * Identify which packages an argv launches and how their version is decided.
 *
 * Returns a list of `{ ecosystem, name, pinned, requested, runner, lockfile }`
 * where `lockfile` says whether the project's lockfile governs the version
 * when nothing is pinned. It does for `npx` (npm runs a locally installed
 * package before fetching one) and for `uv run` / `python -m` (the project
 * environment); it does not for `uvx` or `pipx run`, which build an isolated
 * environment of their own.
 */
export function packagesInArgv(argv) {
  if (!argv || argv.length === 0) return [];
  const head = commandName(argv[0]);
  const second = String(argv[1] ?? '').toLowerCase();

  const npm = (args, runner) => {
    const { values, positional } = scanArgs(args, NPX_VALUE_FLAGS, ['--package', '-p']);
    const specs = [...(values['--package'] ?? []), ...(values['-p'] ?? [])];
    if (specs.length === 0 && positional) specs.push(positional);
    return specs
      .map(parseNpmSpec)
      .filter(Boolean)
      .map((s) => ({ ecosystem: 'npm', ...s, runner, lockfile: runner === 'npx' || runner === 'npm exec' }));
  };

  const pypi = (spec, runner, lockfile) => {
    const parsed = parsePypiSpec(spec);
    return parsed ? [{ ecosystem: 'pypi', ...parsed, runner, lockfile }] : [];
  };

  if (head === 'npx') return npm(argv.slice(1), 'npx');
  if (head === 'npm' && (second === 'exec' || second === 'x')) return npm(argv.slice(2), 'npm exec');
  if ((head === 'pnpm' || head === 'yarn') && second === 'dlx') return npm(argv.slice(2), `${head} dlx`);
  if (head === 'bunx') return npm(argv.slice(1), 'bunx');
  if (head === 'bun' && second === 'x') return npm(argv.slice(2), 'bunx');

  if (head === 'uvx' || (head === 'uv' && second === 'tool' && String(argv[2] ?? '').toLowerCase() === 'run')) {
    const args = head === 'uvx' ? argv.slice(1) : argv.slice(3);
    const { values, positional } = scanArgs(args, UV_VALUE_FLAGS, ['--from']);
    const from = values['--from']?.[0];
    return pypi(from ?? positional, 'uvx', false);
  }

  if (head === 'pipx' && second === 'run') {
    const { values, positional } = scanArgs(argv.slice(2), PIPX_VALUE_FLAGS, ['--spec']);
    return pypi(values['--spec']?.[0] ?? positional, 'pipx run', false);
  }

  if (head === 'uv' && second === 'run') {
    const { values, positional, rest } = scanArgs(argv.slice(2), UV_VALUE_FLAGS, ['--with']);
    const found = [];
    for (const spec of values['--with'] ?? []) found.push(...pypi(spec, 'uv run', true));
    if (positional && /^python(?:3(?:\.\d+)?)?$/.test(commandName(positional)) && rest[0] === '-m' && rest[1]) {
      found.push(...pypi(rest[1], 'uv run', true).map((p) => ({ ...p, module: true })));
    } else if (positional) {
      found.push(...pypi(positional, 'uv run', true));
    }
    // `uv run --with pkg==X pkg` names the package twice; the pin decides.
    const byName = new Map();
    for (const p of found) {
      if (!byName.has(p.name) || (p.pinned && !byName.get(p.name).pinned)) byName.set(p.name, p);
    }
    return [...byName.values()];
  }

  if (/^python(?:3(?:\.\d+)?)?$/.test(head)) {
    const m = argv.indexOf('-m');
    if (m !== -1 && argv[m + 1]) return pypi(argv[m + 1], 'python -m', true).map((p) => ({ ...p, module: true }));
  }

  return [];
}

// =============================================================================
// LOCKFILES
// =============================================================================

/**
 * Lockfiles sit at fixed names in the repository. Never through a final
 * symlink, never a FIFO or device (which would hang or read forever).
 */
function readText(file) {
  const result = readRegularFile(file);
  return result.error ? null : result.content;
}

/** The hoisted version of an npm package from package-lock.json or npm-shrinkwrap.json. */
export function npmLockfileVersion(projectDir, name) {
  for (const file of ['npm-shrinkwrap.json', 'package-lock.json']) {
    const text = readText(path.join(projectDir, file));
    if (!text) continue;
    let lock;
    try { lock = JSON.parse(text); } catch { continue; }
    const v2 = lock?.packages?.[`node_modules/${name}`]?.version;
    const v1 = lock?.dependencies?.[name]?.version;
    const version = typeof v2 === 'string' ? v2 : typeof v1 === 'string' ? v1 : null;
    if (version) return { version, lockfile: file };
  }
  return null;
}

/** A Python package's version from uv.lock, or an exact pin in requirements.txt. */
export function pypiLockfileVersion(projectDir, name) {
  const wanted = normalizePypiName(name);

  const uvLock = readText(path.join(projectDir, 'uv.lock'));
  if (uvLock) {
    for (const block of uvLock.split(/^\[\[package\]\]\s*$/m).slice(1)) {
      const blockName = block.match(/^name\s*=\s*"([^"]+)"/m)?.[1];
      const version = block.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
      if (blockName && version && normalizePypiName(blockName) === wanted) return { version, lockfile: 'uv.lock' };
    }
  }

  const requirements = readText(path.join(projectDir, 'requirements.txt'));
  if (requirements) {
    for (const raw of requirements.split('\n')) {
      const line = raw.replace(/\s+#.*$/, '').trim();
      if (!line || line.startsWith('#') || line.startsWith('-')) continue;
      const parsed = parsePypiSpec(line);
      if (parsed?.name === wanted && parsed.pinned) return { version: parsed.pinned, lockfile: 'requirements.txt' };
    }
  }

  return null;
}

// =============================================================================
// ASSESSMENT
// =============================================================================

function packageIndex(table) {
  const byKey = new Map();
  for (const pkg of table.mcpServerPackages ?? []) {
    const name = pkg.ecosystem === 'pypi' ? normalizePypiName(pkg.package) : pkg.package;
    byKey.set(`${pkg.ecosystem}:${name}`, pkg);
    for (const mod of pkg.modules ?? []) byKey.set(`${pkg.ecosystem}:${normalizePypiName(mod)}`, pkg);
  }
  return byKey;
}

const SEVERITY_ORDER = ['low', 'medium', 'high', 'critical'];

/**
 * Assess every server in one parsed MCP config.
 *
 * `projectDir` is the directory the client launches servers from, which is
 * where a lockfile would govern an unpinned `npx`. Pass null for a config
 * whose working directory is not the project (Claude Desktop's), so a lockfile
 * that happens to sit beside it is not mistaken for what actually runs.
 */
export function assessMcpConfig(config, { table = loadAdvisoryTable(), projectDir = null } = {}) {
  const servers = config?.mcpServers || config?.servers || config?.mcp?.servers || config?.mcp || {};
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) return [];

  const packages = packageIndex(table);
  const advisories = table.mcpServerAdvisories ?? [];
  const results = [];

  for (const [serverName, server] of Object.entries(servers)) {
    const argv = serverArgv(server);
    if (!argv) continue;

    for (const launched of packagesInArgv(argv)) {
      const pkg = packages.get(`${launched.ecosystem}:${launched.name}`);
      if (!pkg) continue;

      const compare = comparatorFor(pkg.versionScheme);
      const covering = advisories.filter((a) => a.package === pkg.package);
      if (!compare || covering.length === 0) continue;

      let version = launched.pinned;
      let versionSource = version ? 'pin' : null;
      let lockfile = null;
      if (!version && launched.lockfile && projectDir) {
        const fromLock = launched.ecosystem === 'npm'
          ? npmLockfileVersion(projectDir, pkg.package)
          : pypiLockfileVersion(projectDir, pkg.package);
        if (fromLock) {
          version = fromLock.version;
          versionSource = 'lockfile';
          lockfile = fromLock.lockfile;
        }
      }

      const base = {
        server: serverName,
        package: pkg.package,
        ecosystem: pkg.ecosystem,
        runner: launched.runner,
        requested: launched.requested,
        invocation: argv.join(' '),
        knownAdvisories: covering.length,
      };

      if (!version) {
        results.push({
          ...base,
          state: 'unresolved',
          version: null,
          versionSource: null,
          reason: launched.requested
            ? `"${launched.requested}" is not an exact version, so the version that runs is decided at launch.`
            : `No version is pinned${launched.lockfile ? ' and no lockfile entry was found' : ''}, so the version that runs is decided at launch.`,
          advisories: [],
          patchedIn: latestPatch(covering, compare),
        });
        continue;
      }

      const matched = [];
      let unknown = false;
      for (const advisory of covering) {
        const hit = isAffected(version, advisory.affected, compare);
        if (hit === null) unknown = true;
        else if (hit) matched.push(advisory);
      }

      if (matched.length > 0) {
        // Reports name only the first few, so the worst come first.
        matched.sort((a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity));
        results.push({
          ...base,
          state: 'reachable',
          version,
          versionSource,
          lockfile,
          severity: matched.map((a) => a.severity).reduce((worst, s) => (
            SEVERITY_ORDER.indexOf(s) > SEVERITY_ORDER.indexOf(worst) ? s : worst
          ), 'low'),
          advisories: matched.map((a) => ({ ghsa: a.ghsa, cve: a.cve ?? null, severity: a.severity, summary: a.summary, patchedIn: a.patchedIn, source: a.source })),
          patchedIn: latestPatch(matched, compare),
          reason: `${pkg.package} ${version} is covered by ${matched.length} published advisor${matched.length === 1 ? 'y' : 'ies'}.`,
        });
      } else if (unknown) {
        results.push({
          ...base,
          state: 'unresolved',
          version,
          versionSource,
          lockfile,
          reason: `${version} is not on a release line ${pkg.package} has shipped, so it could not be compared with the advisories.`,
          advisories: [],
          patchedIn: latestPatch(covering, compare),
        });
      } else {
        results.push({
          ...base,
          state: 'configured',
          version,
          versionSource,
          lockfile,
          reason: `${pkg.package} ${version} is outside every advisory in the table. That is not covered here, which is not the same as safe.`,
          advisories: [],
          patchedIn: null,
        });
      }
    }
  }

  return results;
}

/** The highest patched version among some advisories, under the package's scheme. */
function latestPatch(advisories, compare) {
  let best = null;
  for (const advisory of advisories) {
    if (!advisory.patchedIn) continue;
    if (best === null || compare(advisory.patchedIn, best) === 1) best = advisory.patchedIn;
  }
  return best;
}

export default { assessMcpConfig, comparatorFor, packagesInArgv, parseNpmSpec, parsePypiSpec, serverArgv, npmLockfileVersion, pypiLockfileVersion, VERSION_SCHEMES };
