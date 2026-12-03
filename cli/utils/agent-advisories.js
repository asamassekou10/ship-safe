/**
 * Pinned Agent Advisory Table
 * ============================
 *
 * Answers one narrow question: is a configured execution sink actually
 * reachable by an agent this machine has installed?
 *
 * A sink in `.git/config` is a fact about the repository. Whether it fires is
 * a fact about the agent that opens it, and those are different claims. Ship
 * Safe reports the first as `configured` and only promotes it to `reachable`
 * when a detected, installed version is documented to invoke it — documented
 * meaning an advisory or a disclosure writeup, never a vendor's release-note
 * phrasing.
 *
 * Three properties keep this from becoming a claim generator:
 *
 *   - The table is pinned, versioned, and carries a date. It lags disclosure,
 *     so `trust` prints how old it is and lets the reader discount it.
 *   - Version detection is best effort. When a version cannot be determined,
 *     the finding stays `unresolved`. It never falls through to `reachable`.
 *   - Absence from the table is not safety. An agent nobody has written up is
 *     undocumented, not clean, and the vocabulary here says so.
 *
 * See docs/adding-a-security-rule.md for the review discipline on edits.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import { execFileSync } from 'child_process';
import { fileURLToPath } from 'url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TABLE_PATH = path.join(HERE, '..', 'data', 'agent-advisories.json');

/**
 * Reachability states, ordered from weakest claim to strongest.
 *
 *   'configured'  — the sink is in the repository. Says nothing about agents.
 *   'unresolved'  — an affected agent may be installed but no version was
 *                   readable, so the question was not answered.
 *   'reachable'   — a detected installed version is documented to invoke it.
 */
export const REACHABILITY = Object.freeze(['configured', 'unresolved', 'reachable']);

/** How long an agent gets to answer `--version` before it is given up on. */
const VERSION_TIMEOUT_MS = 2000;

let cachedTable = null;

// =============================================================================
// TABLE
// =============================================================================

export function loadAdvisoryTable(tablePath = TABLE_PATH) {
  if (cachedTable && tablePath === TABLE_PATH) return cachedTable;

  let table;
  try {
    table = JSON.parse(fs.readFileSync(tablePath, 'utf8'));
  } catch {
    // A missing or unparseable table must not fail a scan, and must not
    // silently behave like an empty one that clears every finding. Callers
    // read `entries.length === 0` and keep findings at `configured`.
    return { schemaVersion: 0, tableVersion: 'unavailable', recordedAt: null, entries: [], mcpServerPackages: [], mcpServerAdvisories: [] };
  }

  if (tablePath === TABLE_PATH) cachedTable = table;
  return table;
}

/** Days between the table's recorded date and now, or null if unknown. */
export function tableAgeDays(table, now = new Date()) {
  if (!table?.recordedAt) return null;
  const recorded = new Date(`${table.recordedAt}T00:00:00Z`);
  if (Number.isNaN(recorded.getTime())) return null;
  return Math.max(0, Math.floor((now - recorded) / 86_400_000));
}

// =============================================================================
// VERSION COMPARISON
// =============================================================================

/**
 * Compare two dotted numeric versions.
 *
 * Deliberately not semver-complete. The table holds release versions, and a
 * comparator that guessed at prerelease ordering would let an entry cover more
 * than the writeup it came from. A version this cannot parse returns null and
 * the caller reports `unresolved`.
 */
export function compareVersions(a, b) {
  const parse = (v) => {
    const core = String(v).trim().replace(/^v/, '').split(/[-+]/)[0];
    if (!/^\d+(\.\d+)*$/.test(core)) return null;
    return core.split('.').map(Number);
  };

  const left = parse(a);
  const right = parse(b);
  if (!left || !right) return null;

  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const diff = (left[i] ?? 0) - (right[i] ?? 0);
    if (diff !== 0) return diff < 0 ? -1 : 1;
  }
  return 0;
}

/**
 * Whether a version falls in an entry's affected set.
 *
 * `affected` is one structured range (`{ lt }`, `{ gte, lte }`,
 * `{ exact: [...] }`) or a list of them, read as "any of these". The list form
 * exists because a GitHub advisory can state one range per release line, and
 * transcribing it as written is easier to review than merging it by hand.
 *
 * `compare` defaults to the dotted-numeric comparator. A package whose release
 * lines do not sort numerically (the npm MCP servers went from 2026.8.31 to
 * 1.0.0) must pass its own; see cli/utils/mcp-server-versions.js.
 *
 * Returns null rather than false when the comparison cannot be made, so an
 * unparseable version is reported as unresolved instead of quietly clearing
 * the finding.
 */
export function isAffected(version, affected, compare = compareVersions) {
  if (!affected || !version) return null;

  if (Array.isArray(affected)) {
    if (affected.length === 0) return null;
    let sawUnknown = false;
    for (const range of affected) {
      const result = isAffected(version, range, compare);
      if (result === true) return true;
      if (result === null) sawUnknown = true;
    }
    // One range that could not be evaluated is enough to withhold "not
    // affected": the version might sit inside it.
    return sawUnknown ? null : false;
  }

  if (Array.isArray(affected.exact)) {
    // An exact list is exactly what it says. The writeup tested these
    // versions; the ones around them were not tested and are not claimed.
    for (const candidate of affected.exact) {
      const cmp = compare(version, candidate);
      if (cmp === null) return null;
      if (cmp === 0) return true;
    }
    return false;
  }

  const checks = [
    ['lt', -1], ['lte', 0], ['gt', 1], ['gte', 0],
  ];

  let matched = false;
  for (const [key] of checks) {
    if (affected[key] === undefined) continue;
    const cmp = compare(version, affected[key]);
    if (cmp === null) return null;

    const ok =
      (key === 'lt' && cmp < 0) ||
      (key === 'lte' && cmp <= 0) ||
      (key === 'gt' && cmp > 0) ||
      (key === 'gte' && cmp >= 0);

    if (!ok) return false;
    matched = true;
  }

  return matched ? true : null;
}

// =============================================================================
// LOCAL AGENT DETECTION
// =============================================================================

/**
 * Directories that may be searched for an agent binary.
 *
 * PATH is filtered rather than trusted. A relative entry, an empty entry
 * (which POSIX reads as the current directory), or anything inside the folder
 * being inspected would let the scanned repository supply the binary whose
 * version we are about to ask for — turning a read-only pre-flight check into
 * one that executes repository-supplied code. That is precisely the attack
 * `ship-safe trust` exists to warn about.
 */
function searchablePathDirs(excludeRoot) {
  const raw = String(process.env.PATH ?? '').split(path.delimiter);
  const exclude = excludeRoot ? path.resolve(excludeRoot) : null;

  return raw.filter((dir) => {
    if (!dir) return false;
    if (!path.isAbsolute(dir)) return false;

    const resolved = path.resolve(dir);
    if (!exclude) return true;
    return resolved !== exclude && !resolved.startsWith(`${exclude}${path.sep}`);
  });
}

/** Absolute path of a binary on PATH, or null. */
function resolveBinary(name, excludeRoot) {
  for (const dir of searchablePathDirs(excludeRoot)) {
    const candidate = path.join(dir, name);
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile() && (stat.mode & 0o111)) return candidate;
    } catch { /* next */ }
  }
  return null;
}

/**
 * Ask an installed agent for its version.
 *
 * Never through a shell, never with the scanned folder as cwd, and never a
 * binary resolved from inside it. This runs a program the user installed, not
 * one the repository supplied, and the distinction is the whole safety
 * argument for doing it at all.
 */
export function detectAgentVersion(binaryName, { excludeRoot = null } = {}) {
  const binary = resolveBinary(binaryName, excludeRoot);
  if (!binary) return null;

  let output;
  try {
    output = execFileSync(binary, ['--version'], {
      timeout: VERSION_TIMEOUT_MS,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      // Never the folder under inspection: a cwd inside it would let the
      // repository influence a tool that reads config from its working
      // directory.
      cwd: os.tmpdir(),
      shell: false,
    });
  } catch {
    return null;
  }

  const match = String(output).match(/\d+(?:\.\d+)+/);
  return match ? { binary, version: match[0] } : null;
}

// =============================================================================
// RESOLUTION
// =============================================================================

/**
 * The platform an entry's `platforms` list is checked against.
 *
 * WSL is reported separately from Linux because a writeup can be specific to
 * it: the opencode MCP OAuth entry fires on Windows and WSL, where the browser
 * launcher goes through PowerShell, and not on a native Linux desktop.
 */
export function currentPlatform({ platform = process.platform, release = os.release(), env = process.env } = {}) {
  if (platform === 'linux' && (/microsoft/i.test(String(release)) || env.WSL_DISTRO_NAME)) return 'wsl';
  return platform;
}

/**
 * Detect every binary an entry names and say where each one stands.
 *
 * A binary outside the entry's platforms is recorded as not affected by this
 * entry, the same way a patched version is: outside what the writeup covers,
 * not established as safe.
 */
function assessEntry(entry, { excludeRoot, detect, platform }) {
  const installed = [];
  let unknownVersion = false;
  const platformCovered = !Array.isArray(entry.platforms) || entry.platforms.includes(platform);

  for (const binary of entry.binaries ?? []) {
    const found = detect(binary, { excludeRoot });
    if (!found) continue;

    const versionAffected = isAffected(found.version, entry.affected);
    if (versionAffected === null) {
      unknownVersion = true;
      continue;
    }

    installed.push({
      agent: entry.displayName,
      version: found.version,
      affected: versionAffected && platformCovered,
      ...(platformCovered ? {} : { outsidePlatforms: entry.platforms }),
      cve: entry.cve ?? null,
      patchedIn: entry.patchedIn ?? null,
      source: entry.source,
      entryId: entry.id,
    });
  }

  return { installed, unknownVersion };
}

/**
 * Resolve each agent entry on its own, independent of any repository sink.
 *
 * Some entries describe an agent defect whose precondition is not a file a
 * repository carries: Docker Sandboxes keeps kit approvals in ~/.config/sbx.
 * Those name no sink, so resolveReachability never consults them. This is the
 * per-agent view a machine-posture report reads, using the same three states:
 *
 *   'reachable'  — an installed version on a covered platform is affected
 *   'unresolved' — the agent was not detected, or its version was unreadable
 *   'configured' — installed, but outside this entry's versions or platforms;
 *                  not covered here, which is not the same as safe
 */
export function resolveAgentAdvisories({ table = loadAdvisoryTable(), excludeRoot = null, detect = detectAgentVersion, platform = currentPlatform(), ids = null } = {}) {
  const entries = (table.entries ?? []).filter((e) => !ids || ids.includes(e.id));

  return entries.map((entry) => {
    const { installed, unknownVersion } = assessEntry(entry, { excludeRoot, detect, platform });
    const hits = installed.filter((i) => i.affected);

    let state;
    let reason;
    if (hits.length > 0) {
      state = 'reachable';
      reason = `Installed and affected: ${hits.map((h) => `${h.agent} ${h.version}`).join(', ')}.`;
    } else if (unknownVersion) {
      state = 'unresolved';
      reason = `${entry.displayName} is installed but its version could not be read.`;
    } else if (installed.length > 0) {
      state = 'configured';
      reason = `${installed.map((i) => `${i.agent} ${i.version}`).join(', ')} is outside this entry's ${installed.some((i) => i.outsidePlatforms) ? 'platforms' : 'affected versions'}. That is not covered here, which is not the same as safe.`;
    } else {
      state = 'unresolved';
      reason = `${entry.displayName} was not detected on this machine.`;
    }

    return {
      entryId: entry.id,
      agent: entry.displayName,
      state,
      reason,
      cve: entry.cve ?? null,
      ghsa: entry.ghsa ?? null,
      patchedIn: entry.patchedIn ?? null,
      source: entry.source,
      installed,
    };
  });
}

/**
 * Decide reachability for one rule.
 *
 * Returns the state plus the evidence behind it, so a report can say why
 * rather than only what. `installed` lists the agents actually detected;
 * `candidates` lists the table entries that cover this rule at all, which is
 * what makes an `unresolved` result legible.
 */
export function resolveReachability(rule, { table = loadAdvisoryTable(), excludeRoot = null, detect = detectAgentVersion, platform = currentPlatform() } = {}) {
  const candidates = (table.entries ?? []).filter((e) => (e.sinks ?? []).includes(rule));

  if (candidates.length === 0) {
    // No advisory covers this sink. That is not evidence of safety, so the
    // finding stays where it started rather than being cleared.
    return {
      state: 'configured',
      reason: 'No pinned advisory covers this sink, so reachability was not assessed.',
      candidates: [],
      installed: [],
    };
  }

  const installed = [];
  let sawAgentWithUnknownVersion = false;

  for (const entry of candidates) {
    const assessed = assessEntry(entry, { excludeRoot, detect, platform });
    installed.push(...assessed.installed);
    if (assessed.unknownVersion) sawAgentWithUnknownVersion = true;
  }

  const hits = installed.filter((i) => i.affected);

  if (hits.length > 0) {
    const names = hits.map((h) => `${h.agent} ${h.version}${h.cve ? ` (${h.cve})` : ''}`);
    return {
      state: 'reachable',
      reason: `Installed and documented to invoke this sink: ${names.join(', ')}.`,
      candidates: candidates.map((c) => c.id),
      installed,
    };
  }

  if (sawAgentWithUnknownVersion) {
    return {
      state: 'unresolved',
      reason: 'An agent covered by an advisory is installed but its version could not be read, so reachability is unknown.',
      candidates: candidates.map((c) => c.id),
      installed,
    };
  }

  if (installed.length > 0) {
    return {
      state: 'configured',
      reason: `Installed agents are outside the affected versions: ${installed.map((i) => `${i.agent} ${i.version}`).join(', ')}. Other agents may still reach this sink.`,
      candidates: candidates.map((c) => c.id),
      installed,
    };
  }

  return {
    state: 'unresolved',
    reason: 'No agent covered by an advisory was detected on this machine. Absence of a local install is not evidence the folder is safe to open elsewhere.',
    candidates: candidates.map((c) => c.id),
    installed: [],
  };
}

export default { loadAdvisoryTable, resolveReachability, resolveAgentAdvisories, detectAgentVersion, compareVersions, isAffected, tableAgeDays, currentPlatform, REACHABILITY };
