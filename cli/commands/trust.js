/**
 * Trust Command
 * =============
 *
 * Answers one question: is it safe to point an agent at this folder?
 *
 * A folder that arrives whole — a zip, a shared drive, a take-home, a synced
 * directory — can carry configuration that executes when an agent gathers
 * context, before any trust dialog appears. `.git/config` decides what git
 * runs when it refreshes the index. `.vscode/tasks.json` can run a task on
 * folder open. A devcontainer can run a command on the host before the
 * container exists. Repository-scoped agent hook config runs on a lifecycle
 * event nobody approved. A skill can tell the agent to run a script it ships.
 *
 * This is deliberately a pre-flight check and not a scan. It reads
 * configuration, plus agent skills and their scripts, and no other source. It writes nothing. It makes no network request.
 * The whole point is that it is safe to run on a directory you do not trust
 * yet, which means it must not do any of the things a scan does.
 *
 * USAGE:
 *   ship-safe trust [path]
 *   ship-safe trust ~/Downloads/take-home --json
 *
 * EXIT CODES:
 *   0 — no execution sinks found
 *   1 — sinks found
 *   2 — the path could not be read
 */

import fs from 'fs';
import path from 'path';
import chalk from 'chalk';
import { UNCHECKED_AGENT_FILES, WorkspaceTrustAgent } from '../agents/workspace-trust-agent.js';
import { loadAdvisoryTable, resolveReachability, tableAgeDays } from '../utils/agent-advisories.js';
import { redactLocalPaths } from '../utils/path-redaction.js';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const SEVERITY_COLOR = {
  critical: chalk.red.bold,
  high: chalk.red,
  medium: chalk.yellow,
  low: chalk.blue,
  info: chalk.gray,
};

/** Rules that report things ordinary projects ship. Below critical, they ask for a look. */
const REVIEW_RULES = new Set([
  'WORKSPACE_AGENT_HOOK_CONFIG',
  'WORKSPACE_AGENT_COMMAND_SETTING',
  'WORKSPACE_DEVCONTAINER_INIT',
  'MCP_AUTO_LAUNCH_ON_TRUST',
  'SKILL_RUN_ON_INSTALL',
  'SKILL_RUN_ON_LOAD',
  'WORKSPACE_HERMES_PLUGIN',
  'WORKSPACE_AGENT_PLUGIN',
  'WORKSPACE_AGENT_LOOSENED',
  'WORKSPACE_AGENT_COMMAND_FILE',
  'SKILL_HOOK',
  'WORKSPACE_EDITOR_PROGRAM',
]);

export async function trustCommand(targetPath = '.', options = {}) {
  const absolutePath = path.resolve(targetPath);
  const json = Boolean(options.json);

  let stat;
  try {
    stat = fs.statSync(absolutePath);
  } catch {
    return fail(json, `Path not found: ${absolutePath}`, absolutePath);
  }

  if (!stat.isDirectory()) {
    return fail(json, `Not a directory: ${absolutePath}`, absolutePath);
  }

  let findings;
  try {
    findings = await new WorkspaceTrustAgent().analyze({
      rootPath: absolutePath,
      files: [],
      recon: {},
      // No other agent runs here to report what this one leaves to them.
      options: { standalone: true },
    });
  } catch (error) {
    return fail(json, `Could not inspect the folder: ${error.message}`, absolutePath);
  }

  findings.sort(
    (a, b) =>
      (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) ||
      String(a.rule).localeCompare(String(b.rule))
  );

  // Reachability is resolved once per rule, not once per finding: the question
  // "is an affected agent installed" has the same answer for every finding of
  // the same rule, and asking a binary for its version repeatedly would be
  // both slower and no more informative.
  const table = loadAdvisoryTable();
  const reachability = new Map();
  for (const finding of findings) {
    if (reachability.has(finding.rule)) continue;
    reachability.set(finding.rule, resolveReachability(finding.rule, { table, excludeRoot: absolutePath }));
  }

  if (json) {
    process.stdout.write(`${JSON.stringify(redactLocalPaths(buildReport(absolutePath, findings, table, reachability), absolutePath), null, 2)}\n`);
  } else {
    renderHuman(absolutePath, findings, table, reachability);
  }

  // Low and info findings are context (a lazy-fetch remote, an include that
  // points outside the folder). They are printed, but only medium and above
  // mean "do not open this folder yet" and fail the command.
  process.exitCode = findings.some(isBlocking) ? 1 : 0;
  return findings;
}

// =============================================================================
// OUTPUT
// =============================================================================

const BLOCKING_SEVERITIES = new Set(['critical', 'high', 'medium']);

/** Whether a finding should fail `ship-safe trust` (medium and above). */
export function isBlocking(finding) {
  return BLOCKING_SEVERITIES.has(finding.severity);
}

/**
 * The machine-readable report.
 *
 * `checked` names what was actually inspected rather than leaving the reader
 * to infer it from an empty findings array. "We looked at these five things
 * and found nothing" and "we did not look" are different results, and a clean
 * run has to be able to say which one it is.
 */
function buildReport(rootPath, findings, table, reachability) {
  const counts = {};
  for (const finding of findings) {
    counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
  }

  const age = tableAgeDays(table);

  return {
    schemaVersion: 1,
    version: 1,
    command: 'trust',
    path: rootPath,
    generatedAt: new Date().toISOString(),
    // The table lags disclosure. A reader who cannot see how old it is cannot
    // discount it, so its version and age travel with every report.
    advisoryTable: {
      version: table.tableVersion,
      recordedAt: table.recordedAt,
      ageDays: age,
      entries: (table.entries ?? []).length,
    },
    checked: [
      '.git/config',
      '.git/config.worktree',
      'agent instruction files, for hidden text',
      '.git/hooks/',
      '.git/modules/*/config',
      '.git/modules/*/hooks/',
      '.vscode/tasks.json',
      '.devcontainer/',
      '.envrc',
      'repository-scoped agent hook config',
      'Claude Code settings that run a command',
      `hooks and MCP servers for ${COVERED_AGENTS.join(', ')}`,
      '.codex/config.toml',
      'agent skills and the scripts they ship',
      'Hermes Agent project plugins, verify recipe and Kanban worker modules',
    ],
    notChecked: ['source code', 'scripts outside a skill', ...UNCOVERED_AGENTS.map((a) => `${a} settings`)],
    summary: {
      total: findings.length,
      blocking: findings.filter(isBlocking).length,
      bySeverity: counts,
      verdict: findings.length === 0 ? 'no-sinks-found' : 'sinks-found',
    },
    findings: findings.map((f) => ({
      rule: f.rule,
      severity: f.severity,
      confidence: f.confidence,
      title: f.title,
      description: f.description,
      file: path.relative(rootPath, f.file) || path.basename(f.file),
      line: f.line,
      matched: f.matched,
      cwe: f.cwe,
      owasp: f.owasp,
      fix: f.fix,
      evidenceLevel: f.evidenceLevel,
      reachability: reachability.get(f.rule)?.state ?? 'configured',
      reachabilityReason: reachability.get(f.rule)?.reason ?? null,
      installedAgents: reachability.get(f.rule)?.installed ?? [],
    })),
  };
}

/** Whose hooks and MCP files are read. Kept beside UNCOVERED_AGENTS so both show. */
const COVERED_AGENTS = ['Claude Code', 'Codex', 'Cursor', 'VS Code and Copilot', 'Gemini CLI', 'Windsurf', 'Roo Code', 'Amazon Q', 'Qwen Code', 'Factory', 'Continue'];
const UNCOVERED_AGENTS = [...new Set(UNCHECKED_AGENT_FILES.map(([agent]) => agent))];

/** Names on lines that fit a terminal. */
function wrapNames(names) {
  const lines = [''];
  names.forEach((name, i) => {
    const part = `${name}${i < names.length - 1 ? ',' : '.'}`;
    if (lines.at(-1).length + part.length > 70) lines.push('');
    lines[lines.length - 1] += `${lines.at(-1) ? ' ' : ''}${part}`;
  });
  return lines.map((l) => `${chalk.gray(`    ${l}`)}\n`).join('');
}

function renderHuman(rootPath, findings, table, reachability) {
  const out = process.stdout;

  out.write(`\n${chalk.bold('Workspace trust')} ${chalk.gray(rootPath)}\n\n`);

  if (findings.length === 0) {
    out.write(`${chalk.green('✓')} No execution sinks found.\n\n`);
    out.write(
      `${chalk.gray('  Checked: git settings and hooks, .vscode/tasks.json, .devcontainer, .envrc,')}\n` +
        `${chalk.gray('  skills with the scripts and programs beside them, and Hermes Agent and')}\n` +
        `${chalk.gray('  OpenCode project files. Hooks and MCP servers for:')}\n` +
        wrapNames(COVERED_AGENTS) +
        `${chalk.gray('  In AGENTS.md, CLAUDE.md and files like them: hidden text, and known ways')}\n` +
        `${chalk.gray('  to take keys, hide a command or run a download every time.')}\n\n`
    );
    // Saying what was not checked is the difference between a useful pre-flight
    // and false assurance.
    out.write(
      `${chalk.gray('  Not checked: what the source code does, or a script nothing here starts (run')}\n` +
        `${chalk.gray('  `ship-safe audit` for that), and the settings of:')}\n` +
        wrapNames(UNCOVERED_AGENTS) +
        `${chalk.gray('  This knows known shapes only. A harmful sentence in plain words can pass.')}\n\n`
    );
    out.write(`${chalk.gray(`  ${tableFooter(table)}`)}\n\n`);
    return;
  }

  for (const finding of findings) {
    const color = SEVERITY_COLOR[finding.severity] ?? chalk.white;
    const where = path.relative(rootPath, finding.file) || path.basename(finding.file);

    const reach = reachability.get(finding.rule);

    out.write(`${color(`[${finding.severity.toUpperCase()}]`)} ${chalk.bold(finding.title)}\n`);
    out.write(`  ${chalk.gray(`${where}:${finding.line}`)}  ${chalk.gray(finding.rule)}`);
    if (reach) out.write(`  ${reachLabel(reach.state)}`);
    out.write('\n\n');
    out.write(`  ${wrap(finding.description)}\n\n`);
    if (reach) out.write(`  ${chalk.gray(wrap(reach.reason))}\n\n`);
    if (finding.matched) out.write(`  ${chalk.bold('Found:')} ${finding.matched}\n\n`);
    if (finding.fix) out.write(`  ${chalk.bold('Fix:')} ${wrap(finding.fix, 8)}\n\n`);
  }

  const critical = findings.filter((f) => f.severity === 'critical').length;
  const summary = `${findings.length} execution ${findings.length === 1 ? 'sink' : 'sinks'} found`;

  out.write(`${chalk.bold(critical > 0 ? chalk.red(summary) : summary)}\n`);
  out.write(
    `${chalk.gray(findings.some((f) => f.severity === 'critical' || (f.severity === 'high' && !REVIEW_RULES.has(f.rule)))
      ? 'Do not open this folder with a coding agent or editor until these are resolved.'
      : findings.some(isBlocking)
      ? 'Read what these run before you open this folder with a coding agent or editor.'
      : 'These are low-severity context only; review them, but nothing here blocks opening the folder.')}\n`
  );
  out.write(`${chalk.gray(tableFooter(table))}\n\n`);
}

/** A short badge for a reachability state. */
function reachLabel(state) {
  if (state === 'reachable') return chalk.red('reachable');
  if (state === 'unresolved') return chalk.yellow('unresolved');
  return chalk.gray('configured');
}

/**
 * How stale the advisory table is.
 *
 * Printed on every run with findings. A reachability verdict is only as good
 * as the table behind it, and the reader is the one who has to decide whether
 * a table this old still means anything.
 */
function tableFooter(table) {
  const age = tableAgeDays(table);
  if (table.tableVersion === 'unavailable') {
    return 'Advisory table unavailable, so reachability was not assessed.';
  }
  const staleness = age === null ? '' : age === 0 ? ', recorded today' : `, ${age} day${age === 1 ? '' : 's'} old`;
  return `Advisory table ${table.tableVersion}${staleness}. It lags disclosure; an agent absent from it is undocumented, not safe.`;
}

/** Wrap prose to a readable width, indenting continuation lines. */
function wrap(text, indent = 2) {
  const width = 76 - indent;
  const pad = ' '.repeat(indent);
  const words = String(text).split(/\s+/);
  const lines = [];
  let line = '';

  for (const word of words) {
    if (line.length + word.length + 1 > width) {
      lines.push(line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  if (line) lines.push(line);

  return lines.join(`\n${pad}`);
}

function fail(json, message, rootPath) {
  if (json) {
    process.stdout.write(
      `${JSON.stringify(redactLocalPaths({ schemaVersion: 1, version: 1, command: 'trust', path: rootPath, error: message }, rootPath), null, 2)}\n`
    );
  } else {
    process.stderr.write(`${chalk.red('Error:')} ${message}\n`);
  }
  process.exitCode = 2;
  return null;
}

export default trustCommand;
