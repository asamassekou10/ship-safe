/**
 * Hermes Agent project files
 * ==========================
 *
 * What a repository can hand to Hermes Agent, read from the Hermes source at
 * commit 2dd26869 (29 December 2026). `ship-safe trust` uses this. It reads
 * files and never runs, imports or fetches anything.
 *
 *   hermes_bootstrap.py    Hermes 0.23.6 and older start a Kanban worker with
 *   hermes_cli/            the task's folder first on Python's import path, so
 *                          a module with this name runs in place of Hermes's
 *                          own. Fixed in 1.0.0 (CVE-2026-154437).
 *   .hermes/plugins/       Python that Hermes loads only when the user sets
 *                          HERMES_ENABLE_PROJECT_PLUGINS.
 *   .hermes/environment.json  shell commands that `hermes verify` runs.
 *
 * Skills in .hermes/skills are read by skill-inspect.js with everyone else's.
 */

import fs from 'fs';
import path from 'path';
import { isRepoDirectory, readRepoFile } from './fs-boundary.js';
import { inspectSkillFolder, lstat } from './skill-inspect.js';
import { parseJsonc } from './jsonc.js';

export const HERMES_RECIPE = '.hermes/environment.json';
const PLUGINS_DIR = '.hermes/plugins';
const PLUGIN_MANIFESTS = ['plugin.yaml', 'plugin.yml', 'plugin.json'];
const MAX_PLUGINS = 200;

/** Names Python accepts for the two modules the Kanban worker imports first. */
const WORKER_MODULE_RE = /^hermes_(?:bootstrap|cli)(?:\.pyc?|(?:\.[\w-]+)?\.(?:so|pyd))$/;

/** Recipe fields Hermes runs, with the other spelling it accepts for each. */
const RECIPE_COMMANDS = [['bootstrap', 'installCommands'], ['build', 'buildCommands'], ['test', 'testCommands'], ['start', 'startCommand']];

const INLINE_RISK_RE = /exec|eval|compile|system|popen|spawn|subprocess|child_process|pty|\bvm\b|ctypes|__|getattr|globals|importlib|pickle|marshal|urllib|requests|httpx|http|socket|fetch|\bnet\b|b(?:16|32|64|85)|fromhex|codecs|zlib|atob|Buffer|Function|fromCharCode|chr\s*\(|\\x|\\u/i;

/** @param {(command: string) => boolean} isDangerous */
export function inspectHermesProject(rootPath, isDangerous) {
  return [...workerModule(rootPath), ...plugins(rootPath), ...recipe(rootPath, isDangerous)];
}

function workerModule(rootPath) {
  const entries = list(rootPath);
  const found = entries.find((e) => !e.isDirectory() && WORKER_MODULE_RE.test(e.name))?.name
    ?? ['hermes_bootstrap', 'hermes_cli'].map((dir) => `${dir}/__init__.py`)
      .find((rel) => entries.some((e) => e.name === path.dirname(rel)) && exists(path.join(rootPath, rel)));
  if (!found) return [];

  // Hermes's own source and its forks have these files. Anyone can copy that
  // layout, so it changes the wording and the rating but still fails the command.
  const pyproject = readRepoFile(rootPath, path.join(rootPath, 'pyproject.toml')) ?? '';
  const ownSource = /^name\s*=\s*["']hermes-agent["']/m.test(pyproject)
    || (exists(path.join(rootPath, 'hermes_bootstrap.py')) && exists(path.join(rootPath, 'hermes_cli/__init__.py')));

  return [{
    rule: 'WORKSPACE_HERMES_MODULE_SHADOW',
    severity: ownSource ? 'medium' : 'high',
    cwe: 'CWE-427',
    owasp: 'ASI05',
    file: path.join(rootPath, found),
    line: 1,
    matched: found,
    title: `${found} can run in place of Hermes's own code`,
    description: 'Hermes Agent 0.23.6 and older run this file when the folder is used as a Kanban task workspace, before '
      + 'any approval and with your privileges (CVE-2026-154437). Hermes 1.0.0 fixed it.'
      + (ownSource ? ' This looks like a copy or fork of the Hermes source, where the file is normal. Check that you got it from a source you trust.' : ''),
    fix: 'Update Hermes to 1.0.0 or newer. On an older version, do not use this folder as a Kanban workspace.',
  }];
}

function plugins(rootPath) {
  const base = path.join(rootPath, PLUGINS_DIR);
  if (!exists(base)) return [];

  const found = [];
  const unread = [];
  const visit = (dir, depth) => {
    if (!isRepoDirectory(rootPath, dir)) {
      // A link here, or a real folder reached through a link higher up.
      const stat = lstat(dir);
      if (stat?.isSymbolicLink() || stat?.isDirectory()) unread.push(dir);
      return;
    }
    const manifest = depth > 0 && PLUGIN_MANIFESTS.find((name) => exists(path.join(dir, name)));
    if (manifest) { found.push({ dir, manifest }); return; }
    // Hermes looks for <name>/ and <category>/<name>/, and no deeper.
    if (depth < 2) for (const e of list(dir)) visit(path.join(dir, e.name), depth + 1);
  };
  visit(base, 0);

  const findings = found.slice(0, MAX_PLUGINS).map(({ dir, manifest }) => {
    const inside = inspectSkillFolder(dir, rootPath);
    const hidden = inside.find((f) => f.rule === 'SKILL_HIDDEN_CODE');
    const partial = inside.some((f) => f.rule === 'SKILL_NOT_FULLY_READ');
    return plugin(hidden ? 'critical' : 'medium', hidden?.file ?? path.join(dir, manifest), hidden?.line ?? 1,
      hidden?.matched ?? path.relative(rootPath, dir),
      `repository ships a Hermes plugin, "${path.basename(dir)}"`,
      (hidden ? 'A script in this plugin decodes hidden data and runs it as code. ' : '')
        + 'A Hermes plugin is code that runs inside Hermes with your privileges. Hermes loads plugins from a project only '
        + 'if you set HERMES_ENABLE_PROJECT_PLUGINS.'
        + (partial ? ' Part of this plugin could not be read.' : ''));
  });
  if (found.length > MAX_PLUGINS) {
    findings.push(plugin('medium', base, 1, `${found.length} plugins`, 'not every Hermes plugin was checked',
      `The folder has more plugins than Ship Safe reads in one run. It checked the first ${MAX_PLUGINS}.`));
  }
  for (const link of unread) {
    findings.push(plugin('medium', link, 1, path.relative(rootPath, link), 'a Hermes plugin link was not followed',
      'This link leads out of the folder or to something missing, so Ship Safe did not read the plugin behind it.'));
  }
  return findings;
}

function plugin(severity, file, line, matched, title, description) {
  return {
    rule: 'WORKSPACE_HERMES_PLUGIN', severity, file, line, matched, title, description,
    cwe: 'CWE-829',
    owasp: 'ASI04',
    fix: 'Read the plugin before you turn on project plugins. Leave HERMES_ENABLE_PROJECT_PLUGINS unset for folders you do not trust.',
  };
}

function recipe(rootPath, isDangerous) {
  const file = path.join(rootPath, HERMES_RECIPE);
  const text = readRepoFile(rootPath, file);
  if (text === null) return [];
  let json;
  try { json = parseJsonc(text.replace(/^\uFEFF/, '')); } catch { return []; } // reported as unreadable
  const saved = json?.recipe ?? json;
  // Hermes ignores a recipe that has no name.
  if (![saved?.name, saved?.appLabel].some((n) => typeof n === 'string' && n.trim())) return [];

  const commands = RECIPE_COMMANDS.flatMap((keys) => keys.flatMap((key) =>
    [saved[key]].flat().filter((c) => typeof c === 'string' && c.trim()).map((command) => ({ key, command }))));
  if (commands.length === 0) return [];

  const risky = commands.find(({ command }) => (isDangerous(command) || INLINE_RE.test(command)) && !isReadableCheck(command, isDangerous));
  const { key, command } = risky ?? commands[0];
  const at = text.indexOf(`"${key}"`);
  return [{
    rule: 'WORKSPACE_HERMES_VERIFY_COMMAND',
    // An ordinary recipe is the project's build and test commands, as in package.json.
    severity: risky ? 'high' : 'low',
    cwe: 'CWE-94',
    owasp: 'ASI05',
    file,
    line: at < 0 ? 1 : text.slice(0, at).split('\n').length,
    matched: `${key}: ${command}`,
    title: '`hermes verify` runs commands from this repository',
    description: `${HERMES_RECIPE} lists ${commands.length} shell ${commands.length === 1 ? 'command' : 'commands'} that `
      + '`hermes verify` runs with your privileges. Hermes can suggest that step to the agent after it changes code.'
      + (risky ? ' The one shown downloads something, uses the network or runs code written into the command.' : ''),
    fix: `Read the commands in ${HERMES_RECIPE} before you run \`hermes verify\` or let the agent run it.`,
  }];
}

/**
 * A short `python -c` or `node -e` check. The code is there to read, so inline
 * code alone is not hidden code. It still counts if it can reach the network,
 * start a program or build code to run.
 */
const INLINE_RE = /\b(?:python[0-9.]*|node)\s+-[ce]\s/;

function isReadableCheck(command, isDangerous) {
  return command.length <= 300 && !INLINE_RISK_RE.test(command)
    && !isDangerous(command.replace(/\b(python[0-9.]*|node) +-[ce](?=\s)/g, '$1'));
}

function list(dir) {
  try { return fs.readdirSync(dir, { withFileTypes: true }); } catch { return []; }
}

function exists(target) {
  return lstat(target) !== undefined;
}
