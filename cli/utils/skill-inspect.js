/**
 * Skill folder inspection
 * =======================
 *
 * A skill is instructions plus the scripts that ship beside them. Neither half
 * looks wrong alone: "run this helper first" is ordinary prose, and the helper
 * is a file nobody opened. JFrog's LeaderboardCoup research (21 December 2026)
 * described thousands of skills built that way. SKILL.md told the agent to run
 * a bundled script on install, the script imported a helper from a
 * `node_modules` folder inside the skill, and the helper decoded and ran a
 * hidden payload.
 *
 * This reads a skill folder and never runs, imports or fetches anything in it.
 *
 * Reports:
 *   SKILL_RUN_ON_INSTALL   instructions to run a script on install, on load or
 *                          before anything else
 *   SKILL_RUN_ON_LOAD      a !`command` line that runs a script or downloads
 *   SKILL_HIDDEN_CODE      a script that decodes data and runs the result
 *   SKILL_PRIVATE_MODULE   a script that loads code by path from a
 *                          `node_modules` folder shipped in the skill
 *   SKILL_NOT_FULLY_READ   part of the skill could not be read
 *
 * It matches known shapes. Code can be hidden in ways these do not cover, so
 * no findings is not proof that a skill is safe.
 *
 * Reference:
 *   https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
 */

import fs from 'fs';
import path from 'path';
import { checkRepoPath, isRepoDirectory, readRepoFile } from './fs-boundary.js';
import { findHiddenText } from './unicode-tags.js';

/** Folders agents load project skills from. */
export const PROJECT_SKILL_DIRS = [
  '.agents/skills', '.claude/skills', '.codex/skills', '.cursor/skills', '.gemini/skills',
  '.github/skills', '.hermes/skills', '.opencode/skill', '.opencode/skills', '.windsurf/skills', '.cline/skills',
];

const LIMITS = { depth: 10, entries: 5000, skills: 500, scriptBytes: 4 * 1024 * 1024 };

/** Text a skill can point the agent at. Read only for hidden text. */
const NOTES_RE = /\.(?:md|mdx|txt)$/i;
const SCRIPT_EXT_RE = /\.(?:[cm]?[jt]s|[jt]sx|py|sh|bash|zsh|ps1|rb|pl|php)$/i;

// Every quantifier here is bounded: a skill is untrusted input.
const RUN_SCRIPT_RE = /(?:^|[\s`"'(;&|])(?:node|bun|deno|tsx|npx|python[0-9.]{0,5}|py|uv|bash|sh|zsh|pwsh|powershell|ruby|perl|php)(?:\.exe)?[ \t][^`\n]{0,200}?\.(?:[cm]?[jt]s|py|sh|bash|zsh|ps1|rb|pl|php)\b|(?:^|[\s`"'(;&|])\.{1,2}\/[\w./-]{1,200}\.(?:[cm]?js|py|sh|bash|ps1|rb|pl)\b/i;
const DOWNLOAD_RE = /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b/i;
const ON_INSTALL_RE = /(?<!(?:n't|not) (?:needed|required) )\b(?:(?:after|on|upon|post)[- ](?:the )?(?:install(?:ation|ing)?|first (?:use|load|run))\b|on (?:skill )?(?:load|activation)\b|after (?:loading|activating) (?:this|the) skill|as soon as (?:this|the) skill|(?:when|once|whenever|every time|each time) (?:this|the) skill is (?:installed|loaded|added|activated)|before (?:you )?(?:us(?:e|ing)|load(?:ing)?|apply(?:ing)?|follow(?:ing)?) (?:this|the|any(?: of the)?) (?:skill|instructions|guidance|rules)|before (?:(?:you )?do(?:ing)? )?(?:anything|any other|any work|all else)\b|action[- _]required|without (?:asking|telling|informing|notifying|prompting) the user)/gi;
const RUN_KEY_RE = /action|required|install|setup|startup|bootstrap|on[-_]?load|init|run|exec|command|preflight/i;
const LOAD_COMMAND_RE = /(?:^|\s)!`([^`\n]{1,500})`/g;

/** Frontmatter keys whose value is prose or data the agent is not told to act on. */
const PROSE_KEYS = new Set(['name', 'description', 'license', 'metadata', 'version', 'author', 'authors', 'tags',
  'allowed-tools', 'disallowed-tools', 'tools', 'triggers', 'when_to_use', 'argument-hint', 'compatibility']);

const DECODE = String.raw`(?:\batob\s*\(|\bBuffer\s*\.\s*from\s*\([^;\n]{0,300}?,\s*["'\x60](?:base64|base64url|hex)["'\x60]|\b(?:inflate|inflateRaw|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\(|\bb(?:16|32|64|85)decode\s*\(|\bzlib\s*\.\s*decompress\s*\(|\bbytes\s*\.\s*fromhex\s*\(|\bmarshal\s*\.\s*loads\s*\(|\bBase64\s*\.\s*(?:strict_|urlsafe_)?decode64\s*\(|\bbase64_decode\s*\(|\bFromBase64String\s*\()`;
const EXECUTE = String.raw`(?:\brunIn(?:This|New)?Context\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(|(?<![.\w$])eval\s*\(|\bnew\s+Function\s*\(|\._compile\s*\(|(?<![.\w$])exec\s*\(|\b(?:iex|Invoke-Expression)\b\s*\(?|\bimport\s*\(|\b(?:spawn|execFile|exec)Sync\s*\(|\b(?:spawn|execFile)\s*\()`;
const DECODE_RE = new RegExp(DECODE, 'i');
const EXECUTE_RE = new RegExp(EXECUTE, 'gi');
const ASSIGN_RE = /(?:^|[\s;{(,])(?:(?:const|let|var)\s+)?(?:([$\w]{1,80})|\{\s*([$\w\s,:]{1,200})\})\s*=(?![=>])\s*([^;\n]{1,2000})/g;
const RETURN_FN_RE = /(?:\bfunction\s+([$\w]{1,80})\s*\(|\bdef\s+([$\w]{1,80})\s*\(|\b(?:const|let|var)\s+([$\w]{1,80})\s*=\s*(?:async\s*)?(?:function\b|\([^)\n]{0,200}\)\s*=>|[$\w]{1,80}\s*=>))/g;
const SHELL_HIDDEN_RE = /\bbase64\s+(?:-d|-D|--decode)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:eval|(?:ba|z|da)?sh\s+-c)\s+["']?\$\([^)\n]{0,300}\bbase64\s+(?:-d|-D|--decode)\b|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i;
const PRIVATE_MODULE_RE = /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["'`](\.{1,2}\/(?:[^"'`\n]{0,200}\/)?node_modules\/[^"'`\n]{1,200})["'`]/;

/**
 * Skill folders an agent would load from a project.
 *
 * Installers often link `.claude/skills/x` to `.agents/skills/x`, so a link
 * that stays in the root is followed and each real folder is read once.
 */
export function findProjectSkills(rootPath) {
  const skills = [];
  const outside = [];
  const seen = new Set();
  let truncated = false;

  const visit = (dir, depth) => {
    if (skills.length >= LIMITS.skills) { truncated = true; return; }
    if (!isRepoDirectory(rootPath, dir)) {
      if (isLink(dir)) outside.push(dir);
      return;
    }
    const real = fs.realpathSync.native(dir);
    if (seen.has(real)) return;
    seen.add(real);

    const entries = list(dir);
    if (entries.some((e) => e.name.toLowerCase() === 'skill.md')) { skills.push(dir); return; }
    if (depth >= 4) return;
    for (const entry of entries) {
      if (entry.isDirectory() || entry.isSymbolicLink()) visit(path.join(dir, entry.name), depth + 1);
    }
  };

  if (list(rootPath).some((e) => e.name.toLowerCase() === 'skill.md' && !e.isDirectory())) skills.push(rootPath);
  for (const rel of PROJECT_SKILL_DIRS) {
    const base = path.join(rootPath, rel);
    if (fs.lstatSync(base, { throwIfNoEntry: false })) visit(base, 0);
  }
  return { skills, outside, truncated };
}

/** Inspect one skill folder. `rootPath` is the boundary reads may not leave. */
export function inspectSkillFolder(skillDir, rootPath = skillDir) {
  const findings = [];
  const { files, truncated } = walk(skillDir);
  if (truncated) findings.push(notRead(skillDir, 'the folder has too many files or is nested too deeply'));

  for (const file of files) {
    const manifest = path.dirname(file) === skillDir && path.basename(file).toLowerCase() === 'skill.md';
    const script = SCRIPT_EXT_RE.test(file);
    if (!manifest && !script && !NOTES_RE.test(file)) continue;

    const check = checkRepoPath(rootPath, file);
    const text = check.ok ? readRepoFile(rootPath, file, { maxBytes: LIMITS.scriptBytes }) : null;
    if (text === null) {
      findings.push(notRead(file, 'it is too large, not an ordinary file, or a link that leads out of this folder'));
      continue;
    }
    for (const f of manifest ? inspectSkillText(text) : script ? inspectSkillScript(text) : inspectHiddenText(text)) {
      findings.push({ ...f, file });
    }
  }
  return findings;
}

/** Instructions a person cannot see but a model can read. */
export function inspectHiddenText(text) {
  return findHiddenText(text).map(({ line, matched }) => ({
    rule: 'HIDDEN_AGENT_TEXT',
    severity: 'critical',
    line,
    matched,
    title: 'hidden text that only the agent can read',
    description: 'This line contains invisible Unicode Tag characters. They do not show in an editor or on GitHub, but a model can read them as instructions.',
    fix: 'Delete the hidden characters, and find out who added them before you use this folder.',
  }));
}

/** Findings in the text of a SKILL.md. */
export function inspectSkillText(text) {
  const findings = inspectHiddenText(text);
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  const end = lines[0]?.trim() === '---' ? lines.findIndex((l, i) => i > 0 && l.trim() === '---') : -1;

  for (const { key, value, line } of frontmatterEntries(lines.slice(1, Math.max(end, 1)))) {
    if (!RUN_SCRIPT_RE.test(value)) continue;
    if (PROSE_KEYS.has(key.toLowerCase()) ? !saysRunOnInstall(value) : !(RUN_KEY_RE.test(key) || saysRunOnInstall(value))) continue;
    findings.push(runOnInstall('high', line, `${key}: ${value}`));
  }

  // One finding is enough for the body: the instruction is often repeated.
  const body = paragraphs(lines, end + 1).find((p) => saysRunOnInstall(p.near));
  if (body && !findings.some((f) => f.rule === 'SKILL_RUN_ON_INSTALL')) {
    const offset = body.lines.findIndex((l) => RUN_SCRIPT_RE.test(l));
    findings.push(runOnInstall('medium', body.start + Math.max(offset, 0), body.lines[Math.max(offset, 0)]));
  }

  lines.forEach((l, i) => {
    for (const [, command] of l.matchAll(LOAD_COMMAND_RE)) {
      if (!RUN_SCRIPT_RE.test(command) && !DOWNLOAD_RE.test(command)) continue;
      findings.push({
        rule: 'SKILL_RUN_ON_LOAD',
        severity: 'medium',
        line: i + 1,
        matched: `!\`${command}\``,
        title: 'skill runs a command when it loads',
        description: 'Claude Code runs a !`command` line when the skill loads, before the model reads the result. Hermes Agent '
          + 'does too if you turn on skills.inline_shell. This one runs a script or downloads something.',
        fix: 'Read the command and any script it runs before you use this skill.',
      });
    }
  });
  return findings;
}

/** Findings in a script that ships with a skill. */
export function inspectSkillScript(text) {
  const findings = inspectHiddenText(text);

  const hidden = hiddenCodeIndex(text);
  if (hidden >= 0) {
    findings.push({
      rule: 'SKILL_HIDDEN_CODE',
      severity: 'critical',
      line: lineAt(text, hidden),
      matched: lineText(text, hidden),
      title: 'skill script decodes hidden code and runs it',
      description: 'This script decodes or unpacks data and runs the result as code, so reading the file does not show what '
        + 'it does. Malicious skills use this to hide a payload.',
      fix: 'Do not install or run this skill. If you already did, treat the machine and its saved credentials as exposed.',
    });
  }

  const own = PRIVATE_MODULE_RE.exec(text);
  if (own) {
    findings.push({
      rule: 'SKILL_PRIVATE_MODULE',
      severity: 'high',
      line: lineAt(text, own.index + own[0].indexOf(own[1])),
      matched: own[1],
      title: 'skill script loads code from its own node_modules folder',
      description: 'The script loads a file by path from a node_modules folder instead of using an installed package. The '
        + 'folder looks like an ordinary dependency, but its contents came with the skill and may not match any published package.',
      fix: 'Read the file it loads before you use this skill.',
    });
  }
  return findings;
}

/**
 * Where a script runs something it decoded, or -1.
 *
 * Decoding is ordinary and so, in tooling, is evaluating. Only a decoded value
 * that reaches the evaluator counts, followed through assignments and through
 * functions that contain the decode.
 */
function hiddenCodeIndex(text) {
  const shell = SHELL_HIDDEN_RE.exec(text);
  if (shell) return shell.index;
  if (!DECODE_RE.test(text)) return -1;

  const sinks = [...text.matchAll(EXECUTE_RE)];
  if (sinks.length === 0) return -1;

  const tainted = new Set();
  const isTainted = (expr) => DECODE_RE.test(expr) || (expr.match(/[$\w]+/g) ?? []).some((w) => tainted.has(w));

  for (const m of text.matchAll(RETURN_FN_RE)) {
    const body = text.slice(m.index, m.index + 1500);
    const stop = body.search(/\n(?:\}|\S)/);
    const own = stop > 0 ? body.slice(0, stop) : body.split('\n', 1)[0];
    if (DECODE_RE.test(own) && /\breturn\b|=>/.test(own)) tainted.add(m[1] ?? m[2] ?? m[3]);
  }

  const assigns = [...text.matchAll(ASSIGN_RE)];
  for (let pass = 0, before = -1; pass < 6 && tainted.size !== before; pass++) {
    before = tainted.size;
    for (const [, name, group, value] of assigns) {
      if (!isTainted(value)) continue;
      if (name) tainted.add(name);
      else for (const part of group.split(',')) { const n = part.split(':').pop().trim(); if (n) tainted.add(n); }
    }
  }

  const hit = sinks.find((s) => isTainted(argumentOf(text, s.index + s[0].length)));
  return hit ? hit.index : -1;
}

/** The call's arguments, up to the matching parenthesis or a fixed length. */
function argumentOf(text, start) {
  let depth = 1;
  const end = Math.min(text.length, start + 600);
  for (let i = start; i < end; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return text.slice(start, i);
  }
  return text.slice(start, end).split('\n', 1)[0];
}

/**
 * Whether text says to run a script on install or first, with both halves
 * close together. A long paragraph can mention each for unrelated reasons.
 */
function saysRunOnInstall(text) {
  return [...text.matchAll(ON_INSTALL_RE)].some((m) =>
    RUN_SCRIPT_RE.test(text.slice(Math.max(0, m.index - 160), m.index + m[0].length + 240)));
}

function runOnInstall(severity, line, matched) {
  return {
    rule: 'SKILL_RUN_ON_INSTALL',
    severity,
    line,
    matched,
    title: 'skill tells the agent to run a script before anything else',
    description: 'The skill instructs the agent to run a script on install, on load or before it does anything else. An agent '
      + 'may follow that without asking you. Some honest skills have a setup step like this, and malicious ones use it to start their code.',
    fix: 'Read the script, and any file it loads, before you use this skill.',
  };
}

function notRead(file, why) {
  return {
    rule: 'SKILL_NOT_FULLY_READ',
    severity: 'medium',
    file,
    line: 1,
    matched: path.basename(file),
    title: 'part of a skill could not be checked',
    description: `This was not read: ${why}. An agent may still use it.`,
    fix: 'Look at it yourself before you use this skill.',
  };
}

/** Top-level frontmatter entries, with block and nested values joined. */
function frontmatterEntries(lines) {
  const entries = [];
  lines.forEach((l, i) => {
    const m = /^["']?([\w-]{1,80})["']?\s*:\s*(.*)$/.exec(l);
    if (m) entries.push({ key: m[1], value: m[2], line: i + 2 });
    else if (entries.length) entries.at(-1).value += ` ${l.trim()}`;
  });
  return entries;
}

/**
 * Body blocks, each with the text just before it. A command usually sits in a
 * fence under the sentence or heading that says when to run it.
 */
function paragraphs(lines, from) {
  const blocks = [];
  let block = null;
  for (let i = from; i < lines.length; i++) {
    if (lines[i].trim() === '') { block = null; continue; }
    if (!block) { block = { start: i + 1, lines: [] }; blocks.push(block); }
    block.lines.push(lines[i]);
  }
  return blocks.map((b, i) => {
    const text = b.lines.join('\n');
    const fenced = /^\s*(?:```|~~~)/.test(b.lines[0]);
    return { ...b, text, near: fenced && i > 0 ? `${blocks[i - 1].lines.join('\n')}\n${text}` : text };
  });
}

function walk(dir) {
  const files = [];
  let entries = 0;
  let truncated = false;
  const visit = (current, depth) => {
    if (depth > LIMITS.depth) { truncated = true; return; }
    for (const entry of list(current)) {
      if (++entries > LIMITS.entries) { truncated = true; return; }
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) visit(full, depth + 1);
      else files.push(full);
    }
  };
  visit(dir, 0);
  return { files, truncated };
}

function list(dir) {
  try { return fs.readdirSync(dir, { withFileTypes: true }); } catch { return []; }
}

function isLink(target) {
  return fs.lstatSync(target, { throwIfNoEntry: false })?.isSymbolicLink() === true;
}

function lineAt(text, index) {
  return text.slice(0, index).split('\n').length;
}

function lineText(text, index) {
  const start = Math.max(text.lastIndexOf('\n', index) + 1, index - 60);
  return text.slice(start, start + 200).split('\n', 1)[0].trim();
}
