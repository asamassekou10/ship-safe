/**
 * Skill / plugin native-binary helpers
 * =====================================
 *
 * Support code for the SKILL_BINARY_PAYLOAD, SKILL_DLL_SIDELOAD and
 * SKILL_OVERSIZED_FILE rules in AgenticSupplyChainAgent.
 *
 * Context: TrojanPony (Nov 2026) shipped fake Claude Code skills and plugins
 * carrying a signed updater that side-loads a malicious libcurl.dll. Scanners
 * that only read text missed it. Legitimate skills almost never contain native
 * executables, so a file-type check (by magic bytes, never by extension) is
 * both cheap and precise.
 *
 * Everything here is bounded: it reads at most a KB of any file for type
 * detection, never follows symlinks, and stops walking at fixed budgets.
 */

import fs from 'fs';
import path from 'path';
import { SKIP_DIRS, findUpwards, isTrustedRule } from './patterns.js';

// ── Bounds (keep a large monorepo fast) ──────────────────────────────────────
export const LIMITS = {
  maxDirs: 10_000,            // directories visited while looking for extension folders
  maxDepth: 12,               // directory depth from the scan root
  maxFilesPerRoot: 2_000,     // files examined inside one extension folder
  maxFilesTotal: 10_000,      // files examined across the whole scan
  maxScriptBytes: 256 * 1024, // text files read when looking for execution references
  maxScriptsPerRoot: 200,
  headerBytes: 1024,          // bytes read from the start of a candidate file
  oversizedBytes: 8 * 1024 * 1024,
};

/**
 * DLL names that Windows searches in the application directory before System32
 * and that real-world side-loading campaigns abuse. Deliberately short: each
 * entry is a name no skill has a reason to ship next to an executable.
 */
export const SIDELOAD_DLL_NAMES = new Set([
  'libcurl.dll',   // TrojanPony (Notepad++ updater GUP.exe)
  'version.dll',
  'winmm.dll',
  'dbghelp.dll',
  'dbgcore.dll',
  'uxtheme.dll',
  'dwmapi.dll',
  'cryptsp.dll',
  'msimg32.dll',
  'wtsapi32.dll',
]);

/** Subfolders of `.claude` that hold agent extensions (the rest, e.g. settings, is config). */
const CLAUDE_EXTENSION_SUBDIRS = new Set(['skills', 'plugins', 'commands', 'agents', 'hooks']);
/** Folders that are wholly agent extension space wherever they appear. */
const EXTENSION_ROOT_NAMES = new Set(['.cursor', '.codex', '.gemini']);
/** Plugin manifests that mark a `skills/` or `plugins/` directory as an agent extension folder. */
const PLUGIN_MANIFESTS = ['plugin.json', '.claude-plugin/plugin.json', 'marketplace.json', '.claude-plugin/marketplace.json'];

const SCRIPT_EXTENSIONS = new Set(['.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd', '.py', '.js', '.mjs', '.cjs', '.ts', '.rb', '.pl']);
const DOC_OR_CONFIG_EXTENSIONS = new Set(['.md', '.mdx', '.json', '.yml', '.yaml', '.toml']);
const EXEC_CONTEXT_RE = /\b(?:run|runs|exec|execute|executes|launch|launches|start|spawn|invoke|chmod|command|hooks?|postinstall|install)\b|^\s*[$>]|\.\/|\.\\/i;

// ── Magic bytes ──────────────────────────────────────────────────────────────

/**
 * Identify a native executable from the first bytes of a file.
 * `readAt(offset, length)` returns a Buffer (used only to confirm a PE header
 * that sits beyond the buffered header). Returns 'PE', 'ELF', 'Mach-O' or null.
 */
export function detectNativeBinary(header, readAt = () => null) {
  if (!header || header.length < 4) return null;

  // ELF: 7f 'E' 'L' 'F'
  if (header[0] === 0x7f && header[1] === 0x45 && header[2] === 0x4c && header[3] === 0x46) return 'ELF';

  // Mach-O thin: feedface / feedfacf (big endian), cefaedfe / cffaedfe (little endian)
  const be = header.readUInt32BE(0);
  if (be === 0xfeedface || be === 0xfeedfacf || be === 0xcefaedfe || be === 0xcffaedfe) return 'Mach-O';

  // Mach-O fat/universal: cafebabe / cafebabf (and byte-swapped bebafeca / bfbafeca).
  // cafebabe is also the Java class-file magic. Java's next field is a version >= 45;
  // a fat header's is an architecture count, always small.
  if (be === 0xcafebabe || be === 0xcafebabf) {
    if (header.length >= 8 && header.readUInt32BE(4) > 0 && header.readUInt32BE(4) < 45) return 'Mach-O';
    return null;
  }
  if (be === 0xbebafeca || be === 0xbfbafeca) {
    if (header.length >= 8 && header.readUInt32LE(4) > 0 && header.readUInt32LE(4) < 45) return 'Mach-O';
    return null;
  }

  // PE: 'MZ' alone matches stray text such as "MZ-100 notes". Require the PE\0\0
  // signature at e_lfanew (offset 0x3c), which every real PE has.
  if (header[0] === 0x4d && header[1] === 0x5a && header.length >= 0x40) {
    const lfanew = header.readUInt32LE(0x3c);
    if (lfanew < 0x40 || lfanew > 0x10000000) return null;
    const sig = lfanew + 4 <= header.length ? header.subarray(lfanew, lfanew + 4) : readAt(lfanew, 4);
    if (sig && sig.length === 4 && sig[0] === 0x50 && sig[1] === 0x45 && sig[2] === 0 && sig[3] === 0) return 'PE';
  }
  return null;
}

/** Classify a file by its first bytes. Returns the format label or null. */
function sniffFile(file, size) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const buf = Buffer.alloc(Math.min(LIMITS.headerBytes, size));
    const n = fs.readSync(fd, buf, 0, buf.length, 0);
    const readAt = (offset, length) => {
      try {
        const b = Buffer.alloc(length);
        return fs.readSync(fd, b, 0, length, offset) === length ? b : null;
      } catch { return null; }
    };
    return detectNativeBinary(buf.subarray(0, n), readAt);
  } catch {
    return null;
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* ignore */ } }
  }
}

// ── Glob matching (allowlist / ignore) ───────────────────────────────────────

/** Minimal gitignore-style glob to RegExp: `**`, `*`, `?`; everything else literal. */
export function globToRegExp(glob) {
  let out = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') { out += '(?:[^/]+/)*'; i += 2; } else { out += '.*'; i += 1; }
      } else out += '[^/]*';
    } else if (c === '?') out += '[^/]';
    else out += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${out}$`);
}

const MIN_REASON_LENGTH = 10;

/**
 * Load the binary allowlist and plain ignore globs from `.ship-safeignore`.
 *
 * Plain lines (existing behaviour) exclude a path from every scan. Allowlisting a
 * binary specifically uses an explicit form that REQUIRES a reason:
 *
 *   allow-binary: .claude/skills/vendor-tool/bin/helper -- vendored CLI, SHA256 pinned in lockfile
 *
 * An entry with a missing or too-short reason is not honoured; it is returned in
 * `rejected` so the finding can say why it still fires.
 */
export function loadBinaryAllowlist(rootPath) {
  const result = { ignore: [], allow: [], rejected: [] };
  const file = findUpwards(rootPath, '.ship-safeignore');
  if (!file) return result;
  let text;
  try { text = fs.readFileSync(file, 'utf-8'); } catch { return result; }

  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || !isTrustedRule('.ship-safeignore', line)) continue;
    const m = line.match(/^allow-binary:\s*(\S+)(?:\s+--\s*(.*))?$/i);
    if (m) {
      const pattern = m[1].replace(/^\.\//, '');
      const entry = { pattern, re: globToRegExp(pattern), reason: (m[2] || '').trim() };
      if (entry.reason.length >= MIN_REASON_LENGTH) result.allow.push(entry);
      else result.rejected.push(entry);
      continue;
    }
    if (/^allow-binary:/i.test(line)) continue;
    const p = line.endsWith('/') ? `**/${line}**` : line;
    result.ignore.push(globToRegExp(p), globToRegExp(`**/${p}`));
  }
  return result;
}

// ── Discovery ────────────────────────────────────────────────────────────────

function safeReaddir(dir) {
  try { return fs.readdirSync(dir, { withFileTypes: true }); } catch { return []; }
}

function hasPluginManifest(dir) {
  return PLUGIN_MANIFESTS.some(m => fs.existsSync(path.join(dir, m)));
}

/** A `skills/` or `plugins/` directory counts only if it holds SKILL.md or a plugin manifest. */
function isSkillOrPluginDir(dir) {
  if (hasPluginManifest(dir) || hasPluginManifest(path.dirname(dir))) return true;
  if (fs.existsSync(path.join(dir, 'SKILL.md'))) return true;
  for (const e of safeReaddir(dir)) {
    if (!e.isDirectory() || SKIP_DIRS.has(e.name)) continue;
    if (fs.existsSync(path.join(dir, e.name, 'SKILL.md')) || hasPluginManifest(path.join(dir, e.name))) return true;
  }
  return false;
}

/**
 * Walk the repo (bounded) and return the agent extension folders to inspect.
 * Returns { roots: string[], truncated: boolean }.
 */
export function findExtensionRoots(rootPath) {
  const roots = new Set();
  let dirs = 0;
  let truncated = false;
  const stack = [{ dir: rootPath, depth: 0 }];

  while (stack.length) {
    const { dir, depth } = stack.pop();
    if (++dirs > LIMITS.maxDirs) { truncated = true; break; }
    const base = path.basename(dir);

    if (EXTENSION_ROOT_NAMES.has(base)) { roots.add(dir); continue; }
    if (base === '.claude') {
      for (const e of safeReaddir(dir)) {
        if (e.isDirectory() && CLAUDE_EXTENSION_SUBDIRS.has(e.name)) roots.add(path.join(dir, e.name));
      }
      continue;
    }
    if ((base === 'skills' || base === 'plugins') && isSkillOrPluginDir(dir)) { roots.add(dir); continue; }
    if (depth >= LIMITS.maxDepth) continue;

    for (const e of safeReaddir(dir)) {
      if (!e.isDirectory() || e.isSymbolicLink()) continue;
      if (SKIP_DIRS.has(e.name)) continue;
      stack.push({ dir: path.join(dir, e.name), depth: depth + 1 });
    }
  }

  // Drop roots nested inside another root.
  const sorted = [...roots].sort();
  const kept = sorted.filter((r, i) => !sorted.some((o, j) => j !== i && r.startsWith(o + path.sep)));
  return { roots: kept, truncated };
}

/** List regular files under an extension root, bounded, never following symlinks. */
function listFiles(root, budget) {
  const files = [];
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    for (const e of safeReaddir(dir)) {
      if (e.isSymbolicLink()) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name !== 'node_modules' && e.name !== '.git') stack.push(full);
      } else if (e.isFile()) {
        if (files.length >= LIMITS.maxFilesPerRoot || budget.left <= 0) return { files, truncated: true };
        budget.left--;
        files.push(full);
      }
    }
  }
  return { files, truncated: false };
}

function lineReferences(line, name) {
  const idx = line.toLowerCase().indexOf(name.toLowerCase());
  if (idx < 0) return false;
  const before = idx === 0 ? ' ' : line[idx - 1];
  const after = line[idx + name.length] || ' ';
  return /[\s"'`(=/\\]/.test(before) && /[\s"'`);,&|]/.test(after);
}

/**
 * Scan the extension folders under rootPath.
 * Returns { binaries, oversized, truncated }; each binary entry is
 *   { file, rel, format, size, sideloadDlls: string[], referencedBy: {file, line}[] }.
 */
export function scanSkillBinaries(rootPath) {
  const { roots, truncated: walkTruncated } = findExtensionRoots(rootPath);
  const binaries = [];
  const oversized = [];
  const budget = { left: LIMITS.maxFilesTotal };
  let truncated = walkTruncated;

  for (const root of roots) {
    const { files, truncated: t } = listFiles(root, budget);
    if (t) truncated = true;

    const namesByDir = new Map();
    const scripts = [];
    const found = [];

    for (const file of files) {
      let size;
      try { size = fs.statSync(file).size; } catch { continue; }
      const dir = path.dirname(file);
      if (!namesByDir.has(dir)) namesByDir.set(dir, []);
      namesByDir.get(dir).push(path.basename(file).toLowerCase());

      if (size > LIMITS.oversizedBytes) oversized.push({ file, size });
      const ext = path.extname(file).toLowerCase();
      if (size <= LIMITS.maxScriptBytes && (SCRIPT_EXTENSIONS.has(ext) || DOC_OR_CONFIG_EXTENSIONS.has(ext))) scripts.push({ file, ext });

      if (size < 64) continue;
      const format = sniffFile(file, size);
      if (format) found.push({ file, format, size });
    }

    if (!found.length) continue;

    // Only read text files when this root actually holds a binary.
    const refs = new Map(found.map(b => [b.file, []]));
    for (const { file, ext } of scripts.slice(0, LIMITS.maxScriptsPerRoot)) {
      let text;
      try { text = fs.readFileSync(file, 'utf-8'); } catch { continue; }
      const lowered = text.toLowerCase();
      const isScript = SCRIPT_EXTENSIONS.has(ext);
      const lines = text.split('\n');
      for (const b of found) {
        const name = path.basename(b.file);
        if (file === b.file || !lowered.includes(name.toLowerCase())) continue;
        const list = refs.get(b.file);
        for (let i = 0; i < lines.length && list.length < 3; i++) {
          if (lineReferences(lines[i], name) && (isScript || EXEC_CONTEXT_RE.test(lines[i]))) {
            list.push({ file, line: i + 1 });
          }
        }
      }
    }

    for (const b of found) {
      const own = path.basename(b.file).toLowerCase();
      const siblings = namesByDir.get(path.dirname(b.file)) || [];
      binaries.push({
        ...b,
        rel: path.relative(rootPath, b.file).split(path.sep).join('/'),
        sideloadDlls: [...new Set(siblings.filter(n => SIDELOAD_DLL_NAMES.has(n) && n !== own))],
        referencedBy: refs.get(b.file),
      });
    }
  }

  return { binaries, oversized, truncated };
}
