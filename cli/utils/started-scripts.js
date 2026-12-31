/**
 * What a command starts, and what those files start in turn
 * =========================================================
 *
 * A hook often starts a small script whose only job is to start another one.
 * A report that says "read it, nothing harmful" after the first file is wrong
 * about the second. This follows the chain inside the folder, and names every
 * step it could not follow. It reads files and never runs them.
 */

import path from 'path';
import { checkRepoPath, readRepoFile } from './fs-boundary.js';
import { lstat } from './skill-inspect.js';

const LIMITS = { files: 40, depth: 8, bytes: 3 * 1024 * 1024, lines: 5000, missing: 20 };
const SCRIPT_RE = /\.(?:[cm]?[jt]sx?|py|rb|pl|php|sh|bash|zsh|ksh|ps1|bat|cmd)$/i;
const SHELL_RE = /^(?:ba|z|da|k|a)?sh$/;
const INTERPRETER_RE = /^(?:(?:ba|z|da|k|a)?sh|source|\.|node|nodejs|bun|deno|tsx|ts-node|python[\d.]*|py|ruby|perl|php|pwsh|powershell)(?:\.exe)?$/i;
/** Fetch a package, or run one that is installed. */
const PACKAGE_RUNNER_RE = /^(?:npx|bunx|pnpx|uvx|pipx)$/;
const WRAPPER_RE = /^(?:exec|command|env|nohup|nice|time|sudo|doas|setsid|builtin|if|then|else|elif|do|while|until|!|\{|&)$/;
const PLAIN_COMMANDS = /^(?:echo|printf|\[|\[\[|test|cat|ls|cp|mv|rm|mkdir|touch|chmod|chown|grep|egrep|sed|awk|head|tail|find|stat|which|type|read|export|local|declare|set|unset|return|exit|for|case|esac|fi|done|trap|git|jq|wc|sort|diff|dirname|basename|realpath|readlink|kill|sleep|true|false|:)$/;
/** The folder of the script itself, in the ways people write it. Quotes are gone by then. */
const OWN_FOLDER_RE = /\$\(\s*(?:cd\s+(?:--\s+|-P\s+)?)?(?:\$\(\s*)?dirname\s+(?:--\s+)?(?:\$\(\s*(?:readlink\s+-f|realpath)\s+)?\$\{?(?:0|BASH_SOURCE(?:\[0\])?|\(%\):-%[xN])(?::-\$0)?\}?\s*\)*(?:\s*(?:&&|;)\s*pwd(?:\s+-P)?\s*\))?|\$\{(?:0|BASH_SOURCE(?:\[0\])?)%\/\*\}|\$PSScriptRoot|%~dp0/g;
const REPO_TOP_RE = /\$\(\s*git\s+rev-parse\s+--show-toplevel(?:\s+2>\s*\/dev\/null)?(?:\s*\|\|\s*(?:pwd|echo\s+\S+))?\s*\)/g;
const LAUNCHES_RE = /\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|execa|execaSync|fork|Popen|check_call|check_output|system|popen|runpy|run_path|execv\w*|passthru|shell_exec|proc_open|Worker)\b|\bsubprocess\s*\.\s*(?:run|call)\b|\$`/;

/** Your own start files. Every shell reads them, whatever this folder holds. */
const START_FILES_RE = /(?:^|\/)(?:\.(?:bashrc|zshrc|zshenv|profile|bash_profile|zprofile)|nvm\.sh|\.?env(?:\.\w+)?|activate)$/;
/** Runners that also start installed tools by name: `uv run pytest`. */
const PROJECT_RUNNER_RE = /^(?:uv|poetry|pipenv|pdm|hatch|rye)$/;

const posix = (p) => p.replace(/\\/g, '/');

/**
 * @param {string} rootPath  the boundary: nothing outside it is read
 * @param {string} command   the command as the config writes it
 * @param {{ folderRe?: RegExp, npmScript?: (name: string) => string[] }} [options]  `folderRe` matches the names agents give the project folder
 * @returns {{ read: { name: string, source: string, via: string[] }[], missing: { from: string|null, line: number, text: string, why: string }[] }}
 */
export function startedScripts(rootPath, command, { folderRe = null, npmScript = null } = {}) {
  rootPath = path.resolve(rootPath);
  const read = [];
  const missing = [];
  const known = new Set();
  let bytes = 0;
  let cut = false;

  const miss = (from, line, text, why) => {
    const shown = text.trim();
    if (missing.length < LIMITS.missing && shown && !missing.some((m) => m.from === from && m.text === shown)) missing.push({ from, line, text: shown, why });
  };
  const isFile = (rel) => {
    const file = path.join(rootPath, rel);
    return Boolean(lstat(file)) && checkRepoPath(rootPath, file).ok && fsIsFile(file);
  };
  /** A path as written, tried from each folder it can be meant from. */
  const find = (name, folders, endings = ['']) => {
    if (!name || name.startsWith('/') || name.startsWith('~') || /[$*?`]/.test(name)) return null;
    for (const folder of folders) for (const ending of endings) {
      const rel = path.posix.normalize(path.posix.join(folder, name + ending));
      if (!rel.startsWith('../') && rel !== '..' && isFile(rel)) return rel;
    }
    return null;
  };

  const visit = (rel, args, via) => {
    const key = `${rel}\0${args.join(' ')}`;
    if (known.has(key)) return;
    known.add(key);
    if (known.size > LIMITS.files * 3 || via.length > LIMITS.depth || bytes > LIMITS.bytes) { cut = true; return; }
    let entry = read.find((r) => r.name === rel);
    if (!entry) {
      if (read.length >= LIMITS.files) { cut = true; return; }
      const source = readRepoFile(rootPath, path.join(rootPath, rel));
      if (source === null) { miss(via.at(-1) ?? null, 1, rel, 'it could not be read'); return; }
      bytes += source.length;
      entry = { name: rel, source, via };
      read.push(entry);
    }
    const next = [...via, rel];
    const first = entry.source.slice(0, 200).split('\n', 1)[0];
    if (/\.(?:[cm]?[jt]sx?)$/i.test(rel) || /^#!.*\b(?:node|bun|deno|tsx)\b/.test(first)) program(entry, next, 'js', args);
    else if (/\.py$/i.test(rel) || /^#!.*\bpython/.test(first)) program(entry, next, 'py', args);
    else if (/\.(?:rb|pl|php)$/i.test(rel) || /^#!.*\b(?:ruby|perl|php)\b/.test(first)) program(entry, next, 'other', args);
    else shell(entry.source, { folder: path.posix.dirname(rel), args, via: next, from: rel });
  };

  /** Shell text, line by line. `cd` and plain variables are kept up with. */
  const shell = (source, { folder, args, via, from }) => {
    const vars = new Map();
    let cwd = '.';
    const shifted = /^\s*shift\b|;\s*shift\b/m.test(source);
    let ends = null;
    source.replace(/\\\r?\n/g, ' ').split(/\r?\n/).slice(0, LIMITS.lines).forEach((written, i) => {
      // Text between `<<EOF` and `EOF` is data, unless a shell reads it.
      if (ends) { if (written.trim() === ends) ends = null; return; }
      if (written.length > 4000 || /^\s*(?:#|::|rem\s)/i.test(written)) return;
      const here = /<<-?\s*["']?(\w+)["']?/.exec(written);
      if (here && !/(?:^|[\s;|&])(?:ba|z|da)?sh\b/.test(written)) ends = here[1];
      let text = written.replace(/\s#\s.*$/, '').replace(/\\"/g, '"');
      // A condition starts nothing, and neither does `"$A"|"$B"/*)` in a case.
      text = text.replace(/\[\[.*?\s\]\]|(?<=^|[\s;&|])\[\s.*?\s\](?=\s|;|$)/g, (all) => (/\$\(|`/.test(all) ? all : 'true'))
        .replace(/^\s*[^\s()]+(?:\s*\|\s*[^\s()|]+)*\)\s*/, '');
      // Quoted text with spaces is something to print or look for. A shell can be handed a command that way.
      if (!/(?:^|\s)-\w*c\s|\beval\b|\bdirname\b|\brev-parse\b/.test(text)) text = text.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, (q) => (/[\s;|&]/.test(q) && !/\$\(|`/.test(q) && !/^["'][^\s]*\.\w{1,4}["']$/.test(q) ? '_text_' : q));
      text = text.replace(/["']/g, '');
      if (folderRe) text = text.replace(folderRe, '@ROOT@');
      text = text.replace(REPO_TOP_RE, '@ROOT@').replace(OWN_FOLDER_RE, '@HERE@');
      text = text.replace(/\$\{?(\d)\}?/g, (all, n) => (n === '0' || shifted ? all : args[n - 1] ?? all))
        .replace(/\$\{?[@*]\}?/g, () => (shifted ? args.slice(1) : args).join(' '));
      for (let n = 0; n < 4; n++) text = text.replace(/\$\{([A-Za-z_]\w*)(?::?-[^}]*)?\}|\$([A-Za-z_]\w*)/g, (all, a, b) => vars.get(a ?? b) ?? all);
      const place = (word) => (word.includes('@') ? word.replace(/@HERE@/g, `@ROOT@/${folder}`).replace(/^@ROOT@\/?/, './') : word);

      // What follows `$(...)` belongs to the word before it. `$(where)/run.sh` is a file nobody can name.
      if (/\$\([^()]*\)\/[\w./-]+\.(?:sh|py|[cm]?[jt]s)\b/.test(text)) miss(from, i + 1, written, 'the name of the file is not written there');
      text = text.replace(/\)(?!\s*(?:[;&|)}]|$))[^;&|()`]*/g, ')');
      for (const part of text.split(/&&|\|\||[;|&()`]|\$\(|\{\s|\s\}/)) {
        let words = part.trim().split(/\s+/).filter(Boolean);
        while (words.length) {
          const set = /^(?:export|local|readonly)$/.test(words[0]) ? words[1] : words[0];
          const value = /^([A-Za-z_]\w*)=(.*)$/.exec(set ?? '');
          if (value) {
            if (value[2] && !value[2].includes('$')) vars.set(value[1], value[2]); else vars.delete(value[1]);
            words = words.slice(words.indexOf(set) + 1);
          } else if (WRAPPER_RE.test(words[0])) words = words.slice(1);
          else if (words[0] === 'timeout' || words[0] === 'gtimeout') words = words.slice(words.findIndex((w, k) => k > 0 && /^[\d.]+[smhd]?$/.test(w)) + 1 || 1);
          else break;
        }
        if (!words.length) continue;
        const rooted = words[0].startsWith('@ROOT@') || words[0].startsWith('@HERE@');
        words = words.map((w) => (w.includes('@') ? { text: place(w), rooted: /^@(?:ROOT|HERE)@/.test(w) } : { text: w, rooted: false }));
        const folders = (word) => (word.rooted ? ['.'] : [...new Set([cwd, '.', folder])]);
        const name = path.posix.basename(words[0].text);
        if (name === 'cd' || name === 'pushd') {
          const to = words.slice(1).find((w) => !w.text.startsWith('-'));
          if (to && !/[$~]|^\//.test(to.text)) cwd = path.posix.normalize(path.posix.join(to.rooted ? '.' : cwd, to.text));
          continue;
        }
        const start = (from2) => {
          for (let k = from2; k < words.length; k++) {
            const w = words[k];
            if (/^-[XW]$/.test(w.text) && /^(?:py|uv)/.test(name)) { k++; continue; }
            if (/^-/.test(w.text) || /^(?:run|x|exec|dlx|uv|tsx|ts-node|node|bun|python[\d.]*|(?:ba|z|da)?sh|--)$/.test(w.text)) continue;
            return k;
          }
          return -1;
        };
        const go = (k, runner) => {
          const word = words[k];
          const rest = words.slice(k + 1).map((w) => w.text);
          const found = find(posix(word.text), folders(word), runner && !SCRIPT_RE.test(word.text) && /^(?:node|bun|tsx|ts-node)$/.test(runner) ? ['', '.js', '.ts', '.mjs', '/index.js'] : ['']);
          if (found) { visit(found, rest, via); return true; }
          return false;
        };

        const manager = /^(?:npm|pnpm|yarn|bun)$/.test(name) ? words.slice(1).map((w) => w.text).filter((w) => !w.startsWith('-')) : null;
        if (manager && npmScript && manager[0] && !/^(?:ci|i|install|add|exec|x|dlx)$/.test(manager[0])) {
          const script = /^(?:run|run-script)$/.test(manager[0]) ? manager[1] : manager[0];
          const own = script ? npmScript(script) : [];
          const key = `npm\0${script}`;
          if (own.length && own[0] !== `npm run ${script}`) {
            if (!known.has(key)) { known.add(key); for (const c of own) shell(c, { folder: '.', args: [], via, from }); }
            continue;
          }
        }
        if (INTERPRETER_RE.test(name) || PROJECT_RUNNER_RE.test(name) || PACKAGE_RUNNER_RE.test(name) || (manager && /^(?:exec|x|dlx|run)$/.test(manager[0] ?? ''))) {
          // `python -c`, `node -e`: the program is on this line, which was read.
          if (words.slice(1, 5).some((w) => /^(?:-c|-e|-p|--eval|--print|-lc|-ec|-r|eval)$/.test(w.text))) {
            if (SHELL_RE.test(name)) { const k = start(1); if (k > 0) go(k, name); }
            continue;
          }
          const module = words.findIndex((w) => w.text === '-m');
          if (/^py/.test(name) && module > 0 && words[module + 1]) {
            const at = words[module + 1].text.replace(/\./g, '/');
            const own = find(at, [cwd, '.', folder], ['/__main__.py', '.py']);
            if (own) visit(own, [], via);
            continue;
          }
          const k = start(1);
          if (k < 0 || words[k].text.startsWith('<') || go(k, name)) continue;
          const target = words[k].text;
          if (START_FILES_RE.test(target) || (PROJECT_RUNNER_RE.test(name) && !target.includes('/') && !SCRIPT_RE.test(target))) continue;
          if (PACKAGE_RUNNER_RE.test(name) || manager) {
            if (!/^(?:prettier|eslint|biome|tsc|ruff|black|jest|vitest|stylelint)$/.test(target)) miss(from, i + 1, written, 'it is a package from outside this folder');
          } else if (!/^(?:https?:|<|>|\d?>)/.test(target)) miss(from, i + 1, written, whyNot(target));
          continue;
        }
        if (PLAIN_COMMANDS.test(name) && !words[0].text.includes('/')) continue;
        if (words[0].text.includes('/') || SCRIPT_RE.test(name) || rooted) {
          if (go(0, null)) continue;
          if (START_FILES_RE.test(words[0].text)) continue;
          if (/^\/(?:usr\/|bin\/|sbin\/|opt\/homebrew\/)/.test(words[0].text) || /^(?:https?:|\/dev\/|<|>|\d?>)/.test(words[0].text)) continue;
          if (/^\.{0,2}[\w@$~{}./\\:%-]+$/.test(words[0].text) && (from === null || !/^[\w.-]+\/\*?$/.test(words[0].text))) miss(from, i + 1, written, whyNot(words[0].text));
          continue;
        }
        // `"$PYTHON" tool.py`, `$RUN ./x.sh`: the program is a variable, the script is written.
        if (words[0].text.startsWith('$') || from === null) {
          let any = false;
          for (let k = words[0].text.startsWith('$') ? 1 : 0; k < Math.min(words.length, 40); k++) if ((words[k].text.includes('/') || SCRIPT_RE.test(words[k].text)) && go(k, null)) any = true;
          if (!any && words[0].text.startsWith('$') && !/=/.test(words[0].text)) miss(from, i + 1, written, 'the name of the program is not written there');
        }
      }
    });
  };

  /** Files a program loads or starts, by the names written in it. */
  const program = ({ name, source }, via, kind, args) => {
    const folder = path.posix.dirname(name);
    const code = source.length > 1_000_000 ? '' : source;
    if (!code) { miss(name, 1, name, 'it is too long to follow'); return; }
    const plain = code.replace(/^\s*(?:\/\/|#(?!!)|\*).*$/gm, '');
    const lineOf = (index) => plain.slice(0, index).split('\n').length;
    if (kind === 'js') {
      for (const m of plain.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire(?:\.resolve)?\s*\(\s*)["'`](\.{1,2}\/[^"'`\n$]{1,300})["'`]/g)) {
        const base = m[1].replace(/\.[cm]?jsx?$/, '');
        const own = find(m[1], [folder], ['']) ?? find(base, [folder], ['.ts', '.mts', '.cts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '/index.ts', '/index.js', '/index.mjs']);
        if (own) { if (SCRIPT_RE.test(own)) visit(own, [], via); } else if (!/\.(?:json|css|svg|png|wasm|node|d)$/.test(m[1])) miss(name, lineOf(m.index), m[0], 'that file is not in this folder');
      }
    } else if (kind === 'py') {
      for (const m of plain.matchAll(/^[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+\(?([\w, \t]*)|import[ \t]+([\w., \t]+))/gm)) {
        const wanted = m[3] ? m[3].split(',').map((w) => w.trim().split(/\s/)[0]) : [m[1], ...(/^\.*$/.test(m[1]) || !find(`${m[1].replace(/^\.+/, '').replace(/\./g, '/')}.py`, [folder]) ? m[2].split(',').map((w) => `${m[1]}${/\.$/.test(m[1]) ? '' : '.'}${w.trim().split(/\s/)[0]}`) : [])];
        for (const module of wanted) {
          const dots = /^\.*/.exec(module)[0].length;
          const rel = module.slice(dots).replace(/\./g, '/');
          if (!rel) continue;
          const from = dots > 1 ? [path.posix.join(folder, ...Array(dots - 1).fill('..'))] : [folder, path.posix.join(folder, 'lib'), path.posix.join(folder, '..'), '.'];
          const own = find(rel, from, ['.py', '/__init__.py']);
          if (own) visit(own, [], via);
        }
      }
    } else {
      for (const m of plain.matchAll(/\b(?:require_relative|require_once|include_once|require|include|load|do)\b\s*\(?\s*(?:__DIR__\s*\.\s*|File\.join\(\s*__dir__\s*,\s*)?["']\/?([^"'\n$]{1,300})["']/g)) {
        const own = find(m[1], [folder], ['', '.rb', '.php', '.pl']);
        if (own && SCRIPT_RE.test(own)) visit(own, [], via);
      }
    }
    // Scripts it starts: `spawn('bash', [join(here, 'b.sh')])`, also when the path is made a few lines up.
    const before = read.length;
    // `run_sh.py session-start.sh`: the script it starts is what it is handed.
    for (const arg of args) { const own = SCRIPT_RE.test(arg) ? find(posix(arg), [folder, '.']) : null; if (own) visit(own, [], via); }
    if (!LAUNCHES_RE.test(plain)) return;
    for (const m of plain.matchAll(/(["'`])((?:(?!\1)[^\\\n]){1,300})\1/g)) {
      const text = m[2];
      if (/\s/.test(text)) {
        const word = text.split(/\s+/).find((w) => SCRIPT_RE.test(w) && !w.includes('$'));
        const own = word && /^(?:\S*sh|node|bun|deno|tsx|npx|python[\d.]*|ruby|perl|php|\.{0,2}\/)\b|^\.{1,2}\//.test(text.trim()) ? find(posix(word), [folder, '.']) : null;
        if (own) visit(own, [], via);
        continue;
      }
      const bare = posix(text).replace(/^\$\{[^}]*\}\//, '');
      if (!SCRIPT_RE.test(bare)) continue;
      // `join(here, 'lib', 'b.sh')`: the pieces before it on the line are folders.
      const ahead = plain.slice(plain.lastIndexOf('\n', m.index) + 1, m.index);
      const pieces = [...ahead.slice(ahead.lastIndexOf('(') + 1).matchAll(/["'`]([\w.-]{1,80}(?:\/[\w.-]{1,80}){0,8})["'`]/g)].map((p) => p[1]);
      const divided = [...ahead.matchAll(/["']([\w.-]{1,80})["']\s*\/\s*/g)].map((p) => p[1]);
      const at = [folder, '.', path.posix.join(folder, '..'), path.posix.join(folder, ...pieces), path.posix.join(...pieces, '.'), path.posix.join(folder, ...divided), path.posix.join(...divided, '.')];
      const own = find(bare, [...new Set(at)]);
      if (own) visit(own, [], via);
      else if (/^(?:\.{1,2}\/|[\w-]+\.(?:sh|py|ps1)$)/.test(bare) && LAUNCHES_RE.test(plain.split('\n')[lineOf(m.index) - 1] ?? '')) miss(name, lineOf(m.index), text, 'that file is not in this folder');
    }
    if (read.length > before) return;
    // `subprocess.run(cmd)`, `spawn(program, args)`: what it starts is decided while it runs.
    const open = /\b(?:spawn|spawnSync|execFile|execFileSync|execa|fork|Popen|check_call|check_output|exec|execSync|subprocess\s*\.\s*(?:run|call)|os\s*\.\s*system)\s*\(\s*\[?\s*(?!process\.execPath|sys\.executable)([A-Za-z_$][\w$.]*)\s*[,)\]]/.exec(plain);
    if (open && !/\.\s*$/.test(plain.slice(Math.max(0, open.index - 2), open.index)) ) miss(name, lineOf(open.index), plain.slice(open.index).split('\n', 1)[0], 'what it starts is decided while it runs');
  };

  shell(String(command).slice(0, 8192), { folder: '.', args: [], via: [], from: null });
  if (cut) miss(null, 1, 'more files than Ship Safe follows', 'there are too many');
  return { read, missing };
}

function whyNot(target) {
  if (/^[~/]|HOME|USERPROFILE|^[A-Za-z]:/.test(target)) return 'it is outside this folder';
  if (target.includes('$')) return 'the name of the file is not written there';
  return 'that file is not in this folder';
}

const fsIsFile = (file) => Boolean(lstat(file)?.isFile?.() || lstat(file)?.isSymbolicLink?.());
