/**
 * Programs written inside a command: `node -e "..."`, `python -c "..."`
 * =====================================================================
 *
 * Inline code is not proof of harm. Large plugins use it to find their own
 * folder. The code is there to read, so it is read: what counts is whether it
 * uses the network, takes keys, or decodes something and runs it.
 */

import { inspectSkillScript } from './skill-inspect.js';

const INLINE_RE = /(?:^|[\s;|&(`'"/\\])((?:node|nodejs|bun)(?:\.exe)?\s+(?:-\S+\s+)*?(?:-e|-p|-pe|--eval|--print)|deno\s+eval|python[0-9.]*(?:\.exe)?\s+(?:-\S+\s+)*?-[a-zA-Z]*c|(?:perl|ruby)(?:\.exe)?\s+(?:-\S+\s+)*?-[a-zA-Z]*e|php(?:\.exe)?\s+(?:-\S+\s+)*?-r)(?=[\s"'=]|$)/;

const NETWORK_RE = /(?<![.\w$])fetch\s*\(|\b(?:require|import)\s*\(?\s*\\?["'](?:node:)?(?:https?|http2|net|tls|dgram|dns|axios|node-fetch|undici|ws)\\?["']|\burlopen\b|\burllib\b|\b(?:requests|httpx|aiohttp)\b|\bsocket\b|\bNet::HTTP\b|\bopen-uri\b|\bLWP\b|\bIO::Socket\b|\b(?:file_get_contents|fsockopen|curl_exec)\s*\(|\bimport\s*\(\s*\\?["']https?:/;
const DECODES_RE = /\batob\b|\bbase64\b|\bb64decode\b|\bunhexlify\b|\bdecode64\b|\bfromhex\b|["']hex\\?["']|\b(?:inflate|gunzip|brotliDecompress)\w*\b|fromCharCode\s*(?:\.\s*apply|\(\s*(?:\.\.\.|(?:\d+\s*,\s*){3}))|(?:\\+x[0-9a-f]{2}){4}|(?:\\+u00[0-9a-f]{2}){4}/i;
const EVALUATES_RE = /(?<![.\w$])(?:eval|exec)\s*\((?!\s*\)|sync)|\bnew\s+Function\s*\(|\bFunction\s*\(\s*\\?["'`]|\brunIn(?:This|New)?Context\s*\(|\b_compile\s*\(/;
/** Hands a shell a text that is not written there. */
const RUNS_UNKNOWN_RE = /\b(?:execSync|os\.system|os\.popen|getoutput|check_output)\s*\(\s*(?!["'`\\[\s])|\bchild_process\b[^;]{0,40}\.exec\s*\(\s*(?!["'`\\\s])/;
const LOCAL_RE = /\b(?:localhost|127\.0\.0\.1|\[?::1\]?|0\.0\.0\.0)\b/;

/** The command without its inline program, and that program. Null when there is none. `after` is what follows it. */
export function splitInline(command) {
  const match = INLINE_RE.exec(command);
  if (!match) return null;
  const at = match.index + match[0].length;
  const rest = command.slice(at);
  // The program is one quoted text. What stands after it is another command.
  const quoted = /^[=\s]*(?:"(?:[^"\\]|\\[\s\S])*"|'[^']*')/.exec(rest)?.[0] ?? rest;
  return {
    // Text handed to an inline program is its input. It is not run.
    before: command.slice(0, match.index + match[0].length - match[1].length).replace(/\|\s*(?:\S*\/)?$/, '; '),
    code: quoted,
    after: rest.slice(quoted.length),
  };
}

/**
 * The command with `powershell -EncodedCommand <base64>` written out. Windows
 * hooks use that form to get around quoting, so what counts is what it says.
 * Text that does not decode to a readable command is left as it is.
 */
export function decodePowershell(command) {
  return command.replace(/(\b(?:powershell|pwsh)(?:\.exe)?\b[^\n;|&]*?)\s-e(?:c|n|nc|nco\w*)?\s+["']?([A-Za-z0-9+/]{16,}={0,2})["']?/gi, (all, program, code) => {
    const text = Buffer.from(code, 'base64').toString('utf16le').trim();
    return text && /^[\t\r\n\x20-\x7e]+$/.test(text) ? `${program} -Command ${text}` : all;
  });
}

/** Whether inline code does something a reader should be stopped for. */
export function inlineIsHarmful(code) {
  const plain = code.replace(/\\(["'`$])/g, '$1');
  if (DECODES_RE.test(plain) || EVALUATES_RE.test(plain) || RUNS_UNKNOWN_RE.test(plain)) return true;
  if (NETWORK_RE.test(plain) && !(LOCAL_RE.test(plain) && !/https?:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?:[:/"'`\\\s]|$))/.test(plain))) return true;
  return inspectSkillScript(plain, 'inline.js').some((f) => f.severity === 'critical' || f.rule === 'SKILL_REMOTE_INSTALL');
}
