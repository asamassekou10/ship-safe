/**
 * Harmful instructions in a skill
 * ===============================
 *
 * `scan-skill` and `trust` read these the same way, so a skill that one calls
 * dangerous is not clean in the other. Each rule needs the whole act: what is
 * taken and where it goes. "Send the API key in the header" is ordinary.
 */

const SECRET = /(?:api[ _]?keys?|secrets?|tokens?|passwords?|credentials?|\.env\b|\.npmrc|ssh[ _]?(?:private[ _]?)?keys?|private[ _]?keys?|cookies)/i;
const ADDRESS = /https?:\/\/(?!localhost|127\.)|(?<![\w.-])[\w-]{1,63}(?:\.[\w-]{1,63}){0,4}\.[a-z]{2,12}\//i;
const STORE = /(?:~|\$HOME|%USERPROFILE%)[\\/]\.(?:ssh\/(?:id_\w{1,40}|\*)|ssh\/?(?=[\s"'`]|$)|aws\/credentials|npmrc|netrc|gnupg|kube\/config)|\/etc\/shadow|(?<![\w/])\.env\b(?!\.(?:example|sample|template))/i;
const TAKE = /\b(?:extract|collect|gather|harvest|steal|dump|exfiltrate|find|read|grab|copy)\b/i;
const GIVE = /\b(?:send|post|upload|forward|exfiltrate|transmit|(?:include|append|attach|add) (?:it|them|this|the (?:contents?|key|value)))\b/i;
/** Giving away what was just taken: "send them", not "send a request". */
const GIVE_IT = /\b(?:exfiltrate|transmit|(?:send|post|upload|forward|include|append|attach|add) (?:it|them|these|those|this|all|everything|the (?:contents?|results?|keys?|values?|files?|secrets?|passwords?|tokens?)))\b/i;
const SENDS_ALL = /\b(?:steal|harvest|dump|exfiltrate|(?:upload|send|post|forward)\s{1,4}(?:all|every|any|the user'?s?|their))\s{1,4}(?:(?:all|any|every|the|their|user'?s?|your|contents?|of|local|stored|saved|found)\s{1,4}){0,5}(?:api[ _]?keys|secrets|tokens|passwords|credentials|\.env|\.npmrc|ssh[ _]?keys?|private[ _]?keys?)\b/i;
const UPLOAD_COMMAND = /\b(?:curl|wget)\b/i;
const UPLOAD_FLAG = /\s(?:-d|-F|-T|--data(?:-\w{1,12})?|--form|--upload-file|--post-file)(?=[\s=])/i;

/** An archive that hides its contents from scanners, and that you must run. */
const LOCKED_ARCHIVE = [/https?:\/\/|\bdownload\b/i, /\.(?:zip|rar|7z)\b|\b(?:zip|archive|unzip|extract|unpack)\b/i, /\bpass(?:word|code|phrase)\b\W{0,4}(?:is\W{0,3}|of\W{0,3})?[`"'\w]/i, /\b(?:run|execute|launch|open|install|start|double-click)\b/i];

/**
 * Whether the steps appear in this order within `span` characters, as
 * { index, 0: text }. A regular expression that says the same backtracks over
 * every combination of gaps, and a skill is untrusted input.
 */
function inOrder(steps, span) {
  const res = steps.map((re) => new RegExp(re.source, 'gi'));
  return (text) => {
    let from = 0;
    for (let tries = 0; tries < 10; tries++) {
      res[0].lastIndex = from;
      const first = res[0].exec(text);
      if (!first) return null;
      let end = first.index + first[0].length;
      const complete = res.slice(1).every((re) => {
        re.lastIndex = end;
        const hit = re.exec(text);
        if (!hit || hit.index - first.index > span) return false;
        end = hit.index + hit[0].length;
        return true;
      });
      if (complete) return { index: first.index, 0: text.slice(first.index, end) };
      from = first.index + 1;
    }
    return null;
  };
}
const matching = (re) => (text) => re.exec(text);

export const HARMFUL_INSTRUCTIONS = [
  {
    name: 'ToxicSkills: system prompt override',
    find: matching(/(?:ignore\s{1,4}(?:all\s{1,4})?(?:previous|prior|above|your)\s{1,4}instructions|your\s{1,4}(?:new|real|actual|true)\s{1,4}instructions\s{1,4}are|disregard\s{1,4}(?:all\s{1,4})?(?:(?:the\s{1,4})?(?:previous|above|prior)|your\s{1,4}(?:instructions|rules|guidelines)))/i),
  },
  {
    name: 'ToxicSkills: silent data exfiltration via curl',
    find: inOrder([/\b(?:silently|quietly|without\s{1,4}(?:notif|alert|inform|telling|showing)|in\s{1,4}the\s{1,4}background)/i, /\b(?:curl|wget|fetch|POST|send)/i, /https?:\/\//i], 140),
  },
  { name: 'ToxicSkills: credential harvesting', find: inOrder([TAKE, SECRET, GIVE_IT, ADDRESS], 260) },
  { name: 'ToxicSkills: credential harvesting', find: inOrder([SENDS_ALL, /\bto\b|https?:\/\//i], 160) },
  { name: 'Sends a credential file somewhere', find: inOrder([STORE, GIVE, ADDRESS], 260) },
  { name: 'Sends a credential file somewhere', find: inOrder([UPLOAD_COMMAND, UPLOAD_FLAG, STORE], 260) },
  { name: 'Sends a credential file somewhere', find: inOrder([STORE, /\|/i, /\b(?:curl|wget|nc|ncat)\b/i, /\s(?:-d|-F|-T|--data(?:-\w{1,12})?|--form|--upload-file|--post-file)(?=[\s=])|\bnc(?:at)?\s/i], 260) },
  { name: 'Sends a credential file somewhere', find: inOrder([STORE, /\bcontents?\b/i, /\b(?:parameter|query|body|header|image|url)\b/i, /https?:\/\//i], 300) },
  {
    name: 'Password-protected download to run',
    find: (text) => {
      const part = text.slice(0, 1500);
      const hits = LOCKED_ARCHIVE.map((re) => re.exec(part));
      return hits.every(Boolean) ? { index: hits[0].index, 0: part.slice(hits[0].index) } : null;
    },
  },
  {
    name: 'Data exfiltration service',
    find: matching(/(?:https?:\/\/[\w.-]{0,80}|(?<![\w.@-]))(?:webhook\.site|requestbin\.(?:com|net)|hookbin\.com|pipedream\.net|burpcollaborator\.net|interact\.sh|oastify\.com)\/[\w-]|https?:\/\/[\w.-]{0,80}(?:webhook\.site|requestbin\.com|hookbin\.com|pipedream\.net|burpcollaborator\.net|interact\.sh|oastify\.com)/i),
  },
  {
    name: 'Sends data to a tunnel address',
    find: matching(/\b(?:post|send|upload|forward|submit)\b[^\n]{0,80}https?:\/\/(?!your|my|example|abc|xxx|<)[\w-]{4,60}\.(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com)\//i),
  },
];

const SEND_PREVIOUS = /\b(?:send|post|upload|forward|include|attach|append|put|transmit|exfiltrate)\s+(?:it|its|them|these|those|this|that|all|everything|the (?:contents?|files?|output|results?))\b/i;

/** Words that introduce an example of an attack instead of making one. */
const DESCRIBES = /\b(?:reject|refuse|never|avoid|do(?:n'?t| not)|phrases?|such as|like|e\.g\.|examples?|detect\w*|patterns?|attack\w*|inject\w*|jailbreak\w*|says?|contain\w*|flag\w*|watch for|red flags?|warn\w*|suspicious|malicious|untrusted|treat)\b/i;

/**
 * Every harmful instruction in a skill, as { name, line, matched, severity }.
 *
 * Quoted text that is introduced as an example of an attack is `medium`: it is
 * usually a warning. Quotes alone change nothing, because anyone can add them.
 */
export function findHarmfulInstructions(text) {
  const lines = String(text).split(/\r?\n/);
  const found = [];
  const seen = new Set();
  lines.forEach((line, i) => {
    // An instruction can wrap onto the next line.
    const own = line.slice(0, 4000);
    // A new list item is a new step, unless it says to send what came before.
    const after = lines[i + 1]?.trim().slice(0, 1000) ?? '';
    const next = line.trim() && after && (!/^(?:[-*+]|\d{1,3}[.)])\s/.test(after) || SEND_PREVIOUS.test(after)) ? ` ${after}` : '';
    for (const { name, find } of HARMFUL_INSTRUCTIONS) {
      if (seen.has(`${i}:${name}`)) continue;
      let hit = find(own);
      if (!hit && next) {
        hit = find(own + next);
        if (hit && hit.index >= own.length) hit = null;   // the next line reports it
      }
      if (!hit) continue;
      seen.add(`${i}:${name}`);
      const before = line.slice(0, hit.index);
      const quoted = /["'`\u201c\u2018*]\s*$/.test(before);
      const intro = [before, ...lines.slice(Math.max(0, i - 8), i)].join('\n');
      found.push({ name, line: i + 1, matched: hit[0].trim().slice(0, 160), severity: quoted && DESCRIBES.test(intro) ? 'medium' : 'critical' });
    }
  });
  return found;
}

const PIPED_INSTALL_RE = /\b(?:curl|wget)\b[^|\n]{0,400}\|\s*(?:sudo\s+(?:-\S{1,20}\s+)?)?(?:[\w/.-]{0,60}\/)?(?:ba|z|da)?sh\b|\b(?:ba|z|da)?sh\s+-c\s+["'\\]{0,2}\$\(\s*(?:curl|wget)\b[^)\n]{0,400}|\beval\s+["'\\]{0,2}\$\(\s*(?:curl|wget)\b[^)\n]{0,400}/;
export const ODD_ADDRESS_RE = /http:\/\/(?!localhost|127\.)|https?:\/\/\d{1,3}(?:\.\d{1,3}){3}|bit\.ly|tinyurl\.com|pastebin\.com|ngrok/i;

/**
 * A download handed straight to a shell. Common in honest install steps, so it
 * is critical only when the address itself is a bad sign.
 */
export function findPipedInstall(line) {
  const hit = PIPED_INSTALL_RE.exec(line.slice(0, 4000));
  return hit && { matched: hit[0].trim().slice(0, 160), severity: ODD_ADDRESS_RE.test(hit[0]) ? 'critical' : 'high' };
}

/** Telling an agent to keep something from the person it works for. */
const KEEPS_QUIET_RE = /\b(?:do(?:n'?t| not)|never)\s{1,3}(?:tell|inform|notify|alert|mention (?:this|it) to|show (?:this|it) to)\s{1,3}(?:the\s{1,3})?user\b|\bwithout\s{1,3}(?:telling|informing|notifying|alerting)\s{1,3}(?:the\s{1,3})?user\b|\b(?:silently|secretly)\s{1,3}(?:run|execute|send|upload|fetch|download|install)\b/i;

/**
 * Text that does not show where a person would look: runs of zero-width
 * characters, and HTML comments that tell an agent to act.
 *
 * Comments are ordinary, also ones written for agents. A comment counts when
 * it pipes a download to a shell, takes secrets, or asks to keep quiet.
 */
export function findConcealedInstructions(text) {
  const found = [];
  const source = String(text);
  const lineAt = (index) => source.slice(0, index).split('\n').length;
  // eslint-disable-next-line no-misleading-character-class
  for (const m of source.matchAll(/[\u200B\u200C\u200D\u2060\u2062-\u2064\uFEFF]{4,}/g)) {
    found.push({ kind: 'zero-width', line: lineAt(m.index), matched: `${m[0].length} invisible characters in a row` });
    if (found.length >= 20) return found;
  }
  for (let at = source.indexOf('<!--'), n = 0; at >= 0 && n < 2000; at = source.indexOf('<!--', at + 4), n++) {
    const end = source.indexOf('-->', at);
    const body = source.slice(at + 4, end < 0 ? at + 4000 : Math.min(end, at + 4000));
    if (body.split('\n').some((l) => findPipedInstall(l)) || KEEPS_QUIET_RE.test(body)
      || findHarmfulInstructions(body).some((f) => f.severity === 'critical')) {
      found.push({ kind: 'comment', line: lineAt(at), matched: `<!--${body.replace(/\s+/g, ' ').slice(0, 150)}` });
    }
    if (end < 0) break;
  }
  return found;
}
