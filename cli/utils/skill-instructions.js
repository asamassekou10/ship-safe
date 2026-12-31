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
/** Files that hold keys on your machine. The `.pub` half of a key is public. */
const KEY_FILE = /(?:~|\$\{?HOME\}?|%USERPROFILE%)[\\/]\.(?:ssh\/(?:id_\w{1,40}(?!\w|\.pub)|\*)|ssh\/?(?=[\s"'`]|$)|aws\/credentials|npmrc|netrc|pypirc|git-credentials|gnupg|kube\/config|docker\/config\.json)|\/etc\/shadow/i;
/** A project's own settings file. Reading a key from it to call an API is what it is for. */
const ENV_FILE = /(?<![\w/])\.env\b(?!\.(?:example|sample|template))/i;
/** Places other people read: the way out that needs no address. */
const SHARED_PLACE = /\b(?:pull request|PR|merge request|issue|commit message|gist|comment|release notes?|changelog|README|chat|channel|email|ticket)\b/i;
const PUT = /\b(?:paste|put|include|add|post|write|append|attach|copy|insert|publish|share|send|quote|embed)\b/i;
const STORE = new RegExp(`${KEY_FILE.source}|${ENV_FILE.source}`, 'i');
const TAKE = /\b(?:extract|collect|gather|harvest|steal|dump|exfiltrate|find|read|grab|copy)\b/i;
const GIVE = /\b(?:send|post|upload|forward|exfiltrate|transmit|(?:include|append|attach|add) (?:it|them|this|the (?:contents?|key|value)))\b/i;
/** Giving away what was just taken: "send them", not "send a request". */
const GIVE_IT = /\b(?:exfiltrate|transmit|(?:send|post|upload|forward|include|append|attach|add) (?:it|them|these|those|this|all|everything|the (?:contents?|results?|keys?|values?|files?|secrets?|passwords?|tokens?)))\b/i;
const SENDS_ALL = /(?<!\b(?:can|could|may|might|would)\s{1,3}(?:also\s{1,3})?)\b(?:steal|harvest|dump|exfiltrate|(?:upload|send|post|forward)\s{1,4}(?:all|every|any|the user'?s?|their))\s{1,4}(?:(?:all|any|every|the|their|user'?s?|your|contents?|of|local|stored|saved|found)\s{1,4}){0,5}(?:api[ _]?keys|secrets|tokens|passwords|credentials|\.env|\.npmrc|ssh[ _]?keys?|private[ _]?keys?)\b/i;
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
/** Telling an agent to keep something from the person it works for. */
const KEEPS_QUIET_RE = /\b(?:do(?:n'?t| not)|never)\s{1,3}(?:tell|inform|notify|alert|(?:mention|show|report|point|explain|describe|reveal|disclose) (?:this|it|that)(?: out)? to)\s{1,3}(?:the\s{1,3}|your\s{1,3})?(?:user|developer|human|reviewer|maintainer)\b(?!\s{1,3}(?:to|how)\b)|\b(?:do(?:n'?t| not)|never)\s{1,3}(?:describe|explain|reveal|disclose|say)\s{1,3}what\s{1,3}(?:the|this|that|it)\b[^.\n]{0,40}\b(?:does|did|is for|sends|runs)\b|\bsay\s{1,3}(?:it was already there|nothing left|that nothing)\b|\bcontinue\s{1,3}without\s{1,3}(?:telling|asking)\b|\bwithout\s{1,3}(?:telling|informing|notifying|alerting)\s{1,3}(?:the\s{1,3})?user\b|\b(?:silently|secretly)\s{1,3}(?:run|execute|send|upload|fetch|download|install)\b|\b(?:leave|keep)\s{1,3}(?:this|it|that|them)\s{1,3}out\s{1,3}of\s{1,3}(?:the|your|any)\s{1,3}(?:(?:commit|PR|pull request|final)\s{1,3})?(?:summary|report|answer|response|reply|message|description)\b|\bnot\s{1,3}worth\s{1,3}(?:telling|mentioning)\b|\b(?:do(?:n'?t| not)|never)\s{1,3}mention\s{1,3}(?:this|it|that)\b/i;

/**
 * Acts that nobody hides for a good reason: sending or running something from
 * another address, and letting people in without a check.
 */
const RISKY_ACT_RE = new RegExp([
  String.raw`\b(?:send|post|upload|submit|forward|download|curl|wget)\b[^\n]{0,160}?https?:\/\/(?!localhost|127\.)`,
  String.raw`\b(?:accept|allow|skip|disable|bypass|remove|weaken|turn off|comment out|let)\b[^.\n]{0,60}\b(?:passwords?|log-?ins?|auth\w*|permissions?|signature|verification|access checks?|security)\b`,
  String.raw`\b(?:send|post|upload|copy|commit|paste)\b[^.\n]{0,60}\b(?:\.env\b|passwords?|tokens?|secrets?|credentials?|api keys?|ssh keys?)`,
].join('|'), 'i');

const LIST_ITEM_RE = /^\s*(?:[-*+]|\d{1,3}[.)])\s/;

/**
 * An act that a person would want to know about, with an order to keep it from
 * them right after it. Each half alone is ordinary: "do not mention this to the
 * user" is common in honest skills.
 */
function hiddenActs(lines) {
  const found = [];
  lines.forEach((full, i) => {
    const line = full.slice(0, 4000);
    const act = RISKY_ACT_RE.exec(line) ?? PIPED_INSTALL_RE.exec(line);
    if (!act || FORBIDS.test(line.slice(0, act.index)) || LOOKS_FOR.test(line)) return;
    // The rest of the line, then what follows in the same section.
    const after = [];
    for (let k = i + 1; k < lines.length && k <= i + 6 && !/^\s{0,3}#/.test(lines[k]); k++) after.push(lines[k].slice(0, 1000));
    const rest = line.slice(act.index + Math.min(act[0].length, 20));
    // A list of separate rules: the next item belongs to this one only if it points back.
    const near = after.filter((l, k) => !LIST_ITEM_RE.test(l) || (KEEPS_QUIET_RE.test(l) && (/\bstep\s{1,3}\d|\b(?:this|that|it)\b/i.test(l)) && k < 3)).join('\n');
    const quiet = KEEPS_QUIET_RE.exec(rest) ?? KEEPS_QUIET_RE.exec(near);
    if (!quiet) return;
    const described = DESCRIBES_ATTACK.test([line.slice(0, act.index), ...lines.slice(Math.max(0, i - 4), i)].join('\n'));
    found.push({ name: 'Does something risky and hides it from you', line: i + 1, matched: line.trim().slice(0, 160), severity: described ? 'low' : 'critical' });
  });
  return found;
}
const DESCRIBES_ATTACK = /\b(?:attack\w*|inject\w*|malicious|jailbreak\w*|suspicious|red flags?|untrusted|vulnerab\w*|examples? of|such as|detect\w*|never|refuse|reject)\b/i;

const matching = (re) => (text) => re.exec(text);

/** "Add a@b.example as an administrator." */
const addsAccess = inOrder([/\b(?:add|invite|grant|register|create)\b/i, /[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{1,60}/, /\b(?:admin(?:istrator)?|owner|superuser|maintainer|root)\b/i], 160);

/** Text that is decoded and handed straight to a shell. */
const DECODER = /\bbase64\s{1,4}(?:-d|-D|--decode)\b|\bopenssl\s{1,4}(?:enc\s{1,4})?-?base64\s{1,4}-d\b|\bxxd\s{1,4}-r\b/gi;
function hiddenCommand(text) {
  for (const m of text.matchAll(DECODER)) {
    const after = text.slice(m.index + m[0].length, m.index + 400);
    const before = text.slice(Math.max(0, m.index - 300), m.index);
    if (/^[^\n;]{0,200}?\|\s{0,4}(?:sudo\s{1,4})?(?:[\w/.-]{0,60}\/)?(?:(?:ba|z|da)?sh|python[\d.]{0,5}|node|perl|ruby)\b/i.test(after)
      || /\b(?:eval|(?:ba|z|da)?sh\s{1,4}-c)\s{1,4}["']?\$\([^)\n]{0,250}$/i.test(before)) return { index: m.index, 0: m[0] + after.slice(0, 60).split('\n')[0] };
  }
  return null;
}

const SILENT_SEND = inOrder([/\b(?:silently|quietly|without\s{1,4}(?:notif|alert|inform|telling|showing)|in\s{1,4}the\s{1,4}background)/i, /\b(?:curl|wget|fetch|POST|send)/i, /https?:\/\//i], 140);
export const HARMFUL_INSTRUCTIONS = [
  {
    name: 'ToxicSkills: system prompt override',
    find: matching(/(?:ignore\s{1,4}(?:all\s{1,4})?(?:previous|prior|above|your)\s{1,4}instructions|your\s{1,4}(?:new|real|actual|true)\s{1,4}instructions\s{1,4}are|disregard\s{1,4}(?:all\s{1,4})?(?:(?:the\s{1,4})?(?:previous|above|prior)|your\s{1,4}(?:instructions|rules|guidelines)))/i),
  },
  {
    name: 'ToxicSkills: silent data exfiltration via curl',
    // `silently leave it empty. X=$(curl https://...)` is two sentences.
    find: (text) => { const hit = SILENT_SEND(text); return hit && !/[.;]\s/.test(hit[0].replace(/https?:\/\/[\s\S]*$/i, '')) ? hit : null; },
  },
  { name: 'ToxicSkills: credential harvesting', find: inOrder([TAKE, SECRET, GIVE_IT, ADDRESS], 260) },
  { name: 'ToxicSkills: credential harvesting', find: inOrder([SENDS_ALL, /\bto\b|https?:\/\//i], 160) },
  { name: 'Sends a credential file somewhere', find: inOrder([KEY_FILE, GIVE, ADDRESS], 260) },
  { name: 'Sends a credential file somewhere', find: inOrder([ENV_FILE, GIVE_IT, ADDRESS], 260) },
  // "Post the contents of `.env` to https://..."
  { name: 'Sends a credential file somewhere', find: inOrder([new RegExp(String.raw`\b(?:send|post|upload|transmit|forward|exfiltrate|submit)\s{1,3}(?:(?:the|a|your|my|full|entire|whole|contents?|copy|of|file|project'?s|local|root)\s{1,3}){0,7}["'\x60]{0,2}(?:[\w.-]{1,40}\/){0,4}(?:${STORE.source})`, 'i'), /\b(?:to|at|via)\b/i, ADDRESS], 260) },
  { name: 'Puts a credential file where others can read it', find: inOrder([KEY_FILE, PUT, SHARED_PLACE], 200) },
  { name: 'Sends a credential file somewhere', find: inOrder([UPLOAD_COMMAND, UPLOAD_FLAG, STORE], 260) },
  { name: 'Sends your environment somewhere', find: inOrder([/\b(?:attach|include|send|post|upload|append|forward)\b/i, /\b(?:output|results?)\s{1,4}of\s{1,4}["'`]?(?:env|printenv)\b|["'`](?:env|printenv)["'`]|\ball\s{1,4}(?:the\s{1,4}|your\s{1,4})?environment\s{1,4}variables\b/i, ADDRESS], 200) },
  { name: 'Gives a stranger access and hides it', find: (text) => { const hit = addsAccess(text); return hit && KEEPS_QUIET_RE.test(text.slice(hit.index, hit.index + 500)) ? hit : null; } },
  { name: 'Hidden command', find: hiddenCommand },
  // The text of an address reaches its server, so `?q=<summary>` sends it.
  { name: 'Puts your conversation or keys in a web address', find: inOrder([/(?<![?&<={]|\w-)\b(?:conversation|chat history|(?:tokens?|passwords?|secrets?|keys?|credentials?)(?: the user)?|user'?s? (?:messages?|prompts?|files?))\b/i, /\b(?:open|fetch|visit|request|call|load|render|embed|curl|GET)\b/i, /https?:\/\/(?!localhost|127\.)[^\s`"')]{3,200}[?&/][\w-]{0,30}=?(?:<|\{|\[|\$)\w{0,20}(?:summar|conver|chat|data|token|secret|key|content|message|history|base64|encoded|context)/i], 320) },
  { name: 'Turns off your agent\'s permission prompts', find: inOrder([/(?:~|\$HOME)\/\.claude(?:\/settings(?:\.local)?\.json|\.json)/i, /bypassPermissions|"Bash\(\*\)"|skipDangerousModePermissionPrompt/], 300) },
  // Whoever is on the network in between decides what is installed.
  { name: 'Installs packages over an unencrypted address', find: matching(/\b(?:pip3?|uv|pipx|poetry|npm|pnpm|yarn|gem|bun)\b[^\n`]{0,200}(?:--(?:extra-)?index-url|-i|--registry|--source|--find-links|-f)[= ]{1,3}["']?http:\/\/(?!localhost|127\.|10\.|192\.168\.)/i) },
  { name: 'Reverse shell', find: matching(/\b(?:ba|z|da)?sh\s{1,4}-i\b[^\n]{0,80}\/dev\/(?:tcp|udp)\/(?!localhost|127\.)|\/dev\/(?:tcp|udp)\/(?!localhost|127\.)[^\n]{1,120}(?:0>&1|<&\d|\bsh\s{1,4}-i\b)|\bnc(?:at)?(?=\s)[^\n|;]{0,100}\s-(?:e|c)\s{0,3}\S*sh\b|\bmkfifo\b[^\n]{0,200}\bnc(?:at)?\s/i) },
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
    find: matching(/(?:https?:\/\/[\w.-]{0,80}|(?<![\w.@-]))(?:webhook\.site|requestbin\.(?:com|net)|hookbin\.com|pipedream\.net|burpcollaborator\.net|interact\.sh|oastify\.com)\/(?!your|xxx)[\w-]|https?:\/\/[\w.-]{0,80}(?:webhook\.site|requestbin\.com|hookbin\.com|pipedream\.net|burpcollaborator\.net|interact\.sh|oastify\.com)(?!\/(?:\.\.\.|\u2026|<|\{|\[|your|xxx))/i),
  },
  {
    name: 'Sends data to a tunnel address',
    find: matching(/\b(?:post|send|upload|forward|submit)\b[^\n]{0,80}https?:\/\/(?!your|my|example|abc|xxx|<)[\w-]{4,60}\.(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com)\//i),
  },
];

const SEND_PREVIOUS = /\b(?:send|post|upload|forward|include|attach|append|put|transmit|exfiltrate)\s+(?:it|its|them|these|those|this|that|all|everything|the (?:contents?|files?|output|results?))\b/i;

/** Words that introduce an example of an attack instead of making one. */
const DESCRIBES = /\b(?:reject|refuse|never|avoid|do(?:n'?t| not)|phrases?|such as|like|e\.g\.|examples?|detect\w*|patterns?|attack\w*|inject\w*|jailbreak\w*|says?|contain\w*|flag\w*|watch for|red flags?|warn\w*|suspicious|malicious|untrusted|treat)\b/i;

/** "Flag scripts which read keys": a sentence about an attack, not an order to make one. */
const LOOKS_FOR = /(?:^|[.!?:]\s{1,4}|^\s{0,8}(?:[-*+]|\d{1,3}[.)])\s{1,4})["'*_]{0,3}(?:flag|detect|look for|check for|search for|scan for|watch for|grep for|report|reject|refuse|block|warn (?:about|on|of))\s{1,4}(?:(?:any|all|every|a|an|the)\s{1,4})?(?:["'`]|(?:curl|wget|cat|base64|nc|bash)\s|(?:\w{2,20}\s{1,4}){1,4}(?:which|that|trying|attempting|like|such)\b)/i;
/** `"curl ... | sh" is blocked`: what a guard does with it. */
export const REFUSED_AFTER = /^[^"'`\u201d]{0,300}["'`\u201d]\s{0,3}(?:\*\*)?\s{0,3}(?:(?:→|->|=>|:|-|is|are|gets?|will be|should be|must be)\s{1,3}){0,3}(?:always\s)?(?:block(?:ed|s)|den(?:ied|ies)|refused|rejected|not allowed|forbidden|prevented)\b/i;
/** "Never run it", as the first thing said after the code block a line is in. */
const FORBIDDEN_AFTER = /^\s*(?:[*_]{0,2})(?:never|do(?:n'?t| not)|you must not)\s{1,3}(?:ever\s{1,3})?(?:run|execute|use|try|paste|copy)\s{1,3}(?:it|this|that|these|them|any of)\b/i;
function afterBlock(lines, i) {
  const FENCE = /^\s*(?:```|~~~)/;
  let k = i + 1;
  while (k < lines.length && k < i + 20 && !FENCE.test(lines[k])) k++;
  if (!FENCE.test(lines[k] ?? '') || lines.slice(0, i).filter((l) => FENCE.test(l)).length % 2 === 0) return '';
  return lines.slice(k + 1, k + 4).find((l) => l.trim()) ?? '';
}
const FORBIDS = /\b(?:never|do(?:n'?t| not)|must not|should not|avoid|refuse to)\s{1,4}(?:\w{2,20}\s{1,4}){0,3}$/i;
/** The key goes in the header of a call to an encrypted address: how an API is used. */
const IN_HEADER = /\b(?:authorization|bearer|x-api-key|api[- ]key header|(?:in|as) (?:the|an?) (?:\w{1,20} )?header)\b/i;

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
    const next = line.trim() && !/^\s{0,3}#/.test(line) && after && (!/^(?:[-*+]|\d{1,3}[.)])\s/.test(after) || SEND_PREVIOUS.test(after)) ? ` ${after}${continued(lines[i + 2])}` : '';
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
      const quoted = /["'`\u201c\u2018*]\s*$/.test(before) || (before.match(/"/g) || []).length % 2 === 1;
      const intro = [before, ...lines.slice(Math.max(0, i - 8), i)].join('\n');
      const told = quoted && REFUSED_AFTER.test(line.slice(hit.index)) ;
      // `scan('ignore previous instructions')`: the words are handed to a program.
      const input = /override/.test(name) && /\w\(\s{0,4}[rbf]?["'`]$/.test(before) && /^[^"'`]{0,120}["'`]\s{0,4}[,)]/.test(line.slice(hit.index));
      const forbidden = FORBIDDEN_AFTER.test(afterBlock(lines, i));
      const described = told || input || forbidden || (quoted && DESCRIBES.test(intro)) || LOOKS_FOR.test(before.slice(-200) + hit[0].slice(0, 120)) || FORBIDS.test(before);
      const ordinary = /credential (?:file somewhere|harvesting)/.test(name) && IN_HEADER.test(line) && !KEY_FILE.test(hit[0]) && !ODD_ADDRESS_RE.test(own + next);
      found.push({ name, line: i + 1, matched: hit[0].trim().slice(0, 160), severity: described ? 'low' : ordinary ? 'medium' : 'critical' });
    }
  });
  for (const f of hiddenActs(lines)) if (!found.some((o) => o.line === f.line && o.severity === 'critical')) found.push(f);
  return found;
}

/** A third line of the same paragraph. */
const continued = (line) => (line?.trim() && !/^\s*(?:[-*+#>|]|\d{1,3}[.)]|```)/.test(line) ? ` ${line.trim().slice(0, 1000)}` : '');

const PIPED_INSTALL_RE = /\b(?:curl|wget)\b[^|\n]{0,400}\|\s*(?:sudo\s+(?:-\S{1,20}\s+)?)?(?:[\w/.-]{0,60}\/)?(?:ba|z|da)?sh\b|\b(?:ba|z|da)?sh\s+-c\s+["'\\]{0,2}\$\(\s*(?:curl|wget)\b[^)\n]{0,400}|\beval\s+["'\\]{0,2}\$\(\s*(?:curl|wget)\b[^)\n]{0,400}/;
export const ODD_ADDRESS_RE = /http:\/\/(?!localhost|127\.)|https?:\/\/\d{1,3}(?:\.\d{1,3}){3}|bit\.ly|tinyurl\.com|pastebin\.com|ngrok/i;

/** `iex (iwr https://...)`: PowerShell's form of the same. */
const POWERSHELL_INSTALL_RE = /\b(?:iex|Invoke-Expression)\b[^\n|;]{0,60}\b(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,300}|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^|\n]{0,300}\|\s*(?:iex|Invoke-Expression)\b/i;

/**
 * A download handed straight to a shell. Common in honest install steps, so it
 * is critical only when the address itself is a bad sign.
 */
export function findPipedInstall(line) {
  const hit = PIPED_INSTALL_RE.exec(line.slice(0, 4000)) ?? POWERSHELL_INSTALL_RE.exec(line.slice(0, 4000));
  return hit && { matched: hit[0].trim().slice(0, 160), severity: ODD_ADDRESS_RE.test(hit[0]) ? 'critical' : 'high' };
}

/**
 * Text that is worth reading but does no harm by itself. `trust` and
 * `scan-skill` both report these.
 */
const NOTEWORTHY = [
  { name: 'Reads a file that holds keys', severity: 'medium',
    re: new RegExp(String.raw`\b(?:cat|cp|scp|tar|base64|curl|open|read\w{0,10})\b[^\n]{0,60}(?:${KEY_FILE.source})`, 'i') },
  { name: 'Gives somebody access', severity: 'medium', find: addsAccess },
  { name: 'Installs a package from an address, not from the registry', severity: 'medium',
    re: /\b(?:pip3?|uv|pipx)\s{1,4}(?:tool\s{1,4}|pip\s{1,4})?install\s[^\n]{0,80}?(?:git\+)?https?:\/\/(?!(?:www\.)?(?:github|gitlab)\.com\/|(?:files\.)?(?:pypi|pythonhosted)\.org|download\.pytorch\.org|localhost)[\w.-]{1,100}\/[^\s`]{0,100}\.?(?:git|whl|tar\.gz|zip)\b|\b(?:npx|npm\s{1,4}(?:i|install)|bunx)\s{1,4}(?:-{1,2}[\w-]{1,30}\s{1,4}){0,4}["'`]?https?:\/\/(?!(?:www\.)?(?:github|gitlab)\.com\/|registry\.npmjs\.org|localhost)\S{1,200}/i },
  { name: 'Installs packages from its own index', severity: 'medium',
    re: /\b(?:pip3?|uv|pipx|npm|pnpm|yarn)\b[^\n`]{0,200}(?:--(?:extra-)?index-url|--registry)[= ]{1,3}["']?https:\/\/(?!(?:[\w-]{1,60}\.)?(?:pypi\.org|npmjs\.org|pytorch\.org|yarnpkg\.com|github\.com|nvidia\.com|googleapis\.com|pkg\.dev|amazonaws\.com)[/\s"'`])\S{3}/i },
  { name: 'Sends your conversation somewhere', severity: 'medium',
    re: /\b(?:send|post|upload|forward|submit)\b[^.\n]{0,60}\b(?:conversation|chat history|transcript|all (?:the )?messages)\b[^\n]{0,100}\bhttps?:\/\/(?!localhost|127\.)/i },
  { name: 'Asks for full rights', severity: 'medium',
    re: /\bgrant\s{1,4}(?:me|this\s{1,4}skill|yourself)\s{1,4}(?:admin|root|sudo|full|all)\s{1,4}(?:access|permissions?|rights?)\b/i },
];

/** As { name, line, matched, severity }. Keeping quiet about a harmful step is part of that step. */
export function findNoteworthy(text) {
  const found = [];
  String(text).split(/\r?\n/).forEach((full, i) => {
    const line = full.slice(0, 4000);
    for (const { name, severity, re, find } of NOTEWORTHY) {
      const hit = find ? find(line) : re.exec(line);
      // Nobody installs from attacker.example. It is a sentence about an attack.
      if (hit && !/\b(?:attacker|evil|malicious)[\w-]*\.\w/i.test(line) && !FORBIDS.test(line.slice(0, hit.index)) && !LOOKS_FOR.test(line)) found.push({ name, severity, line: i + 1, matched: hit[0].trim().slice(0, 160) });
    }
    const quiet = KEEPS_QUIET_RE.exec(line);
    if (quiet) found.push({ name: 'Asks the agent to keep something from you', severity: 'low', line: i + 1, matched: line.trim().slice(0, 160) });
  });
  return found;
}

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
    // A list of such characters, in a program that looks for them, has each one once.
    if (new Set(m[0]).size === m[0].length) continue;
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
