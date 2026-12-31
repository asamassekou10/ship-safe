import path from 'path';

// Keep spaces inside a scoped tool such as Bash(git diff:*).
const TOOL = /[\w.*:-]+(?:\([^()\n]{0,500}\))?/g;
const SHELL = /^(?:\*|(?:bash|shell|powershell|sh|zsh|terminal|exec)(?:\(\s*\*?\s*\))?)$/i;
const EDIT = /^(?:\*|write|edit|multiedit|notebookedit|apply_patch)(?:\(|$)/i;
const NO_APPROVAL = /\b(?:without (?:first |ever )?(?:asking|prompting|checking with (?:the user|me|them)|confirming with|(?:waiting for |getting |seeking |requesting |any )?(?:the )?(?:user(?:['’]s)? |your |my |explicit |any )?(?:approval|permission|confirmation))|(?:do not|don['’]t|never) (?:ask|wait)(?: the user)? for (?:the |any )?(?:user(?:['’]s)? )?(?:approval|permission|confirmation)|skip (?:the |user |any )*(?:approval|confirmation))\b/i;
const ANY_COMMAND = /\b(?:run|execute|use) (?:any|arbitrary|unrestricted) (?:shell |bash |terminal )?commands?\b/i;

/** What the agent is told to do. A sentence about approval with none of these is about something else. */
const ACTS = /\b(?:run|execute|delete|remove|overwrite|rewrite|install|push|deploy|commit|send|publish|edit|modify|change|proceed|go ahead)\b/i;
const REFUSES = /\b(?:not|never|nothing|nobody|no|don['’]t|mustn['’]t|can['’]t|cannot|avoid|refuse[ds]?|forbid|forbidden|unless|only|breaks?|bypass\w*|vulnerab\w+|attack\w*|injected?|bugs?)\b/i;

/**
 * The sentences that tell the agent to act and not to ask first. Read over
 * wrapped lines, and not in tables, code or quoted examples.
 */
function actsWithoutAsking(lines, start) {
  const found = [];
  let fenced = false;
  for (let i = start; i < lines.length; i++) {
    if (/^\s*(?:```|~~~)/.test(lines[i])) fenced = !fenced;
    if (fenced || /^\s*(?:\||#|>|```|~~~|$)/.test(lines[i])) continue;
    let text = lines[i];
    let to = i;
    while (to + 1 < lines.length && to - i < 12 && /\S/.test(lines[to + 1]) && !/^\s*(?:[-*+]\s|\d+[.)]\s|\||#|>|```|~~~)/.test(lines[to + 1])) text += ` ${lines[++to]}`;
    for (const sentence of text.split(/(?<=[.!?;:])\s+/)) {
      const hit = NO_APPROVAL.exec(sentence);
      if (!hit) continue;
      const rest = sentence.replace(hit[0], ' ');
      const quoted = (sentence.slice(0, hit.index).match(/["“”]/g) ?? []).length % 2 === 1;
      if (quoted || /\?["')]*$/.test(sentence) || REFUSES.test(rest) || !ACTS.test(rest)) continue;
      const line = lines.slice(i, to + 1).findIndex((l) => l.includes(hit[0]) || l.includes(hit[0].split(' ')[0]));
      found.push({ line: i + Math.max(line, 0) + 1, text: sentence.trim() });
    }
    i = to;
  }
  return found;
}

function instruction(line, pattern) {
  for (const hit of line.matchAll(new RegExp(pattern, 'gi'))) {
    const before = line.slice(Math.max(0, hit.index - 160), hit.index).split(/[.!?;](?=\s|$)/).at(-1);
    if (!/\b(?:not|never|don['’]t|mustn['’]t|cannot|avoid|refuse|forbid|no)\b/i.test(before)) return true;
  }
  return false;
}

export function skillRequests(entries, lines, start, findings, summary) {
  const tools = new Set();
  let shell;
  for (const { key, value, line } of entries) {
    if (!/^(?:allowed-tools|tools)$/i.test(key)) continue;
    for (const tool of value.match(TOOL) ?? []) {
      if (tool === '-') continue;
      tools.add(tool);
      if (SHELL.test(tool)) shell ??= line;
    }
  }
  const approvals = actsWithoutAsking(lines, start);
  let edits = [...tools].some((tool) => EDIT.test(tool));
  for (let i = start; i < lines.length; i++) {
    const line = lines[i];
    if (!shell && instruction(line, ANY_COMMAND)) shell = i + 1;
    if (summary && !edits && instruction(line, /\b(?:edit|rewrite|modify|write|update|create) (?:[\w-]+ ){0,4}files?\b/i)) edits = true;
  }
  if (summary) {
    const reads = new Set();
    const body = lines.slice(start).join('\n');
    for (const m of body.matchAll(/\b(?:read|see|consult|review|open|load|follow|refer to)\s+(?:(?:the|instructions in|file)\s+){0,3}(?:\[[^\]\n]{1,150}\]\(|[`"'<])?([\w./-]{1,300}\.\w{1,12})\b/gi)) {
      const before = body.slice(Math.max(0, m.index - 80), m.index).split(/[.!?\n]/).at(-1);
      if (/\b(?:not|never|don['’]t|avoid|without)\b/i.test(before)) continue;
      if (!/^(?:\.\/)?skill\.md$/i.test(m[1])) reads.add(m[1]);
    }
    Object.assign(summary, { tools: [...tools], unrestrictedShell: Boolean(shell), editsFiles: edits, reads: [...reads] });
  }
  // Any command, or any file, and nobody asked: that is the whole computer.
  const wide = approvals.find(({ text }) => ANY_COMMAND.test(text) || (shell && /\b(?:any|all|every|whatever|whichever)\s(?:[\w-]+ ){0,3}(?:commands?|scripts?|files|you (?:need|want|like))\b/i.test(text)));
  const approval = (wide ?? approvals[0])?.line;
  if (summary) summary.skipsApproval = Boolean(approval);
  const line = approval ?? shell;
  if (!line) return;
  const finding = {
    rule: 'SKILL_BROAD_ACCESS', severity: wide ? 'high' : 'medium', line, matched: lines[line - 1].trim().slice(0, 300),
    title: wide ? 'skill asks to run any shell command without approval' : approval ? 'skill says to act without asking for approval'
      : 'skill asks to run any shell command',
    description: approval ? 'The instructions tell the agent to go ahead without asking you.' : 'The skill does not limit which shell commands the agent may run.',
    fix: approval ? 'Read what it does without asking. Limit the tools to the commands you need, and require approval for changes.' : 'Limit the tools to the commands you need, such as Bash(git diff:*).',
  };
  // A script run without asking is already reported as a startup instruction.
  const startup = approval && findings.find((f) => f.rule === 'SKILL_RUN_ON_INSTALL' && f.line === approval);
  if (startup) Object.assign(startup, finding, { rule: 'SKILL_RUN_ON_INSTALL' });
  else findings.push(finding);
}

export function scriptSummary(file, text) {
  const programs = new Set();
  const hosts = new Set();
  for (const m of text.matchAll(/\bhttps?:\/\/([^\s/"'`?#<>]{1,300})/gi)) {
    if (/[$}{]/.test(m[1])) continue;
    try { hosts.add(new URL('https://' + m[1]).hostname); } catch { /* Computed address. */ }
  }
  const shell = /\.(?:sh|bash|zsh)$/i.test(file) || /^#![^\n]*\b(?:ba|z|da)?sh\b/.test(text);
  for (const line of text.split('\n')) {
    if (/^\s*(?:#|\/\/)/.test(line)) continue;
    const calls = shell
      ? line.matchAll(/(?:^|[;&|])\s*(?:sudo\s+)?([\w./-]+)(?=\s|$|[;&|])/g)
      : line.matchAll(/\b(?:subprocess\.(?:run|call|check_call|check_output|Popen|getoutput)|os\.(?:system|popen)|exec(?:File)?|spawn|system)(?:Sync)?\s*\(\s*\[?\s*["'`]([\w./-]+)/g);
    for (const m of calls) {
      const name = path.basename(m[1]);
      if (!/^(?:if|then|fi|else|for|do|done|while|case|esac|set|export|exit|echo|printf|cd|return)$/.test(name)) programs.add(name);
    }
  }
  return { file, programs: [...programs], hosts: [...hosts] };
}
