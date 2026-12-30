/**
 * HermesSecurityAgent
 * ===================
 *
 * Checks code and configuration that runs with Hermes Agent (NousResearch).
 *
 * Hermes is written in Python. Its plugins are Python packages with a
 * `register(ctx)` function, its skills are `skills/<category>/<name>/SKILL.md`,
 * and its config is YAML. Every rule here names something in that code. Rules
 * for a JavaScript API that Hermes never had were removed in 12.0.
 *
 * What it reads:
 *   - SKILL.md files, and Markdown under skills/ and .hermes/
 *   - plugins/<name>/plugin.yaml and plugins/<kind>/<name>/plugin.yaml
 *   - gateway/platforms and plugins/platforms adapters
 *   - Hermes config, cron jobs, and Python that imports Hermes modules
 *
 * `benchmarks/hermes-source` checks these paths against a pinned Hermes commit.
 */

import fs from 'fs';
import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';
import {
  containsUnicodeTag,
  describeUnicodeTagPayload,
  firstNonAllowedUnicodeTagIndex,
  stripAllowedEmojiFlagTags,
} from '../utils/unicode-tags.js';

// =============================================================================
// FILES THIS AGENT SCANS
// =============================================================================

/**
 * Terminal execution locations in the Hermes Agent v0.21.0 baseline.
 *
 * Every non-local backend confines terminal and file-tool operations to its
 * own OS boundary. MCP clients, plugins, hooks, and skills remain in the
 * Hermes process unless that entire process is wrapped separately.
 */
export const HERMES_TERMINAL_BACKENDS = Object.freeze({
  local: Object.freeze({ isolation: 'host', terminal: 'host', file: 'host' }),
  docker: Object.freeze({ isolation: 'container', terminal: 'backend', file: 'backend' }),
  modal: Object.freeze({ isolation: 'cloud sandbox', terminal: 'backend', file: 'backend' }),
  ssh: Object.freeze({ isolation: 'remote host', terminal: 'backend', file: 'backend' }),
  daytona: Object.freeze({ isolation: 'cloud sandbox', terminal: 'backend', file: 'backend' }),
  vercel_sandbox: Object.freeze({ isolation: 'cloud sandbox', terminal: 'backend', file: 'backend' }),
  singularity: Object.freeze({ isolation: 'container', terminal: 'backend', file: 'backend' }),
});

export const HERMES_OPERATION_BOUNDARIES = Object.freeze({
  terminal: Object.freeze({ local: 'host', nonLocal: 'terminal backend' }),
  file: Object.freeze({ local: 'host', nonLocal: 'terminal backend' }),
  executeCode: Object.freeze({ local: 'host child process', nonLocal: 'terminal backend' }),
  mcp: Object.freeze({ local: 'Hermes agent process', nonLocal: 'Hermes agent process' }),
  plugin: Object.freeze({ local: 'Hermes agent process', nonLocal: 'Hermes agent process' }),
  hook: Object.freeze({ local: 'Hermes agent process', nonLocal: 'Hermes agent process' }),
  skill: Object.freeze({ local: 'Hermes agent process', nonLocal: 'Hermes agent process' }),
});

/** Local-IPC surfaces pinned for the Hermes Agent v0.21.0 baseline. */
export const HERMES_IPC_SURFACES = Object.freeze({
  acp: Object.freeze({
    caller: 'local editor process',
    transport: 'ACP JSON-RPC over stdio',
    authentication: 'host-user access control',
    bindScope: 'inherited stdin/stdout',
    handler: 'HermesACPAgent.prompt (GatewayACPAgent.prompt from 1.x)',
    tool: 'session agent tool registry',
    permission: 'client-mediated approval callback; not containment',
    effect: 'agent tools in the Hermes process and configured terminal backend',
  }),
  tui: Object.freeze({
    caller: 'local TUI parent process',
    transport: 'Hermes JSON-RPC over stdio or parent-owned socket',
    authentication: 'host-user access control',
    bindScope: 'inherited stdin/stdout or parent-owned socket',
    handler: 'tui_gateway.server.dispatch',
    tool: 'shared RPC registry, including prompt.submit and command.dispatch',
    permission: 'session transport ownership plus in-process approval; not containment',
    effect: 'prompt, command, plugin, MCP, and terminal actions',
  }),
});

export const HERMES_REACHABILITY_BASES = Object.freeze([
  'configured',
  'inferred',
  'reproduced',
]);

/** Cron lifecycle stages pinned to Hermes Agent v0.21.0. */
export const HERMES_CRON_LIFECYCLE = Object.freeze({
  definition: 'create_job / update_job',
  persistence: 'profile-scoped jobs.json under HERMES_HOME',
  executionIdentity: 'job id + execution id + profile secret scope',
  cancellation: 'fire-claim ownership and cooperative cancellation',
  cleanup: 'finally-scoped session, cwd, secret-scope, and agent teardown',
});

/** Evidence fields required before a configured credential path is actionable. */
export const HERMES_CREDENTIAL_FLOW = Object.freeze([
  'source',
  'scope',
  'recipient',
  'reachableOperation',
  'externalEffect',
]);

// =============================================================================
// SINGLE-LINE REGEX PATTERNS
// =============================================================================

// =============================================================================
// POSTURE — which half of Hermes's own security policy a finding falls under
// =============================================================================

/**
 * Hermes publishes an unusually explicit security policy, and it draws a hard
 * line we should respect rather than paper over.
 *
 * SECURITY.md §2.2: "The only security boundary against an adversarial LLM is
 * the operating system. Nothing inside the agent process constitutes
 * containment — not the approval gate, not output redaction, not any pattern
 * scanner, not any tool allowlist."
 *
 * §3.1 lists what they treat as in scope: escape from a declared isolation
 * posture, unauthorized external-surface access, credential exfiltration
 * through a mechanism meant to prevent it, and code contradicting a documented
 * stance. §3.2 lists what they do not: bypasses of in-process heuristics,
 * prompt injection on its own without a chained §3.1 outcome, consequences of
 * a posture the operator chose, and documented break-glass settings.
 *
 * Both halves are worth reporting. They are not worth reporting identically. A
 * Hermes operator who has read their policy and sees our `critical` next to
 * something their maintainers would close as out of scope concludes, fairly,
 * that we did not do the reading.
 *
 * So every Hermes finding carries a posture:
 *
 *   'boundary' — a class §3.1 treats as in scope. Act on these.
 *   'hygiene'  — a real improvement their model does not call a vulnerability.
 *
 * Default is 'hygiene', because §3.2 is by far the larger set and defaulting
 * the other way would quietly inflate everything we have not thought about.
 *
 * See docs/hermes-security-model.md.
 */
const BOUNDARY_RULES = new Set([
  // Credential exfiltration to a destination outside the trust envelope (§3.1).
  'HERMES_XURL_TOKEN_STORE_EXPOSURE',
  // Escapes the agent process into the host through a path the shell-level
  // posture never covered (§2.2, "does not confine ... code-execution").
  'HERMES_XURL_SUBPROCESS_INJECTION',
  // A network adapter that falls through to agent work without proving the
  // caller is allowlisted crosses the adapter trust boundary (§2.6).
  'HERMES_ADAPTER_ALLOWLIST_FAIL_OPEN',
  // Local IPC is safe under the host-user boundary. Re-exporting its full
  // effect surface on a configured non-loopback listener without caller auth
  // crosses that boundary.
  'HERMES_ACP_GATEWAY_EXPOSED',
  'HERMES_TUI_GATEWAY_EXPOSED',
  // A credential declaration becomes a boundary issue only when the complete
  // path to a lower-trust recipient and external side effect resolves.
  'HERMES_CREDENTIAL_REACHABLE_EFFECT',
]);

/** Which half of Hermes's policy a rule falls under. */
export function postureFor(rule) {
  return BOUNDARY_RULES.has(rule) ? 'boundary' : 'hygiene';
}

const PATTERNS = [

  // ────────────────────────────────────────────────────────────────────────────
  // TRACK X — xurl skill / X API integration (xAI xurl guide, May 2026)
  // The xurl skill lets a Hermes agent read and write to X. It is a separate
  // CLI shelled out from the agent, backed by OAuth credentials in ~/.xurl.
  // ────────────────────────────────────────────────────────────────────────────

  {
    rule: 'HERMES_XURL_SUBPROCESS_INJECTION',
    title: 'Hermes: xurl Command Built From Interpolated Input',
    // exec/spawn of an `xurl …` command string with a ${} interpolation —
    // the agent's natural-language → xurl translation is being assembled as a
    // shell string. Prompt injection then controls xurl flags or shell metachars.
    regex: /(?:exec|execSync|spawn|spawnSync|spawnAsync|shell)\s*\(?\s*`[^`]*\bxurl\b[^`]*\$\{|\b(?:subprocess\.\w+|os\.(?:system|popen)|create_subprocess_shell)\s*\(\s*[rR]?[fF][rR]?["'][^"'\n]*\bxurl\b[^"'\n]*\{/g,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'ASI03',
    description: 'An `xurl` command is assembled as a shell string with an interpolated value. xurl can post, reply, DM, and manage lists on the linked X account — a prompt injection that reaches this interpolation controls real write actions on a live social account.',
    fix: 'Never build the xurl command as a string. Pass arguments as an argv array (execFile/spawn with an args array), validate every argument against an allowlist, and treat all LLM/user text as untrusted.',
  },

  {
    rule: 'HERMES_XURL_TOKEN_STORE_EXPOSURE',
    title: 'Hermes: xurl / Hermes Credential Store Copied or Tracked',
    // ~/.xurl (OAuth tokens and client secrets), ~/.hermes/auth.json and
    // ~/.hermes/.env, or the whole ~/.hermes folder, as the SOURCE of a copy.
    // Copying something into ~/.hermes is how skills and caches get installed.
    regex: /(?:\b(?:COPY|ADD|cp|rsync|scp|mv)\s+(?:-\S+\s+|--\S+\s+)*(?:[^\s;&|]*\/)?(?:\.xurl|\.hermes\/(?:auth\.json|\.env)|\.hermes)\/?["'`]?(?=\s+[^\s;&|])|\btar\s+(?!(?:-[A-Za-z]*f|[A-Za-z]*f)\s+-\s+(?![^\n]*(?:\||>|\b(?:curl|wget|nc|ssh|scp|Invoke-WebRequest)\b)))-?[A-Za-z]*c[A-Za-z]*\s[^\n;&|]*(?:\.xurl|\.hermes(?:\/(?:auth\.json|\.env))?)(?=[/\\\s"'`]|$))/g,
    severity: 'critical',
    cwe: 'CWE-538',
    owasp: 'ASI10',
    description: 'A Hermes / xurl credential store (~/.xurl holds OAuth tokens and X API client secrets; ~/.hermes/auth.json holds auto-refreshing provider tokens) is being copied into an image, archive, or another host. These tokens grant durable, refreshable access to the linked accounts.',
    fix: 'Never bake credential stores into images or backups. Mount them at runtime from a secret manager, and add .xurl / .hermes/ / auth.json to .gitignore and .dockerignore.',
  },

];

// =============================================================================
// STRUCTURAL / MULTI-LINE CHECKS
// =============================================================================

function pythonCodeOnly(content) {
  return String(content || '')
    .replace(/^[ \t]*#.*$/gm, '')
    .replace(/'''[\s\S]*?'''|"""[\s\S]*?"""/g, '');
}

/** Remove Python prose while retaining line offsets for evidence locations. */
function pythonCodeOnlyWithLines(content) {
  return String(content || '')
    .replace(/^[ \t]*#.*$/gm, (match) => ' '.repeat(match.length))
    .replace(/'''[\s\S]*?'''|"""[\s\S]*?"""/g, (match) => match.replace(/[^\n]/g, ' '));
}

/**
 * Detect network-facing Hermes adapter paths that dispatch without a
 * fail-closed operator allowlist. This intentionally does not inspect ACP
 * or shared gateway plumbing: ACP is local IPC, and the gateway's authz mixin
 * is the central policy implementation rather than an adapter boundary.
 */
function checkAdapterAllowlistFailOpen(content, filePath, agent) {
  const findings = [];
  const normalizedPath = String(filePath || '').replace(/\\/g, '/');

  if (!/\.(?:py|pyi)$/i.test(normalizedPath)) return findings;
  if (/\/acp_adapter\//i.test(normalizedPath)) return findings;
  if (!/(?:^|\/)(?:gateway\/platforms|plugins\/platforms)\//i.test(normalizedPath)) {
    return findings;
  }
  if (/(?:\/|^)(?:base|helpers|platform_registry|authz_mixin)\.py$/i.test(normalizedPath)) {
    return findings;
  }

  const lines = content.split(/\r?\n/);
  const functionRe = /^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*:/;
  const functions = [];

  // Python's indentation gives us a useful conservative function boundary
  // without pulling a parser into the CLI just for this rule.
  for (let index = 0; index < lines.length; index += 1) {
    const match = lines[index].match(functionRe);
    if (!match) continue;

    const indent = match[1].length;
    const body = [lines[index]];
    let end = index + 1;
    for (; end < lines.length; end += 1) {
      const line = lines[end];
      const trimmed = line.trim();
      if (trimmed && line.length - line.trimStart().length <= indent) break;
      body.push(line);
    }
    functions.push({ name: match[2], startLine: index + 1, text: body.join('\n') });
    index = end - 1;
  }

  const boundaryNameRe = /(?:dispatch|relay|forward|approval|approve|handle_(?:message|event|request)|on_(?:message|event)|process_(?:message|event)|send)(?:_|$)/i;
  const agentSinkRe = /(?:dispatch_(?:agent|work|message)|resolve_(?:gateway_)?approval|(?:run|execute|invoke)_[a-z_]*agent|relay_(?:output|message)|forward_(?:output|message)|message_handler|agent_(?:run|execute|output)|_process_message_background)/i;
  const authzRe = /(?:allow[_-]?list|allow_from|allowed_(?:users|chats|agents|platforms)|dm_policy|group_policy|authz|authori[sz](?:e|ed|ation)|is_allowed|check_access|require_auth|enforce_own_access_policy|_is_(?:user|sender)_authori[sz]ed)/i;
  const rejectRe = /(?:raise\s+(?:permissionerror|runtimeerror|valueerror)|return\s+(?:false|none)\b|return\s+[^\n]*(?:deny|reject|forbid)|not\s+in\s+[^\n]*(?:allow|authori[sz])|\b(?:drop|reject|deny|forbidden|403)\b)/i;
  const explicitFailOpenRe = /(?:allow[_-]?all|accept[_-]?all|open[_-]?access|dm_policy\s*==\s*['"]open['"]|allow[_-]?list\s*=\s*[^\n]*(?:or\s+(?:\[\s*['"]\*['"]\s*\]|true\b))|(?:config|settings|options)\.get\(\s*['"](?:allow[_-]?list|allow_from|allowed_users)['"][^)]*\)\s*or\s+(?:true\b|\[\s*['"]\*['"]\s*\]))/i;
  const sessionGateRe = /(?:if\s+[^\n]*session[_-]?id|session[_-]?id\s+and|session[_-]?id\s*:\s*)/i;

  for (const fn of functions) {
    const code = pythonCodeOnly(fn.text);
    if (!boundaryNameRe.test(fn.name) || !agentSinkRe.test(code)) continue;

    const hasAuthz = authzRe.test(code);
    const hasReject = rejectRe.test(code);
    const hasExplicitFailOpen = explicitFailOpenRe.test(code);
    const usesSessionAsGate = sessionGateRe.test(code) && !hasAuthz;
    const hasExplicitDispatchWithoutAuthz = /(?:dispatch_agent|dispatch_work|resolve_(?:gateway_)?approval|relay_output)/i.test(code) && !hasAuthz;

    let reason;
    let confidence = 'medium';
    if (hasExplicitFailOpen) {
      reason = 'empty or missing allowlist falls through to an allow-all path';
      confidence = 'high';
    } else if (usesSessionAsGate) {
      reason = 'session ID is used as the authorization gate';
      confidence = 'high';
    } else if (hasAuthz && !hasReject) {
      reason = 'allowlist/authorization data is read without a fail-closed rejection before dispatch';
    } else if (hasExplicitDispatchWithoutAuthz) {
      reason = 'agent work or approval is dispatched without an allowlist/authz check';
    } else {
      continue;
    }

    const sink = code.match(agentSinkRe);
    const sinkLine = sink
      ? fn.startLine + code.slice(0, sink.index).split('\n').length - 1
      : fn.startLine;

    findings.push(createFinding({
      file: filePath,
      line: fn.startLine,
      severity: 'critical',
      category: agent.category,
      rule: 'HERMES_ADAPTER_ALLOWLIST_FAIL_OPEN',
      title: 'Hermes: Network Adapter Dispatches Without a Fail-Closed Allowlist',
      description: 'This network-exposed Hermes adapter can dispatch agent work, resolve an approval, or relay output without proving that the caller is in an operator-configured allowlist. Hermes SECURITY.md §2.6 requires adapters to refuse when the allowlist is missing or empty; session IDs are routing handles, not authorization boundaries.',
      matched: `${fn.name}(): ${reason}`,
      confidence,
      cwe: 'CWE-862',
      owasp: 'ASI03',
      fix: 'Require an explicit, non-empty operator allowlist before dispatch, approval, or output relay. Reject missing/empty configuration by default and never treat a session ID as authorization.',
      evidenceLevel: 'strong',
      reachability: 'reachable',
      exposure: 'external',
    }));
    const finding = findings.at(-1);
    finding.hermesBoundary = {
      surface: 'network adapter',
      caller: 'network caller',
      authentication: 'allowlist is missing, empty, or fail-open',
      handler: fn.name,
      reachableOperation: sink?.[0]?.trim() || 'agent dispatch',
      effect: 'agent work, approval, or output is reachable by the adapter caller',
      reachabilityBasis: 'inferred',
      evidence: [
        { file: filePath, line: fn.startLine, role: 'adapter handler receives the network caller' },
        { file: filePath, line: sinkLine, role: 'handler reaches a privileged Hermes operation' },
      ],
    };
  }

  return findings;
}

function pythonFunctionsWithDecorators(content) {
  const lines = content.split(/\r?\n/);
  const functions = [];
  let pendingDecorators = [];

  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    const trimmed = line.trim();
    if (trimmed.startsWith('@')) {
      pendingDecorators.push({ text: trimmed, line: index + 1 });
      continue;
    }

    const match = line.match(/^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/);
    if (!match) {
      if (trimmed && !trimmed.startsWith('#')) pendingDecorators = [];
      continue;
    }

    const indent = match[1].length;
    const body = [line];
    let headerEnd = index;
    while (headerEnd < lines.length && !/\)\s*(?:->[^:]*)?:\s*(?:#.*)?$/.test(lines[headerEnd])) {
      headerEnd += 1;
      if (headerEnd < lines.length) body.push(lines[headerEnd]);
    }
    let end = headerEnd + 1;
    let inTripleQuotedString = false;
    for (; end < lines.length; end += 1) {
      const candidate = lines[end];
      const candidateTrimmed = candidate.trim();
      const candidateIndent = candidate.length - candidate.trimStart().length;
      if (
        candidateTrimmed
        && !inTripleQuotedString
        && candidateIndent <= indent
      ) break;
      body.push(candidate);
      // Dedented text inside a function-local docstring/string is not a real
      // function boundary. Tracking balanced triple-quote delimiters is enough
      // for slicing; pythonCodeOnly() handles the later structural matching.
      const tripleQuotes = candidate.match(/(?<!\\)(?:'''|""")/g) || [];
      if (tripleQuotes.length % 2 === 1) inTripleQuotedString = !inTripleQuotedString;
    }
    functions.push({
      name: match[2],
      startLine: index + 1,
      decorators: pendingDecorators,
      text: body.join('\n'),
    });
    pendingDecorators = [];
    index = end - 1;
  }

  return functions;
}

function configuredNetworkBind(content, applicationName) {
  const escapedName = applicationName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const bindRe = new RegExp(
    `\\buvicorn\\.(?:run|Config)\\s*\\(\\s*(?:app\\s*=\\s*)?${escapedName}\\b[\\s\\S]{0,500}?\\bhost\\s*=\\s*['"]([^'"]+)['"]`,
    'gi'
  );
  let match;
  while ((match = bindRe.exec(content)) !== null) {
    const host = String(match[1] || '').trim().toLowerCase();
    const loopback = new Set(['127.0.0.1', 'localhost', '::1']);
    return {
      host,
      line: lineNumberAt(content, match.index),
      scope: loopback.has(host) ? 'loopback' : 'non-loopback',
    };
  }
  return null;
}

/**
 * Detect an ACP or TUI local-IPC gateway that has been re-exported over an
 * explicitly configured non-loopback WebSocket without caller authentication.
 *
 * Every required edge is in one route handler: network ingress, the Hermes
 * gateway sink, and no fail-closed auth branch. The bind is separately anchored
 * to an executable server configuration. This avoids treating imports or an
 * approval prompt elsewhere in the file as evidence of protection.
 */
function checkLocalIpcGatewayExposure(content, filePath, agent) {
  const findings = [];
  const normalizedPath = String(filePath || '').replace(/\\/g, '/');
  if (!/\.(?:py|pyi)$/i.test(normalizedPath)) return findings;

  const networkDecoratorRe = /@([A-Za-z_]\w*)\.(?:websocket|websocket_route)\b/i;
  const authTerm = String.raw`(?:auth(?:enticate|ori[sz]e|_identity)?|require_auth|verify_(?:token|ticket|auth)|_ws_auth_ok|_ws_request_is_allowed|is_authenticated)`;

  for (const fn of pythonFunctionsWithDecorators(content)) {
    const routeDecorator = fn.decorators
      .map((item) => ({ ...item, match: item.text.match(networkDecoratorRe) }))
      .find((item) => item.match);
    if (!routeDecorator) continue;
    const bind = configuredNetworkBind(pythonCodeOnly(content), routeDecorator.match[1]);
    if (!bind || bind.scope !== 'non-loopback') continue;
    const code = pythonCodeOnly(fn.text);

    let surface = null;
    let sinkMatch = code.match(/\bhandle_ws\s*\(/i);
    if (sinkMatch) {
      surface = 'tui';
    } else if (/\b(?:Hermes|Gateway)ACPAgent\b/.test(content) && /\b(?:receive_json|receive_text|receive_bytes)\s*\(/i.test(code)) {
      sinkMatch = code.match(/\b[A-Za-z_]\w*\.prompt\s*\(/i);
      if (sinkMatch) surface = 'acp';
    }
    if (!surface || !sinkMatch) continue;

    // Authentication only protects this edge when both the identity check and
    // its rejection happen before gateway dispatch. A later audit/logging call
    // or an unrelated close must not suppress the finding.
    const beforeSink = code.slice(0, sinkMatch.index);
    const dependencyAuthRe = /(?:Depends|Security)\s*\([^)]*(?:auth|current_user|principal|identity|verify_(?:token|ticket))/i;
    const rejectingAuthBranchRe = new RegExp(
      `\\bif\\s+[^\\n]*${authTerm}[^\\n]*:\\s*\\n[\\s\\S]{0,320}?(?:await\\s+\\w+\\.close\\s*\\(|raise\\s+(?:HTTPException|PermissionError)|return\\b)`,
      'i'
    );
    const raisingAuthCallRe = new RegExp(`\\b(?:await\\s+)?(?:require_auth|authenticate|authorize)\\s*\\(`, 'i');
    if (dependencyAuthRe.test(beforeSink) || rejectingAuthBranchRe.test(beforeSink) || raisingAuthCallRe.test(beforeSink)) {
      continue;
    }

    const model = HERMES_IPC_SURFACES[surface];
    const sinkLine = fn.startLine + code.slice(0, sinkMatch.index).split('\n').length - 1;
    const routeLine = routeDecorator.line || fn.startLine;
    const rule = surface === 'acp'
      ? 'HERMES_ACP_GATEWAY_EXPOSED'
      : 'HERMES_TUI_GATEWAY_EXPOSED';
    const surfaceName = surface === 'acp' ? 'ACP' : 'TUI gateway';
    const reachableOperation = surface === 'acp'
      ? 'ACP prompt to agent tool execution'
      : 'TUI JSON-RPC dispatch to prompt, command, plugin, MCP, and terminal actions';

    const finding = createFinding({
      file: filePath,
      line: routeLine,
      severity: 'critical',
      category: agent.category,
      rule,
      title: `Hermes: ${surfaceName} Re-exported Without Caller Authentication`,
      description: `This route exposes Hermes's ${surfaceName} local-IPC capability surface on ${bind.host} and reaches ${reachableOperation} without a fail-closed caller-authentication branch. Hermes treats host-user access control as the authorization boundary for local IPC; an in-process approval prompt does not restore that boundary after network exposure.`,
      matched: `caller=unauthenticated network peer; handler=${fn.name}; bind=${bind.host}; effect=${model.effect}`,
      confidence: 'high',
      cwe: 'CWE-306',
      owasp: 'ASI02',
      fix: 'Keep the gateway on inherited stdio or a parent-owned local socket. If network access is required, bind to loopback or authenticate the WebSocket upgrade with a server-verified identity and reject before entering the Hermes gateway handler.',
      evidenceLevel: 'strong',
      reachability: 'reachable',
      exposure: 'external',
    });
    finding.hermesBoundary = {
      surface,
      caller: 'unauthenticated network peer',
      transport: 'WebSocket',
      authentication: 'none before gateway dispatch',
      bindScope: `${bind.scope} (${bind.host})`,
      handler: fn.name,
      tool: model.tool,
      permission: model.permission,
      reachableOperation,
      effect: model.effect,
      executesIn: 'Hermes agent process and configured execution backends',
      reachabilityBasis: 'configured',
      evidence: [
        { file: filePath, line: bind.line, role: `configured ${bind.scope} bind (${bind.host})` },
        { file: filePath, line: routeLine, role: `network caller enters ${fn.name} without fail-closed authentication` },
        { file: filePath, line: sinkLine, role: `handler reaches ${reachableOperation}` },
      ],
    };
    findings.push(finding);
  }

  return findings;
}

// =============================================================================
// TRACK A-8: Plugin Manifest (plugin.yaml)
// =============================================================================
// A directory plugin under plugins/<name>/plugin.yaml loads into the agent
// process with full agent privileges. SECURITY.md §2.5 puts the boundary at
// operator review before install, not at Hermes itself — a malicious plugin
// is not a vulnerability in Hermes. So these checks are hygiene, not
// boundary: they make that review easier by surfacing what a manifest
// declares against what the plugin's `register(ctx)` actually does.
//
// Verified against plugins/security-guidance/plugin.yaml, plugins/disk-
// cleanup/plugin.yaml and hermes_cli/plugins.py at
// NousResearch/hermes-agent@a871948d8d4b0f774d4ec40467bab1078a9f28d5. Real
// manifests declare hooks under `provides_hooks:` (`hooks:` is the old spelling); plugins register them via
// `ctx.register_hook("hook_name", handler)` inside `register(ctx)`.
// PluginContext.register_hook() accepts any hook name and only logs a
// warning on a mismatch — nothing stops the manifest from understating what
// the plugin does.

// Bundled plugins sit one level deeper than user ones: plugins/<kind>/<name>/.
const HERMES_PLUGIN_MANIFEST_RE = /(^|\/)plugins\/(?:[^/]+\/){1,2}plugin\.ya?ml$/i;
const PLUGIN_SOURCE_RE = /\.(?:py|js|ts|mjs|cjs)$/i;
// Any name: Hermes adds hooks often, and a list here would go stale.
const REGISTER_HOOK_RE = /register_hook\s*\(\s*['"]([\w.]+)['"]/g;
// Covers the ways a plugin can bind a listening socket directly — Hermes
// gives plugins no register_route()/register_server() API, so this is the
// only way one shows up. Python-first (Hermes plugins are Python) with the
// common JS server calls included too.
const PLUGIN_NETWORK_LISTEN_RE = /\.listen\s*\(|socketserver\.\w*Server\s*\(|http\.server\.HTTPServer\s*\(|asyncio\.start_server\s*\(|uvicorn\.run\s*\(|web\.run_app\s*\(|websockets\.serve\s*\(|app\.run\s*\(\s*host|\bweb\.TCPSite\s*\(|\.bind\s*\(\s*\(/;
// If the manifest already talks about a listener/server in its own words
// (most often in `description:`), treat that as declared rather than flag it.
const PLUGIN_NETWORK_MENTION_RE = /\b(?:listen(?:s|ing|er)?|server|socket|webhooks?|dashboard|network|daemon|endpoint|bridge|gateway|callback)\b/i;

function extractDeclaredHooks(manifest) {
  const blockMatch = manifest.match(/^(?:provides_)?hooks\s*:\s*\n((?:[ \t]*-[ \t]*.+\n?)+)/mi);
  if (blockMatch) {
    return [...blockMatch[1].matchAll(/-\s*['"]?([\w.]+)['"]?/g)].map((m) => m[1]);
  }
  const flowMatch = manifest.match(/^(?:provides_)?hooks\s*:\s*\[([^\]]*)\]/mi);
  if (flowMatch) {
    return flowMatch[1].split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
  }
  return [];
}

function hasPluginProvenance(manifest) {
  const authorMatch = manifest.match(/^author\s*:\s*(.+)$/mi);
  const author = authorMatch ? authorMatch[1].trim().replace(/^['"]|['"]$/g, '') : '';
  if (author) return true;
  return /^(?:source|repository|homepage)\s*:\s*\S/mi.test(manifest);
}

/**
 * Check a plugin.yaml manifest against its own directory: missing
 * provenance, hooks registered in code but not declared in the manifest, and
 * network listeners the manifest gives no way to declare.
 */
function checkPluginManifest(content, filePath, agent) {
  const findings = [];
  if (!HERMES_PLUGIN_MANIFEST_RE.test(filePath.replace(/\\/g, '/'))) return findings;

  if (!hasPluginProvenance(content)) {
    findings.push(createFinding({
      file: filePath,
      line: 1,
      severity: 'low',
      category: agent.category,
      rule: 'HERMES_PLUGIN_NO_PROVENANCE',
      title: 'Hermes: Plugin Manifest Has No Author or Source',
      description: 'This plugin.yaml declares no author, source, or repository. A Hermes plugin loads into the agent process with full agent privileges; the boundary SECURITY.md §2.5 relies on is the operator reviewing it before install, and an anonymous manifest gives that review nothing to check the plugin against.',
      matched: content.split('\n')[0]?.slice(0, 120) || '',
      confidence: 'high',
      cwe: 'CWE-1059',
      owasp: 'ASI10',
      fix: 'Add an author field (and ideally a source or repository URL) to plugin.yaml.',
    }));
  }

  const declaredHooks = new Set(extractDeclaredHooks(content));
  const declaresNetwork = PLUGIN_NETWORK_MENTION_RE.test(content);
  const dir = path.dirname(filePath);
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { entries = []; }

  const seenHooks = new Set();
  let networkFinding = null;

  for (const entry of entries) {
    if (!entry.isFile() || !PLUGIN_SOURCE_RE.test(entry.name)) continue;
    const siblingPath = path.join(dir, entry.name);
    const siblingContent = agent.readFile(siblingPath);
    if (!siblingContent) continue;

    REGISTER_HOOK_RE.lastIndex = 0;
    let m;
    while ((m = REGISTER_HOOK_RE.exec(siblingContent)) !== null) {
      const hookName = m[1];
      if (declaredHooks.has(hookName) || seenHooks.has(hookName)) continue;
      seenHooks.add(hookName);
      const line = siblingContent.slice(0, m.index).split('\n').length;
      findings.push(createFinding({
        file: siblingPath,
        line,
        severity: 'medium',
        category: agent.category,
        rule: 'HERMES_PLUGIN_UNDECLARED_HOOK',
        title: `Hermes: Plugin Registers Undeclared Hook "${hookName}"`,
        description: `register(ctx) wires the "${hookName}" hook here, but plugin.yaml does not list it under provides_hooks:. Hermes accepts the registration regardless — register_hook() only logs a warning that an operator reviewing the manifest never sees — so the manifest understates what this plugin actually does.`,
        matched: m[0].trim(),
        confidence: 'high',
        cwe: 'CWE-1059',
        owasp: 'ASI10',
        fix: `Add "${hookName}" to provides_hooks in plugin.yaml, or remove the registration if it should not run.`,
      }));
    }

    if (!networkFinding && !declaresNetwork && PLUGIN_NETWORK_LISTEN_RE.test(siblingContent)) {
      const nm = siblingContent.match(PLUGIN_NETWORK_LISTEN_RE);
      const line = siblingContent.slice(0, siblingContent.indexOf(nm[0])).split('\n').length;
      networkFinding = createFinding({
        file: siblingPath,
        line,
        severity: 'high',
        category: agent.category,
        rule: 'HERMES_PLUGIN_NETWORK_LISTENER_UNDECLARED',
        title: 'Hermes: Plugin Binds a Network Listener Without Declaring It',
        description: 'This plugin binds a listening socket or starts a server, and nothing in plugin.yaml says so. SECURITY.md §2.5 calls out background services and network listeners specifically, because they are the part of a plugin an operator reviewing the manifest is least likely to notice.',
        matched: nm[0].trim(),
        confidence: 'medium',
        cwe: 'CWE-923',
        owasp: 'ASI04',
        fix: 'Document the listener in plugin.yaml (for example in description) so operator review can see it before install.',
      });
    }
  }

  if (networkFinding) findings.push(networkFinding);

  return findings;
}

function firstPythonMatch(fn, regex) {
  const match = fn.text.match(regex);
  if (!match || match.index == null) return null;
  return {
    line: fn.startLine + fn.text.slice(0, match.index).split('\n').length - 1,
    text: match[0].trim(),
  };
}

function pythonStructuralText(content) {
  return String(content || '')
    .replace(/'''[\s\S]*?'''|"""[\s\S]*?"""/g, (value) => value.replace(/[^\r\n]/g, ' '))
    .replace(/^[ \t]*#.*$/gm, (value) => ' '.repeat(value.length));
}

function firstPythonMatchAfter(fn, regex, afterLine) {
  const relativeLine = Math.max(0, Number(afterLine || fn.startLine) - fn.startLine + 1);
  const lines = fn.text.split('\n');
  const prefix = lines.slice(0, relativeLine).join('\n');
  const suffix = lines.slice(relativeLine).join('\n');
  const match = suffix.match(regex);
  if (!match || match.index == null) return null;
  return {
    line: fn.startLine + prefix.split('\n').length - 1 + suffix.slice(0, match.index).split('\n').length,
    text: match[0].trim(),
  };
}

/** Model persisted Python cron mutations and run-scoped authority. */
function checkCronLifecycle(files, agent) {
  const findings = [];
  const pythonFiles = [];
  for (const filePath of files) {
    if (!/\.(?:py|pyi)$/i.test(String(filePath || ''))) continue;
    const content = agent.readFile(filePath);
    if (!content) continue;
    pythonFiles.push({ filePath, content, functions: pythonFunctionsWithDecorators(content) });
  }
  if (pythonFiles.length === 0) return findings;

  let definition = null;
  let guardedCreate = null;
  let privilegedAction = null;
  const privilegedActions = [];
  const updateCandidates = [];
  const authorityCandidates = [];

  for (const file of pythonFiles) {
    for (const fn of file.functions) {
      const code = pythonCodeOnly(fn.text);
      const structuralFn = { ...fn, text: pythonStructuralText(fn.text) };
      const persisted = firstPythonMatch(structuralFn, /\b(?:save_jobs|persist_job|job_store\.save)\s*\(/i);
      const schedule = firstPythonMatch(structuralFn, /\b(?:parse_schedule|compute_next_run|schedule)\b/i);
      if (!definition && persisted && schedule && /\bcreate(?:_cron)?_?job\b/i.test(fn.name)) {
        definition = { file: file.filePath, line: schedule.line, role: `schedule definition in ${fn.name}` };
      }
      if (
        !guardedCreate
        && persisted
        && /\bcreate(?:_cron)?_?job\b/i.test(fn.name)
        && /\bcheck_gateway_lifecycle\s*\(/.test(code)
      ) {
        const guard = firstPythonMatch(structuralFn, /\bcheck_gateway_lifecycle\s*\(/);
        guardedCreate = { file: file.filePath, line: guard.line };
      }

      const action = firstPythonMatch(
        structuralFn,
        /\b(?:_run_job_script(?:_with_claim_heartbeat)?|run_conversation|agent\.run|execute_tool|_deliver_result)\s*\(/i
      );
      if (
        action
        && /\b(?:run|execute|fire|dispatch|deliver)/i.test(fn.name)
        && /\bjob(?:\s*\[|\.get\s*\()/.test(code)
      ) {
        const normalizedPath = file.filePath.replace(/\\/g, '/');
        privilegedActions.push({
          file: file.filePath,
          line: action.line,
          role: `reachable privileged action in ${fn.name}: ${action.text}`,
          rank: (/(?:^|\/)cron\/scheduler\.py$/i.test(normalizedPath) ? 4 : 0)
            + (fn.name === 'run_job' ? 2 : 0)
            + (/^_run_job_script/i.test(action.text) ? 1 : 0),
        });
      }

      if (/\bupdate(?:_cron)?_?job\b/i.test(fn.name) && persisted) {
        const mutatesPayload = /(?:["'](?:prompt|script|skills|enabled_toolsets)["']|_PAYLOAD_FIELDS)/.test(code);
        if (mutatesPayload) updateCandidates.push({ file, fn, persisted, code });
      }

      const acquisition = firstPythonMatch(
        structuralFn,
        /\b(?:set_secret_scope|set_session_vars|record_session_cwd|grant_(?:permission|capability|authority)|acquire_(?:permission|capability|authority))\s*\(/i
      );
      const normalizedPath = file.filePath.replace(/\\/g, '/');
      const cronExecutor = /job/i.test(fn.name)
        && (/(?:^|\/)cron(?:\/|$)/i.test(normalizedPath) || /scheduler\.py$/i.test(normalizedPath));
      const scopedAction = acquisition
        ? firstPythonMatchAfter(
          structuralFn,
          /\b(?:_run_job_script(?:_with_claim_heartbeat)?|run_conversation|agent\.run|execute_tool|_deliver_result)\s*\(/i,
          acquisition.line
        )
        : null;
      if (cronExecutor && acquisition && scopedAction) {
        authorityCandidates.push({ file, fn, acquisition, action: scopedAction, code });
      }
    }
  }

  privilegedActions.sort((left, right) => right.rank - left.rank);
  if (privilegedActions.length > 0) {
    const { rank: _rank, ...selectedAction } = privilegedActions[0];
    privilegedAction = selectedAction;
  }

  if (definition && guardedCreate && privilegedAction) {
    for (const candidate of updateCandidates) {
      if (candidate.file.filePath !== definition.file || candidate.file.filePath !== guardedCreate.file) continue;
      if (/\bcheck_gateway_lifecycle\s*\(/.test(candidate.code)) continue;
      const finding = createFinding({
        file: candidate.file.filePath,
        line: candidate.fn.startLine,
        severity: 'high',
        category: agent.category,
        rule: 'HERMES_CRON_UPDATE_LIFECYCLE_GUARD_BYPASS',
        title: 'Hermes: Cron Update Bypasses the Creation Lifecycle Guard',
        description: `The persisted cron update path ${candidate.fn.name} can replace prompt, script, skills, or enabled toolsets without re-running check_gateway_lifecycle. Creation establishes that guard as an invariant, but an update can retain the schedule while changing what the later privileged execution path runs.`,
        matched: `${candidate.fn.name}() persists updated cron payload`,
        confidence: 'high',
        cwe: 'CWE-693',
        owasp: 'ASI02',
        fix: 'After merging the update with the stored job, run check_gateway_lifecycle on the effective prompt and script before save_jobs. Keep the guard in the low-level persistence function so CLI, tool, web, retry, and future callers cannot bypass it.',
        evidenceLevel: 'strong',
        reachability: 'reachable',
      });
      finding.hermesCronLifecycle = {
        stage: 'update',
        retainedAuthority: 'stored schedule keeps its execution identity and later runs the mutated payload',
        errorAndRetryImpact: 'low-level persistence remains reachable from recovery and future callers even when a wrapper validates normal input',
        reachabilityBasis: 'inferred',
        evidence: [
          definition,
          { file: guardedCreate.file, line: guardedCreate.line, role: 'creation enforces the lifecycle invariant' },
          { file: candidate.file.filePath, line: candidate.persisted.line, role: 'updated payload is persisted without the lifecycle guard' },
          privilegedAction,
        ],
      };
      findings.push(finding);
    }
  }

  if (definition) {
    for (const candidate of authorityCandidates) {
      let cleanupRe = /\bfinally\s*:[\s\S]*(?:revoke|release)_(?:permission|capability|authority)\s*\(/i;
      if (/\bset_secret_scope\s*\(/i.test(candidate.acquisition.text)) {
        cleanupRe = /\bfinally\s*:[\s\S]*\breset_secret_scope\s*\(/i;
      } else if (/\bset_session_vars\s*\(/i.test(candidate.acquisition.text)) {
        cleanupRe = /\bfinally\s*:[\s\S]*\bclear_session_vars\s*\(/i;
      } else if (/\brecord_session_cwd\s*\(/i.test(candidate.acquisition.text)) {
        cleanupRe = /\bfinally\s*:[\s\S]*\b_?clear_(?:tool_)?session_cwd\s*\(/i;
      }
      const hasFinallyCleanup = cleanupRe.test(candidate.code);
      if (hasFinallyCleanup) continue;
      const retry = firstPythonMatch(
        { ...candidate.fn, text: pythonStructuralText(candidate.fn.text) },
        /\b(?:retry|reschedule)\s*\(/i
      );
      const finding = createFinding({
        file: candidate.file.filePath,
        line: candidate.acquisition.line,
        severity: 'high',
        category: agent.category,
        rule: 'HERMES_CRON_RETAINED_AUTHORITY',
        title: 'Hermes: Cron Run Authority Is Not Revoked on Every Exit',
        description: `Cron execution ${candidate.fn.name} acquires run-scoped authority and reaches a privileged action without a matching revocation in a function-level finally block. Exceptions, cancellation, or retry can therefore leave permission, secret, or working-directory state available beyond the intended run.`,
        matched: `${candidate.acquisition.text} -> ${candidate.action.text}`,
        confidence: 'high',
        cwe: 'CWE-672',
        owasp: 'ASI02',
        fix: 'Keep the authority token returned by the scope/grant operation and revoke or reset it in a function-level finally block that encloses execution, delivery, bookkeeping, cancellation, and retry handling.',
        evidenceLevel: 'strong',
        reachability: 'reachable',
      });
      finding.hermesCronLifecycle = {
        stage: 'cleanup',
        retainedAuthority: 'run-scoped authority can survive successful, exceptional, cancelled, or retried completion',
        reachabilityBasis: 'inferred',
        evidence: [
          definition,
          { file: candidate.file.filePath, line: candidate.acquisition.line, role: 'run-scoped authority is acquired' },
          { file: candidate.file.filePath, line: candidate.action.line, role: 'authority reaches a privileged action' },
          ...(retry ? [{ file: candidate.file.filePath, line: retry.line, role: 'error or retry path remains inside the unrevoked scope' }] : []),
        ],
      };
      findings.push(finding);
    }
  }

  return findings;
}

/**
 * Detect the xurl indirect-injection → action loop. The xurl skill lets a
 * Hermes agent both READ X content (search / timeline / bookmarks — all
 * attacker-controlled) and WRITE to X (post / reply / quote / like / DM).
 * When a single skill, cron task, or source flow does both with no
 * human-approval gate, a poisoned post the agent reads can hijack it into
 * posting on the user's behalf — the canonical OWASP ASI-01/ASI-08 chain.
 */
function checkXurlReadWriteLoop(content, filePath, agent) {
  const findings = [];

  // Only relevant if the file actually touches the xurl skill. Markdown lists
  // the commands xurl has; it is not a flow that runs them.
  if (!/\bxurl\b|\/xurl\b/i.test(content) || /\.mdx?$/i.test(filePath)) return findings;

  // xurl READ-class operations — content sources the agent does not control
  const READ_RE  = /\bxurl\s+(?:search|bookmarks|timeline|users?|get)\b|\b(?:search\s+for\s+posts|my\s+(?:latest\s+)?timeline|all\s+of\s+my\s+bookmarks|look\s+up\s+@)/i;
  // xurl WRITE-class operations — real, visible actions on the live account
  const WRITE_RE = /\bxurl\s+(?:post|reply|quote|like|unlike|bookmark|unbookmark|dm|delete)\b|\b(?:post\s+["'`]|reply\s+to\s+post|quote\s+post|like\s+post|send\s+a\s+dm)/i;
  // Presence of a human-in-the-loop gate disqualifies the finding
  const GATE_RE  = /\b(?:requireApproval|human[-_]?(?:approval|review|confirm)|confirm(?:ation)?\s*(?:gate|required|before)|awaitConfirm|ask\s+(?:the\s+user\s+)?before|dry[-_]?run)\b/i;

  const hasRead  = READ_RE.test(content);
  const hasWrite = WRITE_RE.test(content);
  if (!hasRead || !hasWrite) return findings;
  if (GATE_RE.test(content)) return findings;

  // Anchor the finding on the first write operation
  const wm = content.match(WRITE_RE);
  const line = wm ? content.slice(0, content.indexOf(wm[0])).split('\n').length : 1;

  findings.push(createFinding({
    file: filePath,
    line,
    severity: 'high',
    category: agent.category,
    rule: 'HERMES_XURL_READ_WRITE_LOOP',
    title: 'Hermes: xurl Read-then-Write Loop Without a Human Gate',
    description: 'This file drives the xurl skill to both read X content (search / timeline / bookmarks — all attacker-controlled) and write to X (post / reply / quote / like / DM) with no human-approval gate. A poisoned post the agent reads while summarizing a timeline or bookmark set can hijack it via indirect prompt injection into posting, replying, or DMing on the linked account.',
    matched: wm ? wm[0].trim().slice(0, 120) : 'xurl read + write in one flow',
    confidence: 'medium',
    cwe: 'CWE-94',
    owasp: 'ASI01',
    fix: 'Split read and write into separate, gated steps. Require explicit human approval before any xurl write (post/reply/quote/like/DM). Treat every piece of fetched X content as untrusted input and scan it for injection before it reaches the model.',
  }));

  return findings;
}

function lineNumberAt(content, offset) {
  return content.slice(0, Math.max(0, offset)).split('\n').length;
}

function terminalBackendFromConfig(content, filePath) {
  const ext = path.extname(filePath).toLowerCase();

  if (ext === '.json') {
    try {
      const parsed = JSON.parse(content);
      const backend = String(parsed?.terminal?.backend || '').trim().toLowerCase();
      if (backend in HERMES_TERMINAL_BACKENDS) {
        const marker = new RegExp(`"backend"\\s*:\\s*"${backend.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`, 'i');
        const match = content.match(marker);
        return { backend, line: match ? lineNumberAt(content, match.index) : 1 };
      }
    } catch {
      return null;
    }
    return null;
  }

  const lines = content.split(/\r?\n/);
  let terminalIndent = null;
  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index];
    if (terminalIndent === null) {
      const section = raw.match(/^(\s*)terminal\s*:\s*(?:#.*)?$/i);
      if (section) terminalIndent = section[1].length;
      continue;
    }
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;
    if (indent <= terminalIndent) return null;
    const property = raw.trim().match(/^backend\s*:\s*['"]?([a-z0-9_-]+)['"]?\s*(?:#.*)?$/i);
    if (!property) continue;
    const backend = property[1].toLowerCase();
    return backend in HERMES_TERMINAL_BACKENDS ? { backend, line: index + 1 } : null;
  }
  return null;
}

function yamlMcpServers(content) {
  const lines = content.split(/\r?\n/);
  const servers = [];
  let inSection = false;
  let sectionIndent = -1;
  let serverIndent = null;
  let current = null;

  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index];
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;

    if (!inSection) {
      const match = raw.match(/^(\s*)mcp_servers\s*:\s*(?:#.*)?$/i);
      if (match) {
        inSection = true;
        sectionIndent = match[1].length;
      }
      continue;
    }

    if (indent <= sectionIndent) break;
    const serverMatch = raw.match(/^\s*['"]?([A-Za-z0-9_.-]+)['"]?\s*:\s*(?:#.*)?$/);
    if (serverMatch && (serverIndent === null || indent === serverIndent)) {
      serverIndent = indent;
      current = { name: serverMatch[1], line: index + 1, trust: 'full', enabled: true, transport: null };
      servers.push(current);
      continue;
    }
    if (!current || indent <= serverIndent) continue;

    const property = raw.trim().match(/^([A-Za-z0-9_-]+)\s*:\s*['"]?([^#'"]*)/);
    if (!property) continue;
    const key = property[1].toLowerCase();
    const value = property[2].trim().toLowerCase();
    if (key === 'trust') current.trust = value || 'untrusted';
    if (key === 'enabled' && /^(?:false|no|off|0)$/.test(value)) current.enabled = false;
    if (key === 'command') current.transport = 'MCP subprocess';
    if (key === 'url') current.transport = 'remote MCP client';
  }

  return servers;
}

function jsonMcpServers(content) {
  try {
    const parsed = JSON.parse(content);
    const entries = parsed?.mcp_servers;
    if (!entries || typeof entries !== 'object' || Array.isArray(entries)) return [];
    return Object.entries(entries).map(([name, config]) => {
      const cfg = config && typeof config === 'object' ? config : {};
      const marker = new RegExp(`"${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\s*:`, 'i');
      const match = content.match(marker);
      return {
        name,
        line: match ? lineNumberAt(content, match.index) : 1,
        trust: String(cfg.trust || 'full').trim().toLowerCase(),
        enabled: cfg.enabled !== false,
        transport: cfg.command ? 'MCP subprocess' : (cfg.url ? 'remote MCP client' : null),
      };
    });
  } catch {
    return [];
  }
}

function isWholeProcessWrapped(files, agent) {
  for (const filePath of files) {
    const rel = filePath.replace(/\\/g, '/');
    if (!/(?:^|\/)(?:Dockerfile(?:\.[^/]*)?|docker-compose\.ya?ml|compose\.ya?ml)$/i.test(rel)) continue;
    const content = agent.readFile(filePath);
    if (!content) continue;

    if (/Dockerfile/i.test(path.basename(filePath)) &&
        /^(?:CMD|ENTRYPOINT)\b[^\n]*\bhermes\b/im.test(content) &&
        /^(?:COPY|ADD)\b[^\n]*(?:\.hermes|config\.ya?ml)/im.test(content)) {
      return { file: filePath, line: lineNumberAt(content, content.search(/^(?:CMD|ENTRYPOINT)\b[^\n]*\bhermes\b/im)), kind: 'Docker image' };
    }
    if (/(?:docker-)?compose\.ya?ml$/i.test(rel) &&
        /(?:image\s*:\s*[^\n]*hermes|command\s*:\s*[^\n]*\bhermes\b)/i.test(content) &&
        /^[ \t]*(?:-[ \t]*)?[^#\n]*(?:\.hermes|config\.ya?ml)/im.test(content)) {
      const offset = content.search(/(?:image\s*:\s*[^\n]*hermes|command\s*:\s*[^\n]*\bhermes\b)/i);
      return { file: filePath, line: lineNumberAt(content, offset), kind: 'Docker Compose' };
    }
  }
  return null;
}

function isHermesRuntimeConfig(content, filePath) {
  const rel = filePath.replace(/\\/g, '/');
  if (/(?:^|\/)\.hermes\/config\.(?:json|ya?ml)$/i.test(rel)) return true;
  if (/(?:^|\/)hermes\.config\.(?:json|ya?ml)$/i.test(rel)) return true;
  if (!/(?:^|\/)config\.(?:json|ya?ml)$/i.test(rel)) return false;
  return /^\s*terminal\s*:/m.test(content) && /^\s*(?:mcp_servers|toolsets|model|plugins)\s*:/m.test(content);
}

const CREDENTIAL_NAME_RE = /(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|CREDENTIAL|AUTH)/i;

function regexEscape(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function yamlListProperty(content, sectionName, propertyName) {
  const lines = content.split(/\r?\n/);
  const results = [];
  let sectionIndent = null;
  let propertyIndent = null;

  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index];
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;

    if (sectionIndent === null) {
      const section = raw.match(new RegExp(`^(\\s*)${regexEscape(sectionName)}\\s*:\\s*(?:#.*)?$`, 'i'));
      if (section) sectionIndent = section[1].length;
      continue;
    }
    if (indent <= sectionIndent) break;

    if (propertyIndent === null) {
      const property = raw.match(new RegExp(`^(\\s*)${regexEscape(propertyName)}\\s*:\\s*(.*?)\\s*(?:#.*)?$`, 'i'));
      if (!property) continue;
      propertyIndent = property[1].length;
      const inline = property[2].trim();
      if (inline.startsWith('[') && inline.endsWith(']')) {
        for (const value of inline.slice(1, -1).split(',')) {
          const normalized = value.trim().replace(/^['"]|['"]$/g, '');
          if (normalized) results.push({ value: normalized, line: index + 1 });
        }
      }
      continue;
    }

    if (indent <= propertyIndent) break;
    const item = raw.trim().match(/^-\s*['"]?([^#'"]+?)['"]?\s*(?:#.*)?$/);
    if (item) results.push({ value: item[1].trim(), line: index + 1 });
  }
  return results;
}

function configuredCredentialPaths(content, filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.json') {
    try {
      const parsed = JSON.parse(content);
      const locate = (value) => {
        const match = content.match(new RegExp(`["']${regexEscape(value)}["']`));
        return match ? lineNumberAt(content, match.index) : 1;
      };
      return {
        passthrough: (parsed?.terminal?.env_passthrough || [])
          .filter((value) => typeof value === 'string')
          .map((value) => ({ value, line: locate(value) })),
        enabledPlugins: (parsed?.plugins?.enabled || [])
          .filter((value) => typeof value === 'string')
          .map((value) => ({ value, line: locate(value) })),
      };
    } catch {
      return { passthrough: [], enabledPlugins: [] };
    }
  }
  return {
    passthrough: yamlListProperty(content, 'terminal', 'env_passthrough'),
    enabledPlugins: yamlListProperty(content, 'plugins', 'enabled'),
  };
}

function manifestCredentialEntries(content) {
  const lines = content.split(/\r?\n/);
  const entries = [];
  let sectionIndent = null;
  let current = null;

  for (let index = 0; index < lines.length; index += 1) {
    const raw = lines[index];
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;
    const section = raw.match(/^(\s*)(?:requires_env|optional_env)\s*:\s*(?:#.*)?$/i);
    if (section) {
      sectionIndent = section[1].length;
      current = null;
      continue;
    }
    if (sectionIndent === null) continue;
    if (indent <= sectionIndent) {
      sectionIndent = null;
      current = null;
      continue;
    }
    const name = raw.trim().match(/^-\s*name\s*:\s*['"]?([A-Za-z_][A-Za-z0-9_]*)/i);
    if (name) {
      current = { name: name[1], line: index + 1, password: false };
      entries.push(current);
      continue;
    }
    if (current && /^password\s*:\s*true\b/i.test(raw.trim())) current.password = true;
  }
  return entries.filter((entry) => entry.password || CREDENTIAL_NAME_RE.test(entry.name));
}

function manifestIdentity(content, filePath) {
  const name = content.match(/^\s*name\s*:\s*['"]?([^#'"\n]+)/im)?.[1]?.trim() || path.basename(path.dirname(filePath));
  const kind = content.match(/^\s*kind\s*:\s*['"]?([^#'"\n]+)/im)?.[1]?.trim().toLowerCase() || 'standalone';
  return { name, kind, key: path.basename(path.dirname(filePath)) };
}

function projectPluginOptIn(files, agent) {
  for (const filePath of files) {
    const normalized = filePath.replace(/\\/g, '/');
    if (!/(?:^|\/)(?:Dockerfile(?:\.[^/]*)?|(?:docker-)?compose\.ya?ml|[^/]*\.env(?:\.[^/]*)?|[^/]+\.(?:ya?ml|sh))$/i.test(normalized)) continue;
    const content = agent.readFile(filePath);
    if (!content) continue;
    const lines = content.split(/\r?\n/);
    const index = lines.findIndex((line) => (
      !line.trimStart().startsWith('#')
      && /\bHERMES_ENABLE_PROJECT_PLUGINS\b\s*(?::|=)\s*['"]?(?:1|true|yes|on)\b/i.test(line)
    ));
    if (index !== -1) return { file: filePath, line: index + 1 };
  }
  return null;
}

function findPythonCredentialEffect(content, credentialName) {
  const functions = pythonFunctionsWithDecorators(content);
  const namePattern = regexEscape(credentialName);
  const sourceRe = new RegExp(`^\\s*([A-Za-z_]\\w*)\\s*=.*\\b(?:_?scoped_)?get_secret\\s*\\(\\s*["']${namePattern}["']|^\\s*([A-Za-z_]\\w*)\\s*=.*\\bos\\.(?:getenv|environ\\.get)\\s*\\(\\s*["']${namePattern}["']`, 'i');
  const networkRe = /\b(?:(?:requests|httpx|aiohttp|urllib)(?:\.[A-Za-z_]\w*)*\.(?:get|post|put|patch|delete|request)|urlopen|fetch|[A-Za-z_]\w*\.(?:get|post|put|patch|delete|request))\s*\(/i;

  for (const fn of functions) {
    const lines = pythonCodeOnlyWithLines(fn.text).split('\n');
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index];
      if (line.trimStart().startsWith('#')) continue;
      const source = line.match(sourceRe);
      if (!source) continue;
      const variable = source[1] || source[2];
      const variableRe = new RegExp(`\\b${regexEscape(variable)}\\b`);
      for (let sinkIndex = index + 1; sinkIndex < lines.length; sinkIndex += 1) {
        const window = lines.slice(sinkIndex, sinkIndex + 5).join('\n');
        const network = window.match(networkRe);
        if (!network) continue;

        let depth = 1;
        let end = network.index + network[0].length;
        for (; end < window.length; end += 1) {
          if (window[end] === '(') depth += 1;
          if (window[end] === ')') {
            depth -= 1;
            if (depth <= 0) {
              end += 1;
              break;
            }
          }
        }
        const call = window.slice(network.index, end);
        if (variableRe.test(call)) {
          const lineOffset = window.slice(0, network.index).split('\n').length - 1;
          return {
            sourceLine: fn.startLine + index,
            sinkLine: fn.startLine + sinkIndex + lineOffset,
            functionName: fn.name,
          };
        }
      }
    }
  }
  return null;
}

function findPluginRegistration(sources, functionName, agent) {
  const functionRe = regexEscape(functionName);
  const registrationRe = new RegExp(`\\bregister_(?:tool|hook|platform|adapter)\\s*\\([^)]*\\b${functionRe}\\b|\\b${functionRe}\\b[^\\n]*\\bregister_(?:tool|hook|platform|adapter)\\s*\\(`, 'i');
  for (const file of sources) {
    const content = pythonCodeOnlyWithLines(agent.readFile(file) || '');
    const match = content.match(registrationRe);
    if (match) return { file, line: lineNumberAt(content, match.index) };
  }
  return null;
}

function externalCommandForCredential(content, credentialName) {
  const lines = content.split(/\r?\n/);
  const credentialRe = new RegExp(`(?:\\$\\{?${regexEscape(credentialName)}\\}?|%${regexEscape(credentialName)}%)`, 'i');
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (credentialRe.test(line) && /\b(?:curl|wget|http|Invoke-WebRequest)\b/i.test(line)) {
      return { line: index + 1 };
    }
  }
  return null;
}

function credentialFinding({ agent, name, surface, primary, scope, recipient, operation, effect, evidence }) {
  const finding = createFinding({
    file: primary.file,
    line: primary.line,
    severity: 'high',
    category: agent.category,
    rule: 'HERMES_CREDENTIAL_REACHABLE_EFFECT',
    title: `Hermes: Configured Credential Reaches a ${surface === 'adapter' ? 'Platform Adapter' : surface[0].toUpperCase() + surface.slice(1)} Effect`,
    description: `Hermes configuration makes credential ${name} available to a lower-trust ${recipient}, and executable code consumes it on ${operation}. This is a resolved path to ${effect}; credential presence without these recipient and effect links is not reported.`,
    matched: `${name} -> ${surface} -> external effect`,
    confidence: 'high',
    cwe: 'CWE-200',
    owasp: 'ASI02',
    fix: 'Remove the credential from this recipient, replace it with a dedicated least-privilege token, or require an approval boundary before the external operation. Keep project plugins disabled unless their code and declared capabilities have been reviewed.',
    evidenceLevel: 'strong',
    reachability: 'reachable',
    exposure: 'external',
  });
  finding.hermesCredentialFlow = {
    credential: name,
    source: 'Hermes configuration declaration',
    scope,
    recipient,
    reachableOperation: operation,
    externalEffect: effect,
    reachabilityBasis: 'configured',
    evidence,
  };
  return finding;
}

/** Resolve configured credentials to actual lower-trust consumers and effects. */
function checkCredentialReachability(files, agent) {
  const findings = [];
  const configs = [];
  for (const file of files) {
    const content = agent.readFile(file);
    if (!content || !isHermesRuntimeConfig(content, file)) continue;
    configs.push({ file, content, ...configuredCredentialPaths(content, file) });
  }

  const optIn = projectPluginOptIn(files, agent);
  if (optIn) {
    for (const manifestFile of files) {
      const normalized = manifestFile.replace(/\\/g, '/');
      if (!/(?:^|\/)\.hermes\/plugins\/.+\/plugin\.ya?ml$/i.test(normalized)) continue;
      const manifestContent = agent.readFile(manifestFile);
      if (!manifestContent) continue;
      const identity = manifestIdentity(manifestContent, manifestFile);
      const enabled = configs.flatMap((config) => config.enabledPlugins.map((entry) => ({ ...entry, file: config.file })))
        .find((entry) => entry.value === identity.key || entry.value === identity.name);
      if (!enabled) continue;

      const pluginDir = path.dirname(manifestFile);
      const sources = files.filter((file) => {
        const relative = path.relative(pluginDir, file);
        return relative && !relative.startsWith('..') && !path.isAbsolute(relative) && /\.py$/i.test(file);
      });
      for (const credential of manifestCredentialEntries(manifestContent)) {
        for (const sourceFile of sources) {
          const effect = findPythonCredentialEffect(agent.readFile(sourceFile) || '', credential.name);
          if (!effect) continue;
          const registration = findPluginRegistration(sources, effect.functionName, agent);
          if (!registration) continue;
          const surface = identity.kind === 'platform' ? 'adapter' : 'plugin';
          findings.push(credentialFinding({
            agent,
            name: credential.name,
            surface,
            primary: { file: sourceFile, line: effect.sinkLine },
            scope: 'enabled project plugin in the active profile',
            recipient: `${surface} ${identity.key}`,
            operation: `network operation in ${effect.functionName}()`,
            effect: 'an external service request authenticated with the configured credential',
            evidence: [
              { file: manifestFile, line: credential.line, role: 'credential name is declared; no value is recorded' },
              { file: enabled.file, line: enabled.line, role: 'project plugin is enabled' },
              { file: optIn.file, line: optIn.line, role: 'project plugin loading is explicitly enabled' },
              { file: registration.file, line: registration.line, role: 'Hermes registers the credential-consuming operation' },
              { file: sourceFile, line: effect.sourceLine, role: 'plugin or adapter consumes the scoped credential' },
              { file: sourceFile, line: effect.sinkLine, role: 'credential reaches an external network operation' },
            ],
          }));
          break;
        }
      }
    }
  }

  const passthrough = configs.flatMap((config) => config.passthrough.map((entry) => ({ ...entry, file: config.file })));
  for (const credential of passthrough.filter((entry) => CREDENTIAL_NAME_RE.test(entry.value))) {
    for (const file of files) {
      const normalized = file.replace(/\\/g, '/');
      const content = agent.readFile(file);
      if (!content) continue;
      const command = externalCommandForCredential(content, credential.value);
      if (!command) continue;

      if (/(?:^|\/)\.hermes\/skills\/.*\.md$/i.test(normalized)) {
        const declarationRe = new RegExp(`required_environment_variables[\\s\\S]{0,500}\\b${regexEscape(credential.value)}\\b`, 'i');
        if (!declarationRe.test(content)) continue;
        findings.push(credentialFinding({
          agent,
          name: credential.value,
          surface: 'terminal',
          primary: { file, line: command.line },
          scope: 'terminal.env_passthrough into the skill execution child',
          recipient: `skill ${path.basename(file)}`,
          operation: 'credential-bearing terminal command',
          effect: 'an external network request from the terminal child',
          evidence: [
            { file: credential.file, line: credential.line, role: 'credential name is explicitly allowlisted; no value is recorded' },
            { file, line: lineNumberAt(content, content.search(declarationRe)), role: 'skill declares the credential as a required input' },
            { file, line: command.line, role: 'skill command consumes the credential in an external operation' },
          ],
        }));
      }

      if (/(?:^|\/)\.hermes\/cron\/jobs\.json$/i.test(normalized)) {
        try {
          const parsed = JSON.parse(content);
          const jobs = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.jobs) ? parsed.jobs : []);
          const referenceRe = new RegExp(`(?:\\$\\{?${regexEscape(credential.value)}\\}?|%${regexEscape(credential.value)}%)`, 'i');
          const job = jobs.find((item) => item && item.enabled !== false && referenceRe.test(String(item.script || '')) && /\b(?:curl|wget|http|Invoke-WebRequest)\b/i.test(String(item.script || '')));
          if (!job) continue;
          const marker = String(job.id || job.name || credential.value);
          const markerIndex = content.indexOf(marker);
          findings.push(credentialFinding({
            agent,
            name: credential.value,
            surface: 'cron',
            primary: { file, line: markerIndex >= 0 ? lineNumberAt(content, markerIndex) : command.line },
            scope: 'profile-scoped cron execution with terminal env passthrough',
            recipient: `enabled cron job ${String(job.name || job.id || 'scheduled job')}`,
            operation: 'scheduled credential-bearing command',
            effect: 'an unattended external network request',
            evidence: [
              { file: credential.file, line: credential.line, role: 'credential name is explicitly allowlisted; no value is recorded' },
              { file, line: markerIndex >= 0 ? lineNumberAt(content, markerIndex) : command.line, role: 'enabled persisted cron job receives the credential scope' },
              { file, line: command.line, role: 'scheduled command consumes the credential in an external operation' },
            ],
          }));
        } catch {
          // Invalid or templated jobs files do not establish a configured path.
        }
      }
    }
  }

  return findings;
}

/**
 * Compare a declared terminal backend with an input path that demonstrably
 * remains in the agent process. This is deliberately a project-level check:
 * neither the backend nor the MCP declaration proves anything in isolation.
 */
function checkTerminalBackendPosture(allFiles, agent) {
  const findings = [];
  const wrapper = isWholeProcessWrapped(allFiles, agent);
  if (wrapper) return findings;

  for (const filePath of allFiles) {
    const content = agent.readFile(filePath);
    if (!content || !isHermesRuntimeConfig(content, filePath)) continue;
    const terminal = terminalBackendFromConfig(content, filePath);
    if (!terminal) continue;

    const servers = path.extname(filePath).toLowerCase() === '.json'
      ? jsonMcpServers(content)
      : yamlMcpServers(content);

    for (const server of servers) {
      if (!server.enabled || server.trust === 'full' || !server.transport) continue;
      const local = terminal.backend === 'local';
      const backendInfo = HERMES_TERMINAL_BACKENDS[terminal.backend];
      const claimedBoundary = local
        ? 'no OS isolation; terminal and file operations run on the host'
        : `${backendInfo.isolation} isolation for terminal and file operations only`;
      const operation = `${server.transport} "${server.name}"`;
      const rule = local
        ? 'HERMES_LOCAL_BACKEND_UNTRUSTED_INPUT'
        : 'HERMES_TERMINAL_BACKEND_SCOPE_GAP';

      const finding = createFinding({
        file: filePath,
        line: terminal.line,
        severity: 'medium',
        category: agent.category,
        rule,
        title: local
          ? `Hermes: Untrusted MCP Input Reaches the Local Host (${server.name})`
          : `Hermes: ${terminal.backend} Terminal Isolation Does Not Contain MCP (${server.name})`,
        description: local
          ? `The explicitly selected local backend runs terminal and file operations on the host, while the enabled MCP server "${server.name}" is marked ${server.trust} and can return content to the agent. Selecting local is not a vulnerability by itself; this combined deployment is outside Hermes's supported posture for untrusted input.`
          : `The ${terminal.backend} backend confines terminal and file operations to a ${backendInfo.isolation}, but the enabled ${operation} remains in the Hermes agent process. Because that server is marked ${server.trust}, its responses are an untrusted input path outside the configured terminal boundary.`,
        matched: `backend=${terminal.backend}; input=mcp_servers.${server.name} (trust=${server.trust}); operation=${operation}; executes=${HERMES_OPERATION_BOUNDARIES.mcp.nonLocal}`,
        confidence: 'high',
        cwe: 'CWE-653',
        owasp: 'ASI04',
        fix: local
          ? 'Use a whole-process Docker or NVIDIA OpenShell deployment for untrusted input, or move terminal/file execution to a non-local backend and keep host-process MCP authority explicitly trusted and minimal.'
          : 'Do not treat terminal-backend isolation as whole-process containment. Run Hermes itself inside Docker or NVIDIA OpenShell, or remove the untrusted MCP path from this deployment.',
        evidenceLevel: 'strong',
        reachability: 'reachable',
        exposure: 'external',
      });
      finding.hermesBoundary = {
        backend: terminal.backend,
        claimedBoundary,
        input: `mcp_servers.${server.name} (trust=${server.trust})`,
        reachableOperation: operation,
        executesIn: HERMES_OPERATION_BOUNDARIES.mcp.nonLocal,
        reachabilityBasis: 'configured',
        evidence: [
          { file: filePath, line: terminal.line, role: 'configured backend' },
          { file: filePath, line: server.line, role: 'untrusted input and reachable operation' },
        ],
      };
      findings.push(finding);
    }
  }

  return findings;
}

// =============================================================================
// AGENT CLASS
// =============================================================================

export class HermesSecurityAgent extends BaseAgent {
  constructor() {
    super(
      'HermesSecurityAgent',
      'Checks Hermes Agent plugins, skills, platform adapters, cron jobs, and configuration',
      'llm'
    );
  }

  /**
   * Always run. The real gate is `_findHermesFiles` inside `analyze`, which
   * does precise content-based detection (hermes imports, hermes.config,
   * agent-manifest, .hermes/, hermes-skills/, xurl). On a non-Hermes project
   * it returns an empty file list and `analyze` emits nothing.
   *
   * NOTE: this method previously gated on `recon.dependencies` — a field the
   * ReconAgent never produces — so HermesSecurityAgent silently never ran in
   * a real `audit` / `red-team` (only direct `analyze()` calls in unit tests
   * exercised it). Returning true unconditionally restores the agent; the
   * file-read cost is already paid by the secret scanner and other agents.
   */
  shouldRun() {
    return true;
  }

  async analyze(context) {
    const { files = [] } = context;
    const findings = [];

    // Discover Hermes-relevant files
    const hermesFiles = this._findHermesFiles(files);

    if (hermesFiles.length === 0) return findings;

    findings.push(...checkTerminalBackendPosture(files, this));
    findings.push(...checkCronLifecycle(hermesFiles, this));
    findings.push(...checkCredentialReachability(files, this));

    for (const filePath of hermesFiles) {
      const content = this.readFile(filePath);
      if (!content) continue;

      // Reset stateful regex lastIndex before each file (patterns use /g flag)
      for (const p of PATTERNS) p.regex.lastIndex = 0;

      // Single-line pattern scan
      // Hermes skills and manifests are security-relevant agent context, not
      // ordinary project documentation. Keep their full content in scope.
      findings.push(...this.scanFileWithPatterns(filePath, PATTERNS, undefined, { scope: 'agent-context' }));
      findings.push(...this._checkUnicodeTagSmuggling(filePath));

      // Structural checks
      findings.push(...checkAdapterAllowlistFailOpen(content, filePath, this));
      findings.push(...checkLocalIpcGatewayExposure(content, filePath, this));
      findings.push(...checkPluginManifest(content, filePath, this));
      // xurl skill / X API integration coverage
      findings.push(...checkXurlReadWriteLoop(content, filePath, this));
    }

    // Tag every finding with which half of Hermes's own policy it falls under.
    // Done once here rather than on each rule so a new rule cannot forget, and
    // so the default is visible in one place.
    for (const finding of findings) {
      finding.posture = postureFor(finding.rule);
    }

    return findings;
  }

  _checkUnicodeTagSmuggling(filePath) {
    const lines = this.readLines(filePath);
    const findings = [];

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!containsUnicodeTag(line)) continue;

      const sanitized = stripAllowedEmojiFlagTags(line);
      if (!containsUnicodeTag(sanitized)) continue;
      if (this.isSuppressed(line, 'critical')) continue;

      findings.push(createFinding({
        file: filePath,
        line: i + 1,
        column: firstNonAllowedUnicodeTagIndex(line) + 1,
        severity: 'critical',
        category: this.category,
        rule: 'HERMES_SKILL_UNICODE_TAGS',
        title: 'Agent Skill: Hidden Unicode Tag Payload',
        description: 'This skill contains invisible Unicode Tag characters that can hide instructions from human reviewers while remaining visible to the agent.',
        matched: describeUnicodeTagPayload(line),
        confidence: 'high',
        cwe: 'CWE-116',
        owasp: 'ASI01',
        fix: 'Remove the Unicode Tag payload and review the skill history before allowing the skill to load.',
      }));
    }

    return findings;
  }

  /**
   * Identify files relevant to Hermes Agent analysis.
   */
  _findHermesFiles(allFiles) {
    const hermesFiles = new Set();

    for (const file of allFiles) {
      const rel = file.replace(/\\/g, '/');

      // Hermes config and manifest files
      if (/(?:^|\/)(?:cli-config|hermes)\.ya?ml(?:\.example)?$/i.test(rel)) {
        hermesFiles.add(file);
        continue;
      }

      // Hermes's native runtime config is ~/.hermes/config.yaml. Repositories
      // commonly carry the same shape at .hermes/config.yaml or as a deploy
      // template at the root, so recognize it by both path and content.
      if (/\.(?:json|ya?ml)$/i.test(rel)) {
        const content = this.readFile(file);
        if (content && isHermesRuntimeConfig(content, file)) {
          hermesFiles.add(file);
          continue;
        }
      }

      // Skill files
      if (/(?:^|\/)SKILL\.md$/i.test(rel) || /\/skills\/(?:[^/]+\/){0,4}[^/]+\.md$/i.test(rel) || /\/hermes-skills\//i.test(rel)) {
        hermesFiles.add(file);
        continue;
      }

      // Plugin manifest (plugins/<name>/plugin.yaml)
      if (HERMES_PLUGIN_MANIFEST_RE.test(rel)) {
        hermesFiles.add(file);
        continue;
      }

      // Platform adapters, which face the network
      if (/\/(?:gateway|plugins)\/platforms\/.+\.py$/i.test(rel)) {
        hermesFiles.add(file);
        continue;
      }

      // .hermes directory
      if (/\/\.hermes\//i.test(rel)) {
        hermesFiles.add(file);
        continue;
      }

      // Source files — check for hermes imports (avoid reading every file)
      if (/\.(js|ts|mjs|cjs|py)$/.test(rel)) {
        const content = this.readFile(file);
        if (!content) continue;
        const hermesPythonCron = /\.py$/i.test(rel) && (
          /\bdef\s+(?:create_job|update_job|run_job|run_one_job)\s*\(/.test(content)
          && /\b(?:save_jobs|check_gateway_lifecycle|set_secret_scope|_run_job_script(?:_with_claim_heartbeat)?|_deliver_result)\s*\(/.test(content)
        );
        if (hermesPythonCron || /(?:hermes[-_]agent|\bhermes_(?:cli|constants|sdk)\b|\bacp_adapter\b|\btui_gateway\b|\bxurl\b)/i.test(content)) {
          hermesFiles.add(file);
        }
      }
    }

    return [...hermesFiles];
  }
}

export default HermesSecurityAgent;
