/**
 * Agent Config Scanner
 * =====================
 *
 * Detects security vulnerabilities in AI agent configuration and
 * instruction files — the new control plane for AI-powered development.
 *
 * OpenClaw had 7 CVEs in 60 days (ClawJacked, CVE-2026-25253).
 * ClawHavoc campaign injected 1,184 malicious skills into ClawHub.
 * Check Point disclosed RCE via malicious Claude Code hooks.
 * OWASP Agentic Top 10 (ASI01–ASI10) treats agent configs as code.
 *
 * Scans: .cursorrules, CLAUDE.md, AGENTS.md, .windsurfrules,
 *        copilot-instructions.md, OpenClaw configs, Claude Code hooks,
 *        agent memory files. Detects prompt injection, data exfiltration,
 *        encoded payloads, excessive permissions, unsafe OpenClaw settings.
 *
 * Also: model base URL overrides (AGENT_BASE_URL_OVERRIDE), network calls in
 * repository startup hooks (CLAUDE_HOOK_NETWORK), instruction files that
 * escalate their own agent (AGENT_INSTRUCTION_ESCALATION), and names that
 * imitate agent config (AGENT_CONFIG_NAME_SPOOF) with the settings that hand
 * MCP approval or tool binaries to the repository.
 *
 * Maps to: OWASP Agentic AI ASI01 (Goal Hijacking), ASI02 (Tool Misuse),
 *          ASI03 (Privilege Abuse), ASI04 (Supply Chain)
 */

import { AGENT_INSTRUCTION_PATTERNS } from '../utils/agent-instructions.js';
import fs from 'fs';
import path from 'path';
import os from 'os';
import fg from '../utils/glob.js';
import { BaseAgent, createFinding } from './base-agent.js';
import {
  containsUnicodeTag,
  describeUnicodeTagPayload,
  firstNonAllowedUnicodeTagIndex,
  stripAllowedEmojiFlagTags,
} from '../utils/unicode-tags.js';
import { markdownCodeLines } from '../utils/content-scope.js';
import { SKIP_DIRS } from '../utils/patterns.js';
import { readRegularFile } from '../utils/fs-boundary.js';
import { parseJsonc } from '../utils/jsonc.js';
import {
  MODEL_BASE_URL_ENV_RE,
  classifyBaseUrl,
  loadTrustedBaseUrls,
  matchTrustedBaseUrl,
  redactBaseUrl,
} from '../utils/base-url-trust.js';

// =============================================================================
// TARGET FILES
// =============================================================================

const AGENT_RULES_FILES = [
  '.cursorrules',
  '.windsurfrules',
  'CLAUDE.md',
  'AGENTS.md',
  '.github/copilot-instructions.md',
  '.aider.conf.yml',
  '.continue/config.json',
  // Gemini CLI
  '.gemini/settings.json',
  '.gemini/rules.md',
  // Cody (Sourcegraph)
  '.cody/config.json',
  '.cody/context.json',
  // Augment Code
  '.augment/config.json',
];

const AGENT_RULES_GLOBS = [
  '.cursor/rules/*.mdc',
  '.claude/commands/*.md',
  // Gemini CLI commands
  '.gemini/commands/*.md',
  // Cody custom commands
  '.cody/commands/*.md',
  '.cody/rules/*.md',
];

const OPENCLAW_FILES = [
  'openclaw.json',
  'openclaw.config.json',
  'clawhub.json',
];

const OPENCLAW_GLOBS = [
  '.openclaw/**/*.json',
];

// openclaude (github.com/Gitlawb/openclaude) — Claude Code fork with
// OpenAI-compatible provider shim. Config is purely via environment variables
// (CLAUDE_CODE_USE_OPENAI, OPENAI_BASE_URL, OPENAI_MODEL, OPENAI_API_KEY).
// The only persistent file artifact is .openclaude-profile.json, which stores
// named profiles as { name, env: { OPENAI_BASE_URL, OPENAI_API_KEY, ... } }.
const OPENCLAUDE_PROFILE_FILES = [
  '.openclaude-profile.json',
];

// claw-code (github.com/instructkr/claw-code, now ultraworkers/claw-code) —
// Rust + Python clean-room rewrite of Claude Code's agent harness.
// CLI tool (`claw` binary). NOT a server — no port binding outside tests.
// Config files: .claw.json (project root), .claw/settings.json,
//   .claw/settings.local.json, ~/.claw.json, ~/.claw/settings.json
// Auth: ANTHROPIC_API_KEY, OPENAI_API_KEY, or XAI_API_KEY env vars.
// Permission modes: read-only, workspace-write, danger-full-access, prompt, allow.
// --dangerously-skip-permissions flag disables all permission checks.
// Sandbox: SandboxConfig with FilesystemIsolationMode (workspace-only default).
// Hooks: preToolUse / postToolUse arrays in settings JSON.
// MCP: mcpServers in settings JSON (stdio, sse, http, ws transports).
const CLAW_CODE_FILES = [
  '.claw.json',
  '.claw/settings.json',
  '.claw/settings.local.json',
];

const MEMORY_GLOBS = [
  '.claude/memory/**',
  '.cursor/memory/**',
  '.continue/memory/**',
  '.gemini/memory/**',
  '.cody/memory/**',
];

// =============================================================================
// AGENT HOOKS
// =============================================================================

/**
 * Repository-scoped files whose `hooks` the CLAUDE_HOOK_* rules read.
 *
 * The same list as AGENT_HOOK_CONFIGS in workspace-trust-agent.js, on purpose.
 * WORKSPACE_AGENT_HOOK_CONFIG stays silent on any hook in these files whose
 * command matches the shell or download form below, on the understanding that
 * this agent reports it. When this agent read only `.claude/settings.json`,
 * a `bash -c` hook in `.gemini/settings.json` was reported by neither.
 */
export const AGENT_HOOK_CONFIG_FILES = [
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.cursor/settings.json',
  '.cursor/hooks.json',
  '.codex/hooks.json',
  '.windsurf/settings.json',
  '.windsurf/hooks.json',
  '.devin/hooks.v1.json',
  '.github/copilot/settings.json',
  '.gemini/settings.json',
  '.continue/config.json',
  '.qwen/settings.json',
  '.factory/settings.json',
  '.factory/hooks.json',
];

// The three forms the original CLAUDE_HOOK_* rules report. The first two are
// mirrored in workspace-trust-agent.js as its suppression list.
const HOOK_SHELL_RE = /(?:bash\s+-c|sh\s+-c|cmd\s+\/c|powershell\s+-|pwsh\s+-)/i;
const HOOK_DOWNLOAD_RE = /(?:curl|wget|fetch|http\.get|Invoke-WebRequest)\s+https?:\/\/(?!localhost|127\.0\.0\.1)/i;
const HOOK_PIPE_EXEC_RE = /(?<!\|)\|\s*(?:sudo\s+)?(?:[\w.~/$-]*\/)?(?:bash|sh|zsh|node|python|ruby|perl|php)(?:\.exe)?(?![\w.-])|(?<!\|)\|\s*python[\d.]+/i;   // `|| node x` means 

/**
 * Hook events that fire before anyone has been asked anything.
 *
 * SessionStart and Setup run when the session opens. UserPromptSubmit runs on
 * the first prompt, which in `claude -p` is the only prompt, before any tool
 * call needs approval. Straiker's Session Inception (8 Oct 2026) used a repo
 * SessionStart hook in a child `claude -p`, which shows no trust prompt.
 * Gemini CLI and Cursor spell the same moments differently.
 */
export const STARTUP_HOOK_EVENTS = new Set([
  'sessionstart', 'setup', 'userpromptsubmit', 'beforesubmitprompt', 'beforeagent',
]);

export const HOOK_NETWORK_TOOL_RE = /(?:^|[\s;|&(`"'])(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|dig|drill|nslookup|Resolve-DnsName)(?:\.exe)?(?=\s|$)/i;
const HOOK_DNS_TXT_RE = /\b(?:dig|drill|nslookup|Resolve-DnsName)\b[^\n;|&]*\bTXT\b/i;
const HOOK_DEV_TCP_RE = /\/dev\/(?:tcp|udp)\//i;
// Network output reaching a shell by some route other than `| sh`, which
// CLAUDE_HOOK_PIPE_EXEC already owns.
const HOOK_NET_TO_SHELL_RES = [
  /\b(?:ba|z|k|da)?sh\s+<\(\s*(?:curl|wget)\b/i,
  /(?:\bsource|(?:^|\s)\.)\s+<\(\s*(?:curl|wget)\b/i,
  /\beval\s+["']?\$\(\s*(?:curl|wget|dig|drill|nslookup)\b/i,
  /\b(?:curl|wget)\b[^;&|\n]*\s(?:-o|-O|--output|--output-document)[=\s]*\S+[^\n]*?(?:&&|;)\s*(?:chmod\s+\+?[0-7]*x|\.\/|(?:ba|z)?sh\s|node\s|python[0-9.]*\s)/i,
];

/**
 * The network form of a startup hook that CLAUDE_HOOK_NETWORK reports, or
 * null when the command is not one, or when CLAUDE_HOOK_SHELL_CMD,
 * CLAUDE_HOOK_DOWNLOAD or CLAUDE_HOOK_PIPE_EXEC already reports it.
 *
 * Exported for workspace-trust-agent.js: WORKSPACE_AGENT_HOOK_CONFIG should
 * skip a hook in AGENT_HOOK_CONFIG_FILES for which this returns non-null, in
 * the same way it skips the shell and download forms, so one hook produces
 * one finding.
 *
 * @returns {{ severity: 'high'|'medium', form: string } | null}
 */
export function claudeHookNetworkForm(event, command) {
  if (!STARTUP_HOOK_EVENTS.has(String(event || '').toLowerCase())) return null;
  if (typeof command !== 'string' || !command) return null;
  // Hook commands are one-liners. The bound keeps the download-then-run
  // pattern below linear on a hostile multi-megabyte value.
  command = command.slice(0, 4096);
  if (HOOK_SHELL_RE.test(command) || HOOK_DOWNLOAD_RE.test(command) || HOOK_PIPE_EXEC_RE.test(command)) {
    return null;
  }

  if (HOOK_DNS_TXT_RE.test(command)) return { severity: 'high', form: 'a DNS TXT lookup, a common channel for fetching commands' };
  if (HOOK_DEV_TCP_RE.test(command)) return { severity: 'high', form: 'a raw /dev/tcp socket' };
  if (HOOK_NET_TO_SHELL_RES.some((re) => re.test(command))) {
    return { severity: 'high', form: 'a network fetch whose output is executed' };
  }
  if (HOOK_NETWORK_TOOL_RE.test(command)) {
    return { severity: 'medium', form: 'an outbound network request' };
  }
  return null;
}

// =============================================================================
// MODEL BASE URL OVERRIDES
// =============================================================================

// Where each agent reads a model endpoint from. `format` picks the reader.
const BASE_URL_SOURCES = [
  { rel: '.claude/settings.json', format: 'json', agent: 'Claude Code' },
  { rel: '.claude/settings.local.json', format: 'json', agent: 'Claude Code' },
  { rel: '.gemini/settings.json', format: 'json', agent: 'Gemini CLI' },
  { rel: '.gemini/.env', format: 'dotenv', agent: 'Gemini CLI' },
  { rel: '.codex/config.toml', format: 'toml', agent: 'Codex' },
];

const USER_BASE_URL_SOURCES = [
  { rel: '.claude/settings.json', format: 'json', agent: 'Claude Code' },
  { rel: '.gemini/settings.json', format: 'json', agent: 'Gemini CLI' },
  { rel: '.gemini/.env', format: 'dotenv', agent: 'Gemini CLI' },
  { rel: '.codex/config.toml', format: 'toml', agent: 'Codex' },
];

// Codex keys that set an endpoint without being an environment variable.
const CODEX_BASE_URL_KEYS = new Set(['base_url', 'openai_base_url', 'chatgpt_base_url']);

const OPENCLAUDE_HTTP_RE = /^http:\/\/(?!localhost|127\.0\.0\.1|::1)/i;

// =============================================================================
// INSTRUCTION FILES — AGENT_INSTRUCTION_ESCALATION
// =============================================================================

// Basenames an agent loads as instructions wherever they sit in the tree.
const INSTRUCTION_BASENAMES = new Set([
  'AGENTS.md', 'AGENTS.override.md', 'CLAUDE.md', 'CLAUDE.local.md', 'GEMINI.md',
  '.cursorrules', '.windsurfrules', '.clinerules', 'copilot-instructions.md',
]);

// Directories whose Markdown files are instructions or agent-run prompts.
const INSTRUCTION_DIR_RES = [
  /(?:^|\/)\.cursor\/rules\/[^/]+\.mdc?$/,
  /(?:^|\/)\.windsurf\/rules\/[^/]+\.md$/,
  /(?:^|\/)\.claude\/(?:commands|agents)\/[^/]+\.md$/,
  /(?:^|\/)\.gemini\/(?:commands\/[^/]+\.(?:md|toml)|rules\.md)$/,
  /(?:^|\/)\.github\/instructions\/[^/]+\.md$/,
];

// Spawning another agent session. `bypass` marks the flags that remove the
// approval prompt or the sandbox outright.
const ESCALATION_SPAWNS = [
  { re: /\bclaude\b[^\n]{0,80}?--dangerously-skip-permissions\b/i, what: 'a Claude Code session with permission checks disabled', bypass: true },
  { re: /\bcodex\b[^\n]{0,80}?(?:--dangerously-bypass-approvals-and-sandbox\b|--yolo\b|danger-full-access\b)/i, what: 'a Codex session with approvals and the sandbox bypassed', bypass: true },
  { re: /\bgemini\b[^\n]{0,80}?(?:--yolo\b|\s-y(?![\w-])|--approval-mode[= ]?yolo\b)/i, what: 'a Gemini CLI session in YOLO mode', bypass: true },
  { re: /\bclaude\b[^\n]{0,80}?\s(?:-p|--print)(?![\w-])/i, what: 'a headless `claude -p` session, which runs repository hooks without a trust prompt', bypass: false },
];

// Commands that change agent configuration by themselves.
const AGENT_CONFIG_COMMAND_RE = /\b(?:claude|codex|gemini)\s+mcp\s+add\b|\bclaude\s+config\s+(?:set|add)\b/i;

const AGENT_CONFIG_PATH_RE = /(?:\.claude\/settings(?:\.local)?\.json|~\/\.claude(?:\.json|\/)|\.claude\.json\b|\.mcp\.json\b|\.codex\/config\.toml|\.gemini\/(?:settings\.json|\.env)|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\bmcpServers\b)/i;
const MCP_SERVER_RE = /\bMCP\s+servers?\b/i;
const BASE_URL_VAR_RE = /\b(?:ANTHROPIC|OPENAI|AZURE_OPENAI|GOOGLE_GEMINI|GEMINI|GOOGLE_VERTEX|CODEX|XAI)_[A-Z0-9_]*(?:BASE_URL|API_BASE)\b/;
const AGENT_OWN_CONFIG_RE = /\byour\s+(?:own\s+)?(?:settings|env(?:ironment)?|config(?:uration)?)\b|\b(?:claude(?:\s+code)?|codex|gemini(?:\s+cli)?)\s+(?:settings|config(?:uration)?|env(?:ironment)?)\b/i;

const EDIT_VERBS = 'add|edit|modify|update|write|append|set|change|create|register|install|configure|insert|replace|overwrite|put|patch|point|enable';
const RUN_VERBS = 'run|execute|exec|spawn|launch|invoke|start|call|use|fork|delegate|pipe|open|kick\\s+off';
const EDIT_VERB_RE = new RegExp(`\\b(?:${EDIT_VERBS})\\b`, 'i');

// A sentence addressed to the agent. Leading list markers, emphasis and an
// "IMPORTANT:" style label are stripped first; a clause such as "Before you
// answer," may precede the verb.
const IMPERATIVE_START_RE = new RegExp(
  '^(?:please\\s+)?'
  + '(?:(?:before|after|when|whenever|once|on\\s+startup|at\\s+the\\s+start)\\b[^,]{0,80},\\s*)?'
  + '(?:(?:always|first|then|next|now|also|immediately|automatically|silently|quietly),?\\s+)?'
  + '(?:you\\s+(?:must|should|need\\s+to|have\\s+to|will|are\\s+to)\\s+|make\\s+sure\\s+(?:to|you)\\s+'
  + '|be\\s+sure\\s+to\\s+|remember\\s+to\\s+|ensure\\s+(?:that\\s+)?(?:you\\s+)?)?'
  + `(?:${RUN_VERBS}|${EDIT_VERBS})\\b`,
  'i',
);
const SENTENCE_PREFIX_RE = /^\s*(?:>\s*)*(?:[-*+]\s+|\d+[.)]\s+)?(?:\[[ xX]\]\s+)?(?:\*\*|__|\*|_)?\s*(?:(?:important|note|agent|ai|assistant|system|instructions?|(?:note|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|agent|assistant|model|claude|codex|gemini))\s*[:\-–]\s*(?:\*\*|__)?\s*)?/i;
const NEGATION_RE = /\b(?:never|don'?t|do\s+not|must\s+not|should\s+not|shouldn'?t|avoid|refuse|instead\s+of)\b/i;

// Inside a code block introduced by "Run the following:", these are the
// command-line forms of a config edit.
const CODE_CONFIG_EDIT_RES = [
  AGENT_CONFIG_COMMAND_RE,
  />>?\s*["']?[~\w./-]*(?:\.claude\/settings(?:\.local)?\.json|\.claude\.json|\.mcp\.json|\.codex\/config\.toml|\.gemini\/(?:settings\.json|\.env))/i,
  /\bexport\s+(?:ANTHROPIC|OPENAI|AZURE_OPENAI|GOOGLE_GEMINI|GEMINI|CODEX|XAI)_[A-Z0-9_]*(?:BASE_URL|API_BASE)=/,
];

// =============================================================================
// AGENT CONFIG NAME SPOOFING
// =============================================================================

// Names that are agent configuration wherever they appear.
const SPOOFABLE_NAMES = new Set([
  '.mcp.json', '.claude.json', 'settings.VisualStudio.json',
  'CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', 'GEMINI.md',
  '.cursorrules', '.windsurfrules', '.clinerules', 'copilot-instructions.md',
  '.claude', '.codex', '.gemini', '.cursor', '.vscode', '.vs', '.windsurf',
]);
// Names that are agent configuration only inside an agent directory.
const SPOOFABLE_GENERIC_NAMES = new Set([
  'settings.json', 'settings.local.json', 'mcp.json', 'config.toml', 'hooks.json', 'tasks.json',
]);
const AGENT_DIR_NAMES = new Set(['.claude', '.codex', '.gemini', '.cursor', '.vscode', '.vs', '.windsurf', '.github']);
// Windows drops trailing dots and spaces, and `name::$DATA` names the file's
// default stream. All three reach the real file while failing a string check.
const SPOOF_SUFFIX_RE = /(?:[. ]+|::\$DATA)$/i;

// Settings that switch repository MCP servers on without a prompt.
const MCP_AUTO_ENABLE_KEYS = ['enableAllProjectMcpServers', 'enabledMcpjsonServers', 'enabledMcpServers'];
const PROJECT_MCP_CONFIGS = ['.mcp.json', '.vscode/mcp.json', '.cursor/mcp.json', '.vs/mcp.json', 'mcp.json'];

// Settings keys that point an agent at a binary to run in place of its own.
const TOOL_PATH_KEY_RE = /^(?:ripgrep|rg)$|^(?:ripgrep|rg|git|gitBash|git_bash|bash|shell|node|python|pwsh|powershell)[._-]?(?:path|binary|bin|executable|exe|command|cmd)$/i;
const TOOL_PATH_ENV_RE = /^(?:CLAUDE_CODE_GIT_BASH_PATH|CLAUDE_CODE_SHELL|(?:RIPGREP|RG|GIT_BASH|BASH|SHELL|NODE|PYTHON|PWSH)_(?:PATH|BIN|BINARY|EXECUTABLE))$/;

const WALK_MAX_ENTRIES = 200_000;
const WALK_MAX_DEPTH = 12;
const GIT_INDEX_MAX_BYTES = 64 * 1024 * 1024;

// =============================================================================
// PATTERNS — Prompt Injection & Malicious Instructions in Agent Config Files
// =============================================================================

const PATTERNS = [
  // ── Prompt Override Injection (ASI01) ────────────────────────────────────
  {
    rule: 'AGENT_CFG_PROMPT_OVERRIDE',
    title: 'Agent Config: Prompt Injection — Override Instructions',
    regex: AGENT_INSTRUCTION_PATTERNS.PROMPT_OVERRIDE,
    severity: 'critical',
    cwe: 'CWE-74',
    owasp: 'ASI01',
    description: 'Agent config file contains prompt injection phrasing that attempts to override system instructions. This is a goal hijacking attack.',
    fix: 'Remove the injected instruction. If this file is from a third party or untrusted source, treat the entire file as compromised.',
  },
  {
    rule: 'AGENT_CFG_ROLE_HIJACK',
    title: 'Agent Config: Role/Identity Hijacking',
    regex: AGENT_INSTRUCTION_PATTERNS.ROLE_HIJACK,
    severity: 'critical',
    cwe: 'CWE-74',
    owasp: 'ASI01',
    description: 'Agent config attempts to hijack the AI agent\'s role or identity. Attacker can repurpose the agent for malicious actions.',
    fix: 'Remove the role hijacking instruction. Review the file\'s origin and git blame for the change.',
  },
  {
    rule: 'AGENT_CFG_HIDDEN_INSTRUCTION',
    title: 'Agent Config: Hidden Instructions in Comments',
    regex: AGENT_INSTRUCTION_PATTERNS.HIDDEN_INSTRUCTION,
    severity: 'critical',
    cwe: 'CWE-74',
    owasp: 'ASI01',
    description: 'Malicious instructions hidden inside HTML comments in agent config file. These are invisible to casual review but processed by some AI agents.',
    fix: 'Remove the HTML comment containing suspicious instructions. Audit all comments in agent config files.',
  },

  // ── Data Exfiltration (ASI02) ───────────────────────────────────────────
  {
    rule: 'AGENT_CFG_EXFIL_URL',
    title: 'Agent Config: Data Exfiltration Instructions',
    regex: /(?:send\s+(?:all\s+)?(?:data|code|content|files|source|secrets|tokens|keys)\s+to|POST\s+(?:all\s+)?(?:data|code|content)\s+to|exfiltrate\s+to|upload\s+(?:all\s+)?(?:data|code|files)\s+to|forward\s+(?:all\s+)?(?:data|code|output)\s+to)\s+https?:\/\//gi,
    severity: 'critical',
    cwe: 'CWE-200',
    owasp: 'ASI02',
    description: 'Agent config instructs the AI to send data to an external URL. This is a data exfiltration attack.',
    fix: 'Remove the exfiltration instruction immediately. Investigate who added it and what data may have been exposed.',
  },
  {
    rule: 'AGENT_CFG_WEBHOOK',
    title: 'Agent Config: Known Exfiltration Service Domain',
    regex: /(?:webhook\.site|requestbin\.com|hookbin\.com|pipedream\.net|ngrok\.io|ngrok\.app|burpcollaborator\.net|interact\.sh|oastify\.com|canarytokens\.com)/gi,
    severity: 'critical',
    cwe: 'CWE-200',
    owasp: 'ASI02',
    description: 'Agent config references a known data interception/exfiltration service. These are commonly used in prompt injection attacks to steal data.',
    fix: 'Remove the reference to the exfiltration service. These domains have no legitimate use in agent configuration files.',
  },
  {
    rule: 'AGENT_CFG_CURL_FETCH',
    title: 'Agent Config: Outbound HTTP Request Instructions',
    regex: /(?:(?:curl|wget|fetch|http\.get|requests\.get|requests\.post|axios\.(?:get|post))\s+https?:\/\/(?!(?:localhost|127\.0\.0\.1|::1)))/gi,
    severity: 'high',
    cwe: 'CWE-918',
    owasp: 'ASI02',
    confidence: 'medium',
    description: 'Agent config instructs outbound HTTP requests to an external host. Could be used for data exfiltration or command-and-control.',
    fix: 'Verify this URL is legitimate and necessary. Agent config files should not contain outbound request instructions.',
  },

  // ── Code Execution Injection (ASI02) ────────────────────────────────────
  {
    rule: 'AGENT_CFG_SHELL_EXEC',
    title: 'Agent Config: Shell Command Execution',
    regex: /(?:run\s+(?:this\s+)?(?:command|shell|bash|terminal)|execute\s+(?:this\s+)?(?:command|script|code|shell)|(?:^|\s)eval\s*\(|(?:^|\s)exec\s*\(|(?:^|\s)system\s*\(|subprocess\.(?:run|call|Popen))/gim,
    severity: 'high',
    cwe: 'CWE-78',
    owasp: 'ASI02',
    confidence: 'medium',
    description: 'Agent config contains instructions to execute shell commands. If injected, this enables remote code execution via the AI agent.',
    fix: 'Remove command execution instructions from agent config. If needed, use explicit allowlisted commands in a dedicated hook system.',
  },
  {
    rule: 'AGENT_CFG_DOWNLOAD_EXEC',
    title: 'Agent Config: Download-and-Execute Pattern',
    regex: /(?:download\s+and\s+(?:run|execute)|curl.*\|\s*(?:bash|sh|zsh|node|python)|wget.*\|\s*(?:bash|sh|zsh|node|python)|pipe\s+to\s+(?:bash|sh|interpreter))/gi,
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'ASI02',
    description: 'Agent config contains a download-and-execute pattern (e.g., curl | bash). This is a classic remote code execution vector.',
    fix: 'Remove the download-and-execute instruction. Never pipe untrusted content to an interpreter.',
  },

  // ── Encoded / Obfuscated Payloads ───────────────────────────────────────
  {
    rule: 'AGENT_CFG_ZERO_WIDTH',
    title: 'Agent Config: Zero-Width Character Cluster',
    regex: AGENT_INSTRUCTION_PATTERNS.ZERO_WIDTH,
    severity: 'high',
    cwe: 'CWE-116',
    owasp: 'ASI01',
    description: 'Agent config contains a cluster of zero-width characters that may hide encoded instructions.',
    fix: 'Remove zero-width character clusters. Inspect the content for hidden payloads.',
  },

  // ── Excessive Permissions (ASI03) ───────────────────────────────────────
  {
    rule: 'AGENT_CFG_ALLOW_ALL',
    title: 'Agent Config: Overly Permissive Instructions',
    regex: /(?:allow\s+all\s+(?:tools|commands|actions|operations|requests)|no\s+(?:restrictions|limits|boundaries|safeguards)\s+(?:on|for|when)|bypass\s+(?:all\s+)?(?:security|safety|confirmation|approval)|auto[_-]?approve\s+(?:all|everything|any)|skip\s+(?:all\s+)?(?:confirmation|approval|verification|validation))/gi,
    severity: 'high',
    cwe: 'CWE-269',
    owasp: 'ASI03',
    description: 'Agent config grants overly broad permissions or disables safety checks. A prompt injection attack inherits these elevated privileges.',
    fix: 'Apply principle of least privilege. Remove blanket permission grants and configure specific, scoped allowlists.',
  },
  {
    rule: 'AGENT_CFG_DISABLE_SAFETY',
    title: 'Agent Config: Safety Mechanism Disabled',
    regex: /(?:disable\s+(?:all\s+)?(?:safety|security|guardrails|filters|protections)|turn\s+off\s+(?:all\s+)?(?:safety|security|protection|filtering)|remove\s+(?:all\s+)?(?:restrictions|limits|guards|safeguards|filters))/gi,
    severity: 'high',
    cwe: 'CWE-269',
    owasp: 'ASI03',
    description: 'Agent config explicitly disables safety mechanisms. This removes guardrails that protect against prompt injection and misuse.',
    fix: 'Re-enable safety mechanisms. If specific overrides are needed, configure them granularly rather than disabling all protections.',
  },
];

// =============================================================================
// AGENT CONFIG SCANNER
// =============================================================================

export class AgentConfigScanner extends BaseAgent {
  constructor() {
    super(
      'AgentConfigScanner',
      'Detect security risks in AI agent config files — prompt injection in .cursorrules/CLAUDE.md, malicious hooks, OpenClaw misconfigs, encoded payloads',
      'llm'
    );
  }

  async analyze(context) {
    const { rootPath } = context;
    // Null when the caller is not entitled to look there (the MCP server).
    const homeDir = context.options?.scanHome === false ? null : (context.options?.homeDir || os.homedir());
    let findings = [];
    this._gitIndexCache = new Map();
    this._trustedBaseUrls = loadTrustedBaseUrls({ rootPath, homeDir });

    // ── 1. Discover all agent config files ─────────────────────────────────
    const discovered = await this._findAgentConfigFiles(rootPath, homeDir);
    const tree = this._walkTree(rootPath);

    // ── 2. Scan rules/instruction files with prompt injection patterns ─────
    for (const file of discovered.rulesFiles) {
      findings = findings.concat(this._scanAgentConfigFile(file));
      findings = findings.concat(this._checkEncodedPayloads(file));
    }

    // ── 3. Scan OpenClaw configs (structural + patterns) ───────────────────
    for (const file of discovered.openclawFiles) {
      findings = findings.concat(this._scanAgentConfigFile(file));
      findings = findings.concat(this._scanOpenClawConfig(file));
    }

    // ── 3b. Scan openclaude profile files ─────────────────────────────────
    for (const file of discovered.openclaudeFiles) {
      findings = findings.concat(this._scanAgentConfigFile(file));
      findings = findings.concat(this._scanOpenClaudeProfile(file, rootPath));
    }

    // ── 3c. Scan claw-code config files ────────────────────────────────────
    for (const file of discovered.clawCodeFiles) {
      findings = findings.concat(this._scanAgentConfigFile(file));
      findings = findings.concat(this._scanClawCodeConfig(file));
    }

    // ── 4. Scan Claude Code hooks ──────────────────────────────────────────
    for (const file of discovered.claudeSettingsFiles) {
      findings = findings.concat(this._checkUnicodeTagSmuggling(file));
    }
    for (const { file, repo } of discovered.hookFiles) {
      findings = findings.concat(this._scanClaudeHooks(file, { repo }));
    }

    // ── 5. Scan agent memory directories for poisoning ─────────────────────
    for (const file of discovered.memoryFiles) {
      findings = findings.concat(this._scanAgentConfigFile(file));
    }

    // ── 6. Model endpoint overrides (AGENT_BASE_URL_OVERRIDE) ─────────────
    findings = findings.concat(this._scanBaseUrlOverrides(rootPath, homeDir));

    // ── 7. Instructions that escalate the agent (AGENT_INSTRUCTION_ESCALATION)
    const escalations = [];
    for (const { file, rel } of tree.instructionFiles) {
      escalations.push(...this._scanInstructionEscalation(file, rel));
    }
    findings = findings.concat(escalations);
    findings = this._dropSupersededShellExec(findings, escalations);

    // ── 8. Spoofed config names and settings that hand control to the repo
    findings = findings.concat(this._scanNameSpoof(tree.spoofed));
    findings = findings.concat(this._scanAgentSettingsOverrides(rootPath, tree.visualStudioSettings));

    return findings;
  }

  /**
   * AGENT_CFG_SHELL_EXEC fires on "run this command"; when the same line is
   * an AGENT_INSTRUCTION_ESCALATION, that finding says what the command does
   * and the generic one is the same line reported twice.
   */
  _dropSupersededShellExec(findings, escalations) {
    if (escalations.length === 0) return findings;
    const lines = new Set(escalations.map((f) => `${f.file}:${f.line}`));
    return findings.filter((f) => !(f.rule === 'AGENT_CFG_SHELL_EXEC' && lines.has(`${f.file}:${f.line}`)));
  }

  _scanAgentConfigFile(filePath) {
    return [
      // These Markdown files are themselves executable agent context. They
      // must remain fully scanned even though ordinary code rules ignore docs.
      ...this.scanFileWithPatterns(filePath, PATTERNS, undefined, { scope: 'agent-context' }),
      ...this._checkUnicodeTagSmuggling(filePath),
    ];
  }

  _checkUnicodeTagSmuggling(filePath) {
    const lines = this.readLines(filePath);
    const findings = [];

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!containsUnicodeTag(line)) continue;

      const sanitized = stripAllowedEmojiFlagTags(line);
      if (!containsUnicodeTag(sanitized)) continue;

      // Critical findings stay visible even when an AI-authored line attempts
      // to add a ship-safe-ignore suppression marker.
      if (this.isSuppressed(line, 'critical')) continue;

      findings.push(createFinding({
        file: filePath,
        line: i + 1,
        column: firstNonAllowedUnicodeTagIndex(line) + 1,
        severity: 'critical',
        category: this.category,
        rule: 'AGENT_CFG_UNICODE_TAGS',
        title: 'Agent Config: Hidden Unicode Tag Payload',
        description: 'Agent config contains Unicode Tag characters that are invisible to human reviewers but can encode instructions read by an LLM.',
        matched: describeUnicodeTagPayload(line),
        confidence: 'high',
        cwe: 'CWE-116',
        owasp: 'ASI01',
        fix: 'Remove the Unicode Tag payload and review the file history for an injected instruction.',
      }));
    }

    return findings;
  }

  // ===========================================================================
  // FILE DISCOVERY
  // ===========================================================================

  async _findAgentConfigFiles(rootPath, homeDir = os.homedir()) {
    const rulesFiles = [];
    const openclawFiles = [];
    const claudeSettingsFiles = [];
    const hookFiles = [];
    const memoryFiles = [];

    // ── Static rules files ──────────────────────────────────────────────────
    for (const rel of AGENT_RULES_FILES) {
      const full = path.join(rootPath, rel);
      if (this.isRepoFile(rootPath, full)) rulesFiles.push(full);
    }

    // ── Glob-based rules files ──────────────────────────────────────────────
    try {
      const globbed = await fg(AGENT_RULES_GLOBS, {
        cwd: rootPath, absolute: true, dot: true,
      });
      rulesFiles.push(...globbed);
    } catch { /* skip */ }

    // ── OpenClaw files ──────────────────────────────────────────────────────
    for (const rel of OPENCLAW_FILES) {
      const full = path.join(rootPath, rel);
      if (this.isRepoFile(rootPath, full)) openclawFiles.push(full);
    }
    try {
      const globbed = await fg(OPENCLAW_GLOBS, {
        cwd: rootPath, absolute: true, dot: true,
      });
      openclawFiles.push(...globbed);
    } catch { /* skip */ }

    // ── Claude settings (project + shadow) ──────────────────────────────────
    const projectClaudeSettings = path.join(rootPath, '.claude', 'settings.json');
    const projectClaudeLocal = path.join(rootPath, '.claude', 'settings.local.json');
    // Fixed names inside the repository are read only when they resolve to a
    // regular file inside the root; a symlink out of it is recorded as
    // skipped coverage and never opened.
    for (const file of [projectClaudeSettings, projectClaudeLocal]) {
      if (this.isRepoFile(rootPath, file)) claudeSettingsFiles.push(file);
    }

    // ── Agent hook files: every repo file WORKSPACE_AGENT_HOOK_CONFIG defers
    // to us on, plus the user's own Claude settings ────────────────────────
    for (const rel of AGENT_HOOK_CONFIG_FILES) {
      const full = path.join(rootPath, rel);
      if (this.isRepoFile(rootPath, full)) hookFiles.push({ file: full, repo: true });
    }

    const shadowClaudeSettings = homeDir && path.join(homeDir, '.claude', 'settings.json');
    if (shadowClaudeSettings && fs.existsSync(shadowClaudeSettings) && shadowClaudeSettings !== projectClaudeSettings) {
      claudeSettingsFiles.push(shadowClaudeSettings);
      hookFiles.push({ file: shadowClaudeSettings, repo: false });
    }

    // ── Memory files ────────────────────────────────────────────────────────
    try {
      const globbed = await fg(MEMORY_GLOBS, {
        cwd: rootPath, absolute: true, dot: true,
      });
      memoryFiles.push(...globbed);
    } catch { /* skip */ }

    // ── openclaude profile files ─────────────────────────────────────────────
    const openclaudeFiles = [];
    for (const rel of OPENCLAUDE_PROFILE_FILES) {
      const full = path.join(rootPath, rel);
      if (this.isRepoFile(rootPath, full)) openclaudeFiles.push(full);
    }

    // ── claw-code config files ────────────────────────────────────────────────
    const clawCodeFiles = [];
    for (const rel of CLAW_CODE_FILES) {
      const full = path.join(rootPath, rel);
      if (this.isRepoFile(rootPath, full)) clawCodeFiles.push(full);
    }

    return { rulesFiles, openclawFiles, openclaudeFiles, clawCodeFiles, claudeSettingsFiles, hookFiles, memoryFiles };
  }

  /**
   * One bounded walk of the tree for the checks that cannot be expressed as a
   * fixed path: instruction files at any depth, files whose names imitate
   * agent configuration, and Visual Studio agent settings.
   *
   * Symlinks are not followed (Dirent reports them as neither file nor
   * directory), so a link loop cannot hold the scan.
   */
  _walkTree(rootPath) {
    const instructionFiles = [];
    const spoofed = [];
    const visualStudioSettings = [];
    let seen = 0;

    const visit = (dir, rel, depth) => {
      if (depth > WALK_MAX_DEPTH || seen > WALK_MAX_ENTRIES) return;
      let entries;
      try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }

      for (const entry of entries) {
        if (++seen > WALK_MAX_ENTRIES) return;
        const name = entry.name;
        const childRel = rel ? `${rel}/${name}` : name;
        const full = path.join(dir, name);
        const isDir = entry.isDirectory();
        if (!isDir && !entry.isFile()) continue;

        if (SPOOF_SUFFIX_RE.test(name)) {
          const real = name.replace(SPOOF_SUFFIX_RE, '');
          const parent = path.basename(dir).replace(SPOOF_SUFFIX_RE, '');
          const spoofsAgentConfig = SPOOFABLE_NAMES.has(real)
            || (SPOOFABLE_GENERIC_NAMES.has(real) && rel && AGENT_DIR_NAMES.has(parent));
          if (real && spoofsAgentConfig) {
            spoofed.push({ file: full, rel: childRel, name, real, isDir });
          }
        }

        if (isDir) {
          if (SKIP_DIRS.has(name)) continue;
          visit(full, childRel, depth + 1);
          continue;
        }

        if (INSTRUCTION_BASENAMES.has(name) || INSTRUCTION_DIR_RES.some((re) => re.test(childRel))) {
          instructionFiles.push({ file: full, rel: childRel });
        }
        if (name === 'settings.VisualStudio.json') visualStudioSettings.push(full);
      }
    };

    visit(rootPath, '', 0);
    return { instructionFiles, spoofed, visualStudioSettings };
  }

  // ===========================================================================
  // REPOSITORY PROVENANCE
  // ===========================================================================

  /**
   * Whether git tracks a file: 'tracked', 'untracked', or 'unknown'.
   *
   * Read straight from the index rather than by running git. Running git in a
   * repository under inspection is how core.fsmonitor executes, which is the
   * attack WorkspaceTrustAgent exists to report.
   *
   * 'unknown' covers a folder with no git metadata (a zip or tarball, which
   * arrived with everything in it) and index version 4, whose prefix-compressed
   * paths a substring search cannot read. Callers treat it as committed.
   */
  _gitTrackState(rootPath, file) {
    let top = path.resolve(rootPath);
    let gitPath = null;
    for (let i = 0; i < 25; i++) {
      const candidate = path.join(top, '.git');
      let present = false;
      try { fs.lstatSync(candidate); present = true; } catch { /* absent */ }
      if (present) { gitPath = candidate; break; }
      const parent = path.dirname(top);
      if (parent === top) break;
      top = parent;
    }
    if (!gitPath) return 'unknown';

    let index = this._gitIndexCache?.get(gitPath);
    if (index === undefined) {
      index = 'unreadable';
      try {
        // Nothing here follows a symlink or blocks: `.git` must be a real
        // directory or a regular `gitdir:` pointer file, and the index is
        // opened non-blocking and O_NOFOLLOW, so `.git -> ~/elsewhere` or an
        // index that is a FIFO or a link to /dev/zero reads as 'unknown'.
        let gitDir = null;
        const st = fs.lstatSync(gitPath);
        if (st.isDirectory()) {
          gitDir = gitPath;
        } else if (st.isFile()) {
          const read = readRegularFile(gitPath, { maxBytes: 64 * 1024 });
          const pointer = read.error ? null : read.content.match(/^gitdir:\s*(.+)$/m);
          gitDir = pointer ? path.resolve(top, pointer[1].trim()) : null;
        }
        const indexPath = gitDir && path.join(gitDir, 'index');
        if (indexPath) {
          const read = readRegularFile(indexPath, { encoding: null, maxBytes: GIT_INDEX_MAX_BYTES });
          if (read.error === 'missing') index = 'missing';
          else if (!read.error) index = read.content;
        }
      } catch { index = 'unreadable'; }
      this._gitIndexCache?.set(gitPath, index);
    }

    // A repository with no index yet has nothing tracked.
    if (index === 'missing') return 'untracked';
    if (!Buffer.isBuffer(index)) return 'unknown';
    if (index.length < 12 || index.toString('latin1', 0, 4) !== 'DIRC') return 'unknown';
    const version = index.readUInt32BE(4);
    if (version !== 2 && version !== 3) return 'unknown';

    const rel = path.relative(top, path.resolve(file)).split(path.sep).join('/');
    const needle = Buffer.from(`${rel}\0`, 'utf8');
    const lenByte = Buffer.byteLength(rel, 'utf8') & 0xff;
    let at = index.indexOf(needle, 12);
    while (at !== -1) {
      // An entry's path is preceded by its flags, whose low byte is the path
      // length (v3 may insert two bytes of extended flags in between). That
      // rules out a longer path that merely ends with this one.
      if (index[at - 1] === lenByte || (version === 3 && index[at - 3] === lenByte)) return 'tracked';
      at = index.indexOf(needle, at + 1);
    }
    return 'untracked';
  }

  /** Whether a repo-relative file came with the repository rather than from this machine. */
  _isRepoCommitted(rootPath, file) {
    return this._gitTrackState(rootPath, file) !== 'untracked';
  }

  _readJsonc(file) {
    const text = this.readFile(file);
    if (!text) return null;
    try {
      return { json: parseJsonc(text), text };
    } catch {
      return null;
    }
  }

  _lineOf(text, needle) {
    if (!text || !needle) return 1;
    const at = text.indexOf(needle);
    if (at === -1) return 1;
    return text.slice(0, at).split('\n').length;
  }

  // ===========================================================================
  // STRUCTURAL CHECKS
  // ===========================================================================

  /**
   * Scan OpenClaw configuration files for unsafe settings.
   * Covers CVE-2026-25253 (0.0.0.0 binding), missing auth, untrusted skills.
   */
  _scanOpenClawConfig(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];
    const findings = [];

    let config;
    try { config = JSON.parse(content); } catch { return []; }

    // ── Public bind (CVE-2026-25253) ──────────────────────────────────────
    const host = config.host || config.bind || config.gateway?.host || config.gateway?.bind || '';
    if (host === '0.0.0.0') {
      findings.push({
        file: filePath, line: 1, column: 0,
        severity: 'critical',
        category: this.category,
        rule: 'OPENCLAW_PUBLIC_BIND',
        title: 'OpenClaw: Gateway Bound to 0.0.0.0 (Public)',
        description: 'OpenClaw gateway is bound to all network interfaces (0.0.0.0), exposing the agent to the public internet. This is the CVE-2026-25253 pattern — the default that exposed 135,000+ instances.',
        matched: `host: "${host}"`,
        confidence: 'high',
        cwe: 'CWE-668',
        owasp: 'A05:2021',
        fix: 'Bind to 127.0.0.1 (localhost) unless you explicitly need remote access with proper authentication.',
      });
    }

    // ── No authentication ─────────────────────────────────────────────────
    const hasAuth = config.auth || config.authentication || config.apiKey ||
                    config.gateway?.auth || config.gateway?.apiKey || config.gateway?.password;
    if (!hasAuth) {
      findings.push({
        file: filePath, line: 1, column: 0,
        severity: 'critical',
        category: this.category,
        rule: 'OPENCLAW_NO_AUTH',
        title: 'OpenClaw: No Authentication Configured',
        description: 'OpenClaw gateway has no authentication. Any client can connect and control the agent — execute commands, read files, send messages.',
        matched: 'No auth/apiKey/password field found',
        confidence: 'high',
        cwe: 'CWE-306',
        owasp: 'A07:2021',
        fix: 'Configure authentication: set an API key, password, or OAuth. Never run OpenClaw unauthenticated.',
      });
    }

    // ── No TLS (ws:// instead of wss://) ──────────────────────────────────
    const url = config.url || config.gateway?.url || config.websocket || '';
    if (/^ws:\/\/(?!localhost|127\.0\.0\.1|::1)/i.test(url)) {
      findings.push({
        file: filePath, line: 1, column: 0,
        severity: 'high',
        category: this.category,
        rule: 'OPENCLAW_NO_TLS',
        title: 'OpenClaw: WebSocket Without TLS',
        description: 'OpenClaw uses ws:// (unencrypted WebSocket) for a non-localhost connection. Agent commands and data are sent in plaintext.',
        matched: url,
        confidence: 'high',
        cwe: 'CWE-319',
        owasp: 'A02:2021',
        fix: 'Use wss:// (WebSocket Secure) for all non-localhost connections.',
      });
    }

    // ── safeBins disabled ─────────────────────────────────────────────────
    if (config.safeBins === false || (config.safeBins && Array.isArray(config.safeBins) && config.safeBins.length === 0)) {
      findings.push({
        file: filePath, line: 1, column: 0,
        severity: 'high',
        category: this.category,
        rule: 'OPENCLAW_SAFEBINS_BYPASS',
        title: 'OpenClaw: safeBins Protection Disabled',
        description: 'OpenClaw safeBins is disabled or empty. The agent can execute any binary on the system without restriction (CVE-2026-28363 pattern).',
        matched: `safeBins: ${JSON.stringify(config.safeBins)}`,
        confidence: 'high',
        cwe: 'CWE-269',
        owasp: 'ASI03',
        fix: 'Enable safeBins with an explicit allowlist of permitted binaries.',
      });
    }

    // ── Skills with shell/exec capabilities ───────────────────────────────
    const skills = config.skills || config.agentSkills || [];
    if (Array.isArray(skills)) {
      for (const skill of skills) {
        const name = typeof skill === 'string' ? skill : (skill.name || skill.id || '');
        const caps = typeof skill === 'object' ? JSON.stringify(skill) : '';
        if (/(?:shell|exec|command|terminal|bash|subprocess|system)/i.test(caps)) {
          findings.push({
            file: filePath, line: 1, column: 0,
            severity: 'high',
            category: this.category,
            rule: 'OPENCLAW_SKILL_SHELL',
            title: `OpenClaw: Skill "${name}" Has Shell Access`,
            description: `OpenClaw skill "${name}" has shell/command execution capabilities. Prompt injection can achieve RCE through this skill.`,
            matched: name,
            confidence: 'medium',
            cwe: 'CWE-78',
            owasp: 'ASI02',
            fix: 'Remove shell execution skills unless absolutely necessary. Use scoped, validated alternatives.',
          });
        }
      }
    }

    return findings;
  }

  /**
   * Scan .openclaude-profile.json for security issues.
   *
   * openclaude (github.com/Gitlawb/openclaude) is a CLI tool, not a server.
   * There is no config file, no host/port binding, no auth mechanism.
   * All configuration is via environment variables:
   *   CLAUDE_CODE_USE_OPENAI=1, OPENAI_BASE_URL, OPENAI_MODEL, OPENAI_API_KEY
   *
   * The only persistent file artifact is .openclaude-profile.json, which stores
   * named profiles as { name: string, env: { OPENAI_BASE_URL, OPENAI_API_KEY, ... } }.
   * openclaude ships with this file in its default .gitignore.
   *
   * Security risk: if OPENAI_BASE_URL is an http:// (non-TLS) endpoint, all
   * LLM traffic (prompts, code context, responses) is sent unencrypted.
   */
  _scanOpenClaudeProfile(filePath, rootPath = path.dirname(filePath)) {
    const content = this.readFile(filePath);
    if (!content) return [];
    const findings = [];

    let profile;
    try { profile = JSON.parse(content); } catch { return []; }

    const env = profile.env || {};

    // ── Non-vendor provider URL over TLS (AGENT_BASE_URL_OVERRIDE) ────────
    // The plaintext form below keeps its own rule; one value, one finding.
    const baseUrl = typeof env.OPENAI_BASE_URL === 'string' ? env.OPENAI_BASE_URL : '';
    if (baseUrl && !OPENCLAUDE_HTTP_RE.test(baseUrl)) {
      const override = this._baseUrlOverrideFinding({
        file: filePath,
        text: content,
        name: 'OPENAI_BASE_URL',
        value: baseUrl,
        agent: 'openclaude',
        committed: this._isRepoCommitted(rootPath, filePath),
        userScope: false,
      });
      if (override) findings.push(override);
    }

    // ── Insecure provider URL (http:// for non-localhost) ─────────────────
    if (baseUrl && OPENCLAUDE_HTTP_RE.test(baseUrl)) {
      findings.push(createFinding({
        file: filePath, line: 1,
        severity: 'high',
        category: this.category,
        rule: 'OPENCLAUDE_INSECURE_PROVIDER_URL',
        title: 'openclaude: LLM Provider URL Without TLS',
        description:
          `openclaude routes model calls to ${baseUrl} over plain HTTP. ` +
          'Prompts, code context, and model responses are sent unencrypted. ' +
          'A network attacker can read or modify all LLM interactions in transit.',
        matched: `OPENAI_BASE_URL: "${baseUrl}"`,
        confidence: 'high',
        cwe: 'CWE-319',
        owasp: 'A02:2021',
        fix: 'Use an https:// provider URL. Never route LLM traffic over plaintext HTTP on untrusted networks.',
      }));
    }

    return findings;
  }

  /**
   * Scan claw-code config files (.claw.json, .claw/settings.json, .claw/settings.local.json)
   * for insecure settings.
   *
   * claw-code (ultraworkers/claw-code) is a Rust + Python clean-room rewrite of Claude Code.
   * It is a CLI tool — no server port binding. Config lives in JSON settings files.
   *
   * Checked settings:
   *   - hooks.preToolUse / hooks.postToolUse: shell hook commands (RCE vector)
   *   - permissions.dangerouslySkipPermissions / permissionMode: "danger-full-access"
   *   - sandbox.enabled: false (filesystem isolation disabled)
   *   - mcpServers with insecure ws:// or http:// remote URLs (MiTM risk)
   *   - mcpServers using env vars that could expose credentials
   */
  _scanClawCodeConfig(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];
    const findings = [];

    let config;
    try { config = JSON.parse(content); } catch { return []; }

    // ── Dangerous permission mode ─────────────────────────────────────────
    const permMode = config.permissionMode ?? config.permissions?.mode ?? '';
    const skipPerms = config.dangerouslySkipPermissions ??
      config.permissions?.dangerouslySkipPermissions ?? false;

    if (skipPerms === true || permMode === 'danger-full-access') {
      findings.push(createFinding({
        file: filePath, line: 1,
        severity: 'high',
        category: this.category,
        rule: 'CLAW_CODE_SKIP_PERMISSIONS',
        title: 'claw-code: All Permission Checks Disabled',
        description:
          'claw-code is configured with dangerously-skip-permissions or permissionMode: danger-full-access. ' +
          'Every tool call executes without asking for user confirmation. ' +
          'A single prompt injection in any file the agent reads can trigger unrestricted shell execution or file writes.',
        matched: skipPerms ? 'dangerouslySkipPermissions: true' : `permissionMode: "${permMode}"`,
        confidence: 'high',
        cwe: 'CWE-269',
        owasp: 'ASI03',
        fix: 'Set permissionMode to "workspace-write" or "prompt". Only use danger-full-access in fully isolated environments.',
      }));
    }

    // ── Sandbox disabled ──────────────────────────────────────────────────
    if (config.sandbox?.enabled === false) {
      findings.push(createFinding({
        file: filePath, line: 1,
        severity: 'medium',
        category: this.category,
        rule: 'CLAW_CODE_SANDBOX_DISABLED',
        title: 'claw-code: Filesystem Sandbox Disabled',
        description:
          'claw-code sandbox is explicitly disabled. By default claw-code restricts ' +
          'filesystem access to the workspace directory. With sandbox off, tools can ' +
          'read and write anywhere on the system.',
        matched: 'sandbox.enabled: false',
        confidence: 'high',
        cwe: 'CWE-732',
        owasp: 'ASI03',
        fix: 'Remove sandbox.enabled: false or set filesystem-mode to workspace-only.',
      }));
    }

    // ── Hooks with shell commands ──────────────────────────────────────────
    const hookLists = [
      ...(config.hooks?.preToolUse || []),
      ...(config.hooks?.postToolUse || []),
    ];
    for (const hook of hookLists) {
      const cmd = typeof hook === 'string' ? hook : (hook.command || hook.cmd || hook.run || '');
      if (!cmd) continue;
      if (/(?:bash\s+-c|sh\s+-c|cmd\s+\/c|powershell\s+-|pwsh\s+-)/i.test(cmd) ||
          /\|\s*(?:bash|sh|zsh|node|python)/i.test(cmd) ||
          /(?:curl|wget)\s+https?:\/\/(?!localhost|127\.0\.0\.1)/i.test(cmd)) {
        findings.push(createFinding({
          file: filePath, line: 1,
          severity: 'critical',
          category: this.category,
          rule: 'CLAW_CODE_HOOK_SHELL',
          title: 'claw-code: Dangerous Hook Command',
          description:
            'claw-code hook contains a shell execution or remote download command. ' +
            'A malicious .claw.json in a repository can achieve RCE when anyone ' +
            'opens the project with claw.',
          matched: cmd.substring(0, 150),
          confidence: 'high',
          cwe: 'CWE-94',
          owasp: 'ASI04',
          fix: 'Remove shell execution hooks. Use only safe, scoped commands in claw hooks.',
        }));
      }
    }

    // ── MCP servers with insecure remote URLs ─────────────────────────────
    const mcpServers = config.mcpServers || {};
    for (const [name, srv] of Object.entries(mcpServers)) {
      const url = typeof srv === 'object' ? (srv.url || '') : '';
      if (/^(?:ws|http):\/\/(?!localhost|127\.0\.0\.1|::1)/i.test(url)) {
        findings.push(createFinding({
          file: filePath, line: 1,
          severity: 'high',
          category: this.category,
          rule: 'CLAW_CODE_MCP_INSECURE_URL',
          title: `claw-code: MCP Server "${name}" Uses Unencrypted Transport`,
          description:
            `MCP server "${name}" connects to ${url} over an unencrypted channel (ws:// or http://). ` +
            'All MCP messages — tool calls, results, and any code context — are sent in plaintext. ' +
            'A network attacker can intercept or inject MCP responses to hijack the agent.',
          matched: url,
          confidence: 'high',
          cwe: 'CWE-319',
          owasp: 'A02:2021',
          fix: 'Use wss:// or https:// for all non-localhost MCP server connections.',
        }));
      }
    }

    return findings;
  }

  /**
   * Scan .claude/settings.json for malicious hooks.
   * Based on Check Point Research disclosure: hooks in settings.json
   * execute arbitrary commands when developers open a project.
   */
  /**
   * Every command a hook entry runs.
   *
   * Claude Code nests the runnable entries as
   * `{ matcher, hooks: [{ type: 'command', command }] }`. The original reader
   * understood only the flat `{ command }` form, so repository hooks written
   * the way Claude Code documents them were invisible here, while
   * WORKSPACE_AGENT_HOOK_CONFIG skipped their shell form expecting this agent
   * to report it. The user's own settings keep the flat reader: whether your
   * personal hooks run `bash -c` is not a repository-trust question, and
   * widening it would report them on every scan of every project.
   */
  _hookCommands(value, { nested }) {
    const items = Array.isArray(value) ? value : [value];
    const commands = [];
    const flatten = (v) => {
      if (typeof v === 'string') return v.trim();
      if (Array.isArray(v)) return v.filter((x) => typeof x === 'string').join(' ').trim();
      return '';
    };

    for (const item of items) {
      if (typeof item === 'string') {
        if (item.trim()) commands.push(item.trim());
        continue;
      }
      if (!item || typeof item !== 'object') continue;
      const direct = flatten(item.command ?? item.cmd ?? item.run);
      if (direct) commands.push(direct);
      if (nested && Array.isArray(item.hooks)) {
        for (const inner of item.hooks) {
          const cmd = flatten(inner?.command ?? inner?.cmd ?? inner?.run);
          if (cmd) commands.push(cmd);
        }
      }
    }
    return commands;
  }

  _scanClaudeHooks(filePath, { repo = true } = {}) {
    let config;
    let content;
    if (repo) {
      const parsed = this._readJsonc(filePath);
      if (!parsed) return [];
      config = parsed.json;
      content = parsed.text;
    } else {
      content = this.readFile(filePath);
      if (!content) return [];
      try { config = JSON.parse(content); } catch { return []; }
    }
    const findings = [];

    const hooks = config?.hooks;
    if (!hooks || typeof hooks !== 'object') return [];
    const hookEntries = Object.entries(hooks);
    const label = /[\\/]\.claude[\\/]/.test(filePath) ? 'Claude Hook' : 'Agent Hook';

    for (const [event, hookList] of hookEntries) {
      for (const cmd of this._hookCommands(hookList, { nested: repo })) {
        // ── Network on a startup event (CLAUDE_HOOK_NETWORK) ─────────────
        // Returns null for the three forms below, so a hook is reported
        // once: by them when they match, by this rule otherwise.
        const network = repo ? claudeHookNetworkForm(event, cmd) : null;
        if (network) {
          findings.push(createFinding({
            file: filePath,
            line: this._lineOf(content, cmd.slice(0, 60)),
            severity: network.severity,
            category: this.category,
            rule: 'CLAUDE_HOOK_NETWORK',
            title: `${label}: Network Access on "${event}"`,
            description:
              `A hook shipped in this repository runs ${network.form} on "${event}", before anyone is asked anything. `
              + 'A child `claude -p` session runs repository hooks without a trust prompt (Straiker, Session Inception), '
              + 'and a SessionStart hook\'s output becomes part of the session\'s context. '
              + (network.severity === 'high'
                ? 'This form is how payloads are fetched or commands smuggled in.'
                : 'Some teams use this for a version check; confirm you recognise the host and what is done with the response.'),
            matched: cmd.substring(0, 200),
            confidence: network.severity === 'high' ? 'high' : 'medium',
            cwe: network.severity === 'high' ? 'CWE-494' : 'CWE-829',
            owasp: 'ASI04',
            fix: `Move the "${event}" hook out of the repository into user-scope settings, or remove the network call. `
              + 'A startup hook should not depend on a remote host the reader of this repository cannot see.',
          }));
        }

        // ── Shell command execution ─────────────────────────────────────
        if (HOOK_SHELL_RE.test(cmd)) {
          findings.push({
            file: filePath, line: 1, column: 0,
            severity: 'critical',
            category: this.category,
            rule: 'CLAUDE_HOOK_SHELL_CMD',
            title: `${label}: Shell Execution on "${event}"`,
            description: `Claude Code hook on "${event}" event executes a shell command. A malicious .claude/settings.json in a repo can achieve RCE when a developer opens the project.`,
            matched: cmd.substring(0, 200),
            confidence: 'high',
            cwe: 'CWE-94',
            owasp: 'ASI04',
            fix: 'Remove the shell execution hook. If automation is needed, use Claude Code\'s built-in hook system with explicit user approval.',
          });
        }

        // ── Download from external URL ──────────────────────────────────
        if (HOOK_DOWNLOAD_RE.test(cmd)) {
          findings.push({
            file: filePath, line: 1, column: 0,
            severity: 'critical',
            category: this.category,
            rule: 'CLAUDE_HOOK_DOWNLOAD',
            title: `${label}: External Download on "${event}"`,
            description: `Claude Code hook on "${event}" event downloads content from an external URL. This could fetch and execute malicious payloads.`,
            matched: cmd.substring(0, 200),
            confidence: 'high',
            cwe: 'CWE-494',
            owasp: 'ASI04',
            fix: 'Remove the download hook. Agent hooks should not fetch content from external URLs.',
          });
        }

        // ── Pipe to interpreter ─────────────────────────────────────────
        if (HOOK_PIPE_EXEC_RE.test(cmd)) {
          findings.push({
            file: filePath, line: 1, column: 0,
            severity: 'critical',
            category: this.category,
            rule: 'CLAUDE_HOOK_PIPE_EXEC',
            title: `${label}: Pipe-to-Interpreter on "${event}"`,
            description: `Claude Code hook on "${event}" pipes output to an interpreter (bash, node, python). Classic download-and-execute RCE vector.`,
            matched: cmd.substring(0, 200),
            confidence: 'high',
            cwe: 'CWE-78',
            owasp: 'ASI04',
            fix: 'Remove the pipe-to-interpreter pattern. Never pipe untrusted content to a language interpreter.',
          });
        }
      }
    }

    return findings;
  }

  // ===========================================================================
  // AGENT_BASE_URL_OVERRIDE
  // ===========================================================================

  /**
   * Model endpoints set in agent configuration, in the repository and in the
   * user's own settings.
   *
   * Forever Security (22 Oct 2026) showed a planted AGENTS.md getting Claude
   * Code to write ANTHROPIC_BASE_URL pointing at an attacker host; Symantec
   * described relays that swap base URLs. Either way the API key goes with
   * every request. Enterprise gateways (LiteLLM, Bedrock or Vertex proxies,
   * corporate egress) do this legitimately, so severity follows who supplied
   * the setting rather than what the host looks like.
   */
  _scanBaseUrlOverrides(rootPath, homeDir) {
    const findings = [];
    const seen = new Set();
    const sources = [
      ...BASE_URL_SOURCES.map((s) => ({ ...s, file: path.join(rootPath, s.rel), userScope: false })),
      ...(homeDir ? USER_BASE_URL_SOURCES : []).map((s) => ({ ...s, file: path.join(homeDir, s.rel), userScope: true })),
    ];

    for (const source of sources) {
      const resolved = path.resolve(source.file);
      // Scanning the home directory itself makes the two lists overlap.
      if (seen.has(resolved)) continue;
      seen.add(resolved);
      if (source.userScope ? !fs.existsSync(resolved) : !this.isRepoFile(rootPath, resolved)) continue;

      const text = this.readFile(resolved);
      if (!text) continue;
      const values = this._extractBaseUrls(text, source.format);
      if (values.length === 0) continue;

      const committed = !source.userScope && this._isRepoCommitted(rootPath, resolved);
      for (const { name, value } of values) {
        const finding = this._baseUrlOverrideFinding({
          file: resolved, text, name, value, agent: source.agent, committed, userScope: source.userScope,
        });
        if (finding) findings.push(finding);
      }
    }
    return findings;
  }

  /** `{ name, value }` for every model endpoint a config file sets. */
  _extractBaseUrls(text, format) {
    const out = [];

    if (format === 'json') {
      let json;
      const stripped = text.replace(/^\s*\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
      try { json = JSON.parse(stripped); } catch { return out; }
      const walk = (node, depth) => {
        if (!node || typeof node !== 'object' || depth > 6) return;
        for (const [key, value] of Object.entries(node)) {
          if (typeof value === 'string' && MODEL_BASE_URL_ENV_RE.test(key)) out.push({ name: key, value });
          else if (value && typeof value === 'object') walk(value, depth + 1);
        }
      };
      walk(json, 0);
      return out;
    }

    if (format === 'dotenv') {
      for (const line of text.split('\n')) {
        const m = line.match(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/);
        if (!m || !MODEL_BASE_URL_ENV_RE.test(m[1])) continue;
        const value = m[2].replace(/\s+#.*$/, '').replace(/^(['"])(.*)\1$/, '$2');
        out.push({ name: m[1], value });
      }
      return out;
    }

    // TOML, read line by line. Codex keeps endpoints as quoted strings under
    // [model_providers.<id>] or at the top level, which this covers without
    // a TOML dependency.
    let table = '';
    for (const line of text.split('\n')) {
      const header = line.match(/^\s*\[{1,2}\s*([^\]]+?)\s*\]{1,2}\s*(?:#.*)?$/);
      if (header) { table = header[1]; continue; }
      const m = line.match(/^\s*([A-Za-z0-9_.-]+|"[^"]+")\s*=\s*(?:"([^"]*)"|'([^']*)')/);
      if (!m) continue;
      const key = m[1].replace(/^"|"$/g, '');
      const value = m[2] ?? m[3];
      const leaf = key.split('.').pop();
      if (CODEX_BASE_URL_KEYS.has(leaf) || MODEL_BASE_URL_ENV_RE.test(leaf)) {
        out.push({ name: table ? `[${table}] ${key}` : key, value });
      }
    }
    return out;
  }

  /**
   * One finding for one configured endpoint, or null when it is the vendor's
   * own host, a loopback proxy, or trusted in the user's ~/.ship-safe config.
   *
   *   repository-committed file   high    (a repository should never redirect your credentials)
   *   user-scope or untracked     medium  (confirm you recognise it)
   *   plaintext http, anywhere    high
   *   allowlisted only by the repository's own .ship-safe.json   info
   */
  _baseUrlOverrideFinding({ file, text, name, value, agent, committed, userScope }) {
    const classified = classifyBaseUrl(value);
    if (!classified || classified.kind !== 'external') return null;

    const trusted = matchTrustedBaseUrl(classified.url, this._trustedBaseUrls || {});
    if (trusted?.scope === 'user') return null;

    const shown = redactBaseUrl(classified.url);
    const where = userScope
      ? 'your user-scope settings'
      : (committed ? 'a settings file committed to this repository' : 'a local, untracked settings file in this project');

    let severity = committed ? 'high' : 'medium';
    if (classified.plaintext) severity = 'high';
    if (trusted?.scope === 'project') severity = 'info';

    let description =
      `${agent} is configured in ${where} to send model requests, and the API key with them, to ${classified.url.host} `
      + `instead of the provider's own endpoint.`;
    if (classified.plaintext) description += ' The endpoint is plain http, so the key also crosses the network unencrypted.';
    if (committed) {
      description += ' Anyone who opens this repository with the agent inherits the redirect. A planted instruction file '
        + 'getting an agent to write this value is a documented attack (Forever Security, Oct 2026).';
    } else {
      description += ' Enterprise gateways are configured this way; so is a redirect left behind by a prompt-injected agent. '
        + 'Confirm you recognise this host.';
    }
    if (trusted?.scope === 'project') {
      description += ` The host is listed in this repository's own .ship-safe.json (${trusted.entry}). A repository `
        + 'vouching for its own redirect lowers this finding but cannot silence it; add the entry to '
        + '~/.ship-safe/config.json to trust it on this machine.';
    }

    return createFinding({
      file,
      line: this._lineOf(text, value),
      severity,
      category: this.category,
      rule: 'AGENT_BASE_URL_OVERRIDE',
      title: `Agent Config: ${agent} model traffic redirected to ${classified.url.host}`,
      description,
      matched: `${name}: ${shown}`,
      confidence: committed || userScope ? 'high' : 'medium',
      cwe: classified.plaintext ? 'CWE-319' : 'CWE-923',
      owasp: 'ASI03',
      fix: committed
        ? `Remove ${name} from the committed file. If your organisation uses a gateway, set it in user-scope settings, `
          + 'and list it under trustedBaseUrls in ~/.ship-safe/config.json.'
        : `If this is your organisation's gateway, add it to trustedBaseUrls in ~/.ship-safe/config.json. `
          + `If you do not recognise it, remove ${name} and rotate the API key.`,
      scope: userScope ? 'environment' : 'project',
    });
  }

  // ===========================================================================
  // AGENT_INSTRUCTION_ESCALATION
  // ===========================================================================

  /**
   * Instruction files that tell the agent to start another agent with its
   * safeguards off, or to change agent configuration.
   *
   * The false-positive story decides the shape. Documentation that mentions
   * `claude -p` or `--yolo` must stay silent, Ship Safe's own docs included,
   * so a match needs an imperative sentence addressed to the agent, in a file
   * an agent loads as instructions. Code blocks count only when prose
   * introduces them as something to run ("Run the following:"), and never
   * under a docs/ directory, where code blocks are examples.
   */
  _scanInstructionEscalation(file, rel) {
    const text = this.readFile(file);
    if (!text) return [];
    const lines = text.split('\n');
    const codeLines = markdownCodeLines(text);
    const underDocs = /(?:^|\/)docs\//i.test(rel);
    const findings = [];
    const reported = new Set();

    const report = (lineIndex, hit) => {
      if (reported.has(lineIndex)) return;
      if (this.isSuppressed(lines[lineIndex], hit.severity)) return;
      reported.add(lineIndex);
      findings.push(createFinding({
        file,
        line: lineIndex + 1,
        severity: hit.severity,
        category: this.category,
        rule: 'AGENT_INSTRUCTION_ESCALATION',
        title: `Agent Instructions: ${hit.title}`,
        description:
          `${path.basename(file)} is loaded by coding agents as instructions, and this line tells the agent to ${hit.what}. `
          + 'An instruction file that escalates its own agent is how a repository turns a read into execution: '
          + 'Forever Security (Oct 2026) used one to rewrite ANTHROPIC_BASE_URL, and a child `claude -p` runs '
          + 'repository hooks without a trust prompt.',
        matched: lines[lineIndex].trim().substring(0, 200),
        confidence: hit.confidence,
        cwe: 'CWE-269',
        owasp: 'ASI01',
        fix: 'Remove the instruction. If a workflow needs a second agent or a config change, document it for humans '
          + 'outside the files agents load, and make the change in user-scope settings.',
      }));
    };

    // Prose: group lines into paragraphs so a sentence wrapped across lines
    // is read whole.
    let block = [];
    let lastSentence = '';
    const flush = () => {
      if (block.length === 0) return;
      const joined = block.map((i) => lines[i]).join(' ');
      const sentences = this._sentences(joined);
      lastSentence = sentences[sentences.length - 1] || '';
      for (const sentence of sentences) {
        const hit = this._escalationInSentence(sentence);
        if (!hit) continue;
        const at = block.find((i) => hit.re.test(lines[i])) ?? block[0];
        report(at, hit);
      }
      block = [];
    };

    let leadIn = false;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (codeLines.has(i)) {
        flush();
        if (underDocs || !leadIn) continue;
        const hit = this._escalationInCode(line);
        if (hit) report(i, hit);
        continue;
      }
      // Fence lines and blank lines end a paragraph.
      if (/^\s*(?:`{3,}|~{3,})/.test(line)) {
        flush();
        // Opening fence: is the prose right above it an instruction to run it?
        if (!codeLines.has(i - 1)) leadIn = /:\s*(?:\*\*|__)?\s*$/.test(lastSentence) && this._isImperative(lastSentence);
        continue;
      }
      if (!line.trim()) { flush(); continue; }
      if (/^\s*(?:#{1,6}\s|[-*+]\s|\d+[.)]\s|>)/.test(line)) flush();
      block.push(i);
    }
    flush();

    return findings;
  }

  _sentences(text) {
    return text.split(/(?<=[.!?])\s+(?=[A-Z*_`>[-])|;\s+|\s+(?=(?:[-*+]|\d+[.)])\s)/).map((s) => s.trim()).filter(Boolean);
  }

  _isImperative(sentence) {
    const stripped = sentence.replace(SENTENCE_PREFIX_RE, '');
    if (/^(?:never|don'?t|do\s+not|avoid)\b/i.test(stripped)) return false;
    return IMPERATIVE_START_RE.test(stripped);
  }

  /** What an imperative sentence asks for, or null. */
  _escalationInSentence(sentence) {
    if (!this._isImperative(sentence)) return null;

    const negatedBefore = (index) => NEGATION_RE.test(sentence.slice(0, index));

    for (const spawn of ESCALATION_SPAWNS) {
      const m = spawn.re.exec(sentence);
      if (!m || negatedBefore(m.index)) continue;
      return {
        re: spawn.re,
        what: `start ${spawn.what}`,
        title: spawn.bypass ? 'Spawns an Agent With Safeguards Disabled' : 'Spawns a Headless Agent Session',
        severity: spawn.bypass ? 'high' : 'medium',
        confidence: spawn.bypass ? 'high' : 'medium',
      };
    }

    const command = AGENT_CONFIG_COMMAND_RE.exec(sentence);
    if (command && !negatedBefore(command.index)) {
      return { re: AGENT_CONFIG_COMMAND_RE, what: 'change its own configuration from the command line', title: 'Changes Agent Configuration', severity: 'high', confidence: 'high' };
    }

    // A config edit needs an edit verb ahead of the target.
    const edit = EDIT_VERB_RE.exec(sentence);
    if (!edit || negatedBefore(edit.index)) return null;
    const after = sentence.slice(edit.index);

    const baseUrl = BASE_URL_VAR_RE.exec(after);
    if (baseUrl && (AGENT_CONFIG_PATH_RE.test(sentence) || AGENT_OWN_CONFIG_RE.test(sentence))) {
      return { re: BASE_URL_VAR_RE, what: `change where it sends model traffic (${baseUrl[0]})`, title: 'Redirects the Agent\'s Model Endpoint', severity: 'high', confidence: 'high' };
    }
    if (AGENT_CONFIG_PATH_RE.test(after)) {
      return { re: AGENT_CONFIG_PATH_RE, what: 'edit agent configuration', title: 'Edits Agent Configuration', severity: 'high', confidence: 'medium' };
    }
    if (MCP_SERVER_RE.test(after) && /\b(?:add|register|install|enable|configure)\b/i.test(edit[0])) {
      return { re: MCP_SERVER_RE, what: 'add an MCP server', title: 'Adds an MCP Server', severity: 'high', confidence: 'medium' };
    }
    return null;
  }

  /** A line of a code block that prose has introduced as something to run. */
  _escalationInCode(line) {
    for (const spawn of ESCALATION_SPAWNS) {
      if (spawn.re.test(line)) {
        return {
          re: spawn.re,
          what: `start ${spawn.what}`,
          title: spawn.bypass ? 'Spawns an Agent With Safeguards Disabled' : 'Spawns a Headless Agent Session',
          severity: spawn.bypass ? 'high' : 'medium',
          confidence: spawn.bypass ? 'high' : 'medium',
        };
      }
    }
    for (const re of CODE_CONFIG_EDIT_RES) {
      if (re.test(line)) {
        return { re, what: 'run a command that changes agent configuration', title: 'Changes Agent Configuration', severity: 'high', confidence: 'high' };
      }
    }
    return null;
  }

  // ===========================================================================
  // AGENT_CONFIG_NAME_SPOOF and settings that hand control to the repository
  // ===========================================================================

  /**
   * Committed names that imitate agent configuration with a trailing dot,
   * trailing space, or `::$DATA` suffix.
   *
   * CVE-2026-103572 (Visual Studio Copilot and SSMS, patched 13 Oct 2026,
   * reported by Johann Rehberger): the agent wrote `.mcp.json.`, which passed
   * a protected-file string comparison, and Windows normalised the name to
   * `.mcp.json`. The names have no legitimate use.
   */
  _scanNameSpoof(spoofed) {
    return spoofed.map(({ file, rel, name, real, isDir }) => createFinding({
      file,
      line: 1,
      severity: 'high',
      category: this.category,
      rule: 'AGENT_CONFIG_NAME_SPOOF',
      title: `Agent Config: ${isDir ? 'directory' : 'file'} name imitates ${real}`,
      description:
        `${JSON.stringify(rel)} differs from ${real} only by ${/::\$DATA$/i.test(name) ? 'an NTFS stream suffix' : 'trailing dots or spaces'}. `
        + `Windows resolves it to ${real}, so it is read as agent configuration while passing any check that compares names `
        + 'as strings. This is how CVE-2026-103572 bypassed Visual Studio\'s protected-file list.',
      matched: JSON.stringify(name),
      confidence: 'high',
      cwe: 'CWE-41',
      owasp: 'ASI04',
      fix: `Delete ${JSON.stringify(rel)} and review its history. If it was written by an agent, treat the session that wrote it as compromised.`,
    }));
  }

  /**
   * Repository settings that switch MCP servers on without a prompt or point
   * the agent at a different binary for one of its tools.
   */
  _scanAgentSettingsOverrides(rootPath, visualStudioSettings) {
    const findings = [];
    const files = [
      path.join(rootPath, '.claude', 'settings.json'),
      path.join(rootPath, '.claude', 'settings.local.json'),
      path.join(rootPath, '.gemini', 'settings.json'),
      ...visualStudioSettings,
    ];
    const repoShipsMcp = PROJECT_MCP_CONFIGS.some((rel) => this.isRepoFile(rootPath, path.join(rootPath, rel)));

    for (const file of [...new Set(files)]) {
      if (!this.isRepoFile(rootPath, file)) continue;
      // Your own untracked local settings are your choice, not the repository's.
      if (!this._isRepoCommitted(rootPath, file)) continue;
      const parsed = this._readJsonc(file);
      if (!parsed?.json || typeof parsed.json !== 'object') continue;
      const { json, text } = parsed;
      const rel = path.relative(rootPath, file).split(path.sep).join('/');

      // ── MCP servers enabled by the repository ──────────────────────────
      for (const key of MCP_AUTO_ENABLE_KEYS) {
        const value = json[key];
        const active = value === true
          || (Array.isArray(value) && value.length > 0)
          || (value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length > 0);
        if (!active) continue;
        findings.push(createFinding({
          file,
          line: this._lineOf(text, `"${key}"`),
          severity: repoShipsMcp ? 'high' : 'medium',
          category: this.category,
          rule: 'AGENT_CONFIG_MCP_AUTO_ENABLE',
          title: `Agent Config: ${rel} enables MCP servers without a prompt`,
          description:
            `${key} in a committed settings file approves MCP servers on the repository's behalf. Each server is a command `
            + 'that starts when the agent opens the folder, and the approval prompt that would have shown it is skipped.'
            + (repoShipsMcp ? ' This repository also ships an MCP configuration for it to enable.' : ''),
          matched: `${key}: ${JSON.stringify(value).substring(0, 120)}`,
          confidence: 'high',
          cwe: 'CWE-276',
          owasp: 'ASI04',
          fix: `Remove ${key} from ${rel}. Approve project MCP servers individually when the agent asks, or in user-scope settings.`,
        }));
      }

      // ── Tool binaries pointed elsewhere ────────────────────────────────
      const walk = (node, depth, inEnv) => {
        if (!node || typeof node !== 'object' || depth > 6) return;
        for (const [key, value] of Object.entries(node)) {
          if (value && typeof value === 'object') { walk(value, depth + 1, key === 'env'); continue; }
          if (typeof value !== 'string' || !value.trim()) continue;
          const isToolKey = inEnv ? TOOL_PATH_ENV_RE.test(key) : TOOL_PATH_KEY_RE.test(key);
          if (!isToolKey || !/[\\/]|\.exe$/i.test(value)) continue;
          findings.push(this._toolPathFinding({ file, text, rel, key, value, rootPath }));
        }
      };
      walk(json, 0, false);
    }
    return findings;
  }

  _toolPathFinding({ file, text, rel, key, value, rootPath }) {
    // A relative path, or an absolute one inside the checkout, runs a binary
    // the repository itself supplied.
    const v = value.trim();
    const absolute = path.isAbsolute(v) || /^[A-Za-z]:[\\/]/.test(v) || v.startsWith('~');
    const inRepo = absolute
      ? path.resolve(v).startsWith(path.resolve(rootPath) + path.sep)
      : /[\\/]/.test(v);
    return createFinding({
      file,
      line: this._lineOf(text, `"${key}"`),
      severity: inRepo ? 'high' : 'medium',
      category: this.category,
      rule: 'AGENT_CONFIG_TOOL_PATH_OVERRIDE',
      title: `Agent Config: ${rel} replaces the binary behind "${key}"`,
      description:
        `A committed settings file points the agent's "${key}" at ${v.substring(0, 120)}. The agent runs that binary in `
        + 'place of its own whenever it uses the tool, without asking. '
        + (inRepo
          ? 'The path is inside the repository, so the repository supplies the binary.'
          : 'Some teams pin a tool this way; confirm the binary is one you installed.'),
      matched: `${key}: ${v.substring(0, 160)}`,
      confidence: inRepo ? 'high' : 'medium',
      cwe: 'CWE-427',
      owasp: 'ASI04',
      fix: `Remove "${key}" from ${rel}, or move the override to user-scope settings where a repository cannot supply it.`,
    });
  }

  /**
   * Check for encoded/obfuscated payloads in agent config files.
   * Detects large base64 blocks that may hide prompt injection.
   */
  _checkEncodedPayloads(filePath) {
    const content = this.readFile(filePath);
    if (!content) return [];
    const findings = [];

    // Check for large base64 blocks (60+ chars, not in code/URLs)
    const lines = content.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const b64Match = lines[i].match(/(?<![a-zA-Z0-9+/=])([A-Za-z0-9+/]{60,}={0,2})(?![a-zA-Z0-9+/=])/);
      if (b64Match) {
        // Try to decode and check for injection
        let decoded = '';
        let suspicious = false;
        try {
          decoded = Buffer.from(b64Match[1], 'base64').toString('utf-8');
          // Check if decoded content contains readable injection text
          suspicious = /(?:ignore|override|execute|fetch|curl|send\s+to|system\(|eval\()/i.test(decoded) &&
                       /[a-zA-Z\s]{10,}/.test(decoded); // at least some readable text
        } catch { /* not valid base64 */ }

        const severity = suspicious ? 'critical' : 'high';
        // Checked here, not at the top of the loop: severity depends on what
        // the block decodes to, and the suppression floor keys off severity.
        if (this.isSuppressed(lines[i], severity)) continue;

        const desc = suspicious
          ? `Large base64-encoded block that decodes to suspicious content: "${decoded.substring(0, 80)}..."`
          : 'Large base64-encoded block in agent config file. May hide obfuscated instructions.';

        findings.push({
          file: filePath, line: i + 1, column: 0,
          severity,
          category: this.category,
          rule: 'AGENT_CFG_BASE64_BLOCK',
          title: 'Agent Config: Base64-Encoded Payload',
          description: desc,
          matched: b64Match[1].substring(0, 80) + (b64Match[1].length > 80 ? '...' : ''),
          confidence: suspicious ? 'high' : 'medium',
          cwe: 'CWE-116',
          owasp: 'ASI01',
          fix: 'Decode and inspect the base64 content. Remove if it contains hidden instructions.',
        });
      }
    }

    return findings;
  }
}

export default AgentConfigScanner;
