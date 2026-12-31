/**
 * Pure configuration planning and diff helpers for connecting Ship Safe
 * to Claude Code (`.mcp.json`).
 *
 * Performs no filesystem writes, process launches, or network calls.
 * Callers inspect the returned plan/diff before explicitly applying changes.
 */

import crypto from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { PACKAGE_VERSION } from './package-version.js';

export const SHIP_SAFE_SERVER_NAME = 'ship-safe';

const EXACT_VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function detectFormat(text) {
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const trailingNewline = text.endsWith('\n');
  const indentMatch = text.match(/^[ \t]+(?=")/m);
  let indent = 2;
  if (indentMatch) {
    indent = indentMatch[0].startsWith('\t') ? '\t' : Math.min(indentMatch[0].length, 8);
  }
  return { indent, eol, trailingNewline };
}

function serializeConfig(config, format) {
  const raw = JSON.stringify(config, null, format.indent);
  const withEol = format.eol === '\r\n' ? raw.replace(/\n/g, '\r\n') : raw;
  return format.trailingNewline ? `${withEol}${format.eol}` : withEol;
}

export function digestConfigContent(content) {
  if (content === null || content === undefined) return null;
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

export function buildClaudeCodeServerEntry(options = {}) {
  const {
    version = PACKAGE_VERSION,
    roots = [],
    allowWrite = false,
    allowLlm = false,
  } = options ?? {};
  if (typeof version !== 'string' || !EXACT_VERSION_RE.test(version)) {
    throw new Error('Ship Safe MCP version must be an exact release semver (for example "11.3.0"), not a floating tag or range.');
  }
  if (!Array.isArray(roots)) {
    throw new Error('roots must be an array of directory strings.');
  }

  const args = ['-y', `ship-safe@${version}`, 'mcp'];
  const seenRoots = new Set();
  for (const dir of roots) {
    if (typeof dir !== 'string' || dir.trim().length === 0 || dir.includes('\0')) {
      throw new Error('Each --root entry must be a non-empty path string without NUL bytes.');
    }
    if (!seenRoots.has(dir)) {
      seenRoots.add(dir);
      args.push('--root', dir);
    }
  }
  if (allowWrite === true) args.push('--allow-write');
  if (allowLlm === true) args.push('--allow-llm');

  return {
    type: 'stdio',
    command: 'npx',
    args,
  };
}

export function parseClaudeCodeConfig(existingContent) {
  if (existingContent === null || existingContent === undefined) {
    return {
      ok: true,
      exists: false,
      config: {},
      format: { indent: 2, eol: '\n', trailingNewline: true },
      digest: null,
    };
  }
  if (typeof existingContent !== 'string') {
    return { ok: false, error: 'Existing .mcp.json content must be a string, null, or undefined.' };
  }

  const source = existingContent.replace(/^\uFEFF/, '');
  let parsed;
  try {
    parsed = JSON.parse(source);
  } catch (err) {
    return { ok: false, error: `Malformed .mcp.json: ${err.message}` };
  }

  if (!isPlainObject(parsed)) {
    return { ok: false, error: 'Invalid .mcp.json: top-level value must be a JSON object.' };
  }
  if (parsed.mcpServers !== undefined && !isPlainObject(parsed.mcpServers)) {
    return { ok: false, error: 'Invalid .mcp.json: "mcpServers" must be a JSON object.' };
  }

  return {
    ok: true,
    exists: true,
    config: parsed,
    format: detectFormat(source),
    digest: digestConfigContent(existingContent),
  };
}

function summarizeEntryDiff(beforeEntry, afterEntry) {
  const diff = [];
  if (beforeEntry && !afterEntry) {
    diff.push(`- mcpServers.${SHIP_SAFE_SERVER_NAME}`);
    return diff;
  }
  if (!beforeEntry && afterEntry) {
    diff.push(`+ mcpServers.${SHIP_SAFE_SERVER_NAME}: ${JSON.stringify(afterEntry)}`);
    return diff;
  }
  if (beforeEntry && afterEntry && !isDeepStrictEqual(beforeEntry, afterEntry)) {
    diff.push(`- mcpServers.${SHIP_SAFE_SERVER_NAME}: ${JSON.stringify(beforeEntry)}`);
    diff.push(`+ mcpServers.${SHIP_SAFE_SERVER_NAME}: ${JSON.stringify(afterEntry)}`);
  }
  return diff;
}

export function planClaudeCodeConnect(existingContent, options = {}) {
  const opts = options ?? {};
  const parsed = parseClaudeCodeConfig(existingContent);
  if (!parsed.ok) return parsed;

  if (opts.expectedDigest !== undefined && opts.expectedDigest !== parsed.digest) {
    return {
      ok: false,
      conflict: true,
      error: 'Configuration changed since plan was created (digest mismatch).',
    };
  }

  const afterEntry = buildClaudeCodeServerEntry(opts);
  const existingServers = parsed.config.mcpServers ?? {};
  const beforeEntry = Object.hasOwn(existingServers, SHIP_SAFE_SERVER_NAME)
    ? structuredClone(existingServers[SHIP_SAFE_SERVER_NAME])
    : null;

  if (beforeEntry !== null && isDeepStrictEqual(beforeEntry, afterEntry)) {
    return {
      ok: true,
      client: 'claude-code',
      action: 'noop',
      changed: false,
      deleteFile: false,
      beforeDigest: parsed.digest,
      afterDigest: parsed.digest,
      beforeEntry,
      afterEntry,
      nextContent: existingContent,
      diff: [],
    };
  }

  const nextConfig = {
    ...parsed.config,
    mcpServers: {
      ...existingServers,
      [SHIP_SAFE_SERVER_NAME]: afterEntry,
    },
  };
  const nextContent = serializeConfig(nextConfig, parsed.format);
  const action = !parsed.exists ? 'create' : beforeEntry ? 'update' : 'add';

  return {
    ok: true,
    client: 'claude-code',
    action,
    changed: true,
    deleteFile: false,
    beforeDigest: parsed.digest,
    afterDigest: digestConfigContent(nextContent),
    beforeEntry,
    afterEntry,
    nextContent,
    diff: summarizeEntryDiff(beforeEntry, afterEntry),
  };
}

export function planClaudeCodeDisconnect(existingContent, options = {}) {
  const opts = options ?? {};
  const parsed = parseClaudeCodeConfig(existingContent);
  if (!parsed.ok) return parsed;

  if (opts.expectedDigest !== undefined && opts.expectedDigest !== parsed.digest) {
    return {
      ok: false,
      conflict: true,
      error: 'Configuration changed since plan was created (digest mismatch).',
    };
  }

  const existingServers = parsed.config.mcpServers ?? {};
  if (!parsed.exists || !Object.hasOwn(existingServers, SHIP_SAFE_SERVER_NAME)) {
    return {
      ok: true,
      client: 'claude-code',
      action: 'noop',
      changed: false,
      deleteFile: false,
      beforeDigest: parsed.digest,
      afterDigest: parsed.digest,
      beforeEntry: null,
      afterEntry: null,
      nextContent: existingContent ?? null,
      diff: [],
    };
  }

  const beforeEntry = structuredClone(existingServers[SHIP_SAFE_SERVER_NAME]);
  if (opts.expectedEntry !== undefined && !isDeepStrictEqual(beforeEntry, opts.expectedEntry)) {
    return {
      ok: false,
      conflict: true,
      error: 'Existing ship-safe entry has intervening edits; refusing to remove automatically.',
    };
  }

  const remainingServers = { ...existingServers };
  delete remainingServers[SHIP_SAFE_SERVER_NAME];

  const otherTopLevelKeys = Object.keys(parsed.config).filter((key) => key !== 'mcpServers');
  if (Object.keys(remainingServers).length === 0 && otherTopLevelKeys.length === 0) {
    return {
      ok: true,
      client: 'claude-code',
      action: 'delete-file',
      changed: true,
      deleteFile: true,
      beforeDigest: parsed.digest,
      afterDigest: null,
      beforeEntry,
      afterEntry: null,
      nextContent: null,
      diff: summarizeEntryDiff(beforeEntry, null),
    };
  }

  const nextConfig = { ...parsed.config };
  if (Object.keys(remainingServers).length === 0) {
    delete nextConfig.mcpServers;
  } else {
    nextConfig.mcpServers = remainingServers;
  }

  const nextContent = serializeConfig(nextConfig, parsed.format);
  return {
    ok: true,
    client: 'claude-code',
    action: 'remove',
    changed: true,
    deleteFile: false,
    beforeDigest: parsed.digest,
    afterDigest: digestConfigContent(nextContent),
    beforeEntry,
    afterEntry: null,
    nextContent,
    diff: summarizeEntryDiff(beforeEntry, null),
  };
}
