/**
 * Model-provider base URL trust
 * =============================
 *
 * Shared by every rule that asks "where does this agent send its model
 * traffic, and with it, your API key?" — AGENT_BASE_URL_OVERRIDE in
 * AgentConfigScanner, and the CI/CD base-URL check.
 *
 * Two questions live here so the rules answer them the same way:
 *
 *   1. Is a URL one of the providers' own endpoints, a loopback proxy, or
 *      somewhere else?                                     classifyBaseUrl()
 *   2. Has the person running the scan said they trust that somewhere else?
 *                                       loadTrustedBaseUrls() + matchTrustedBaseUrl()
 *
 * ---------------------------------------------------------------------------
 * `trustedBaseUrls` — configuration shape
 * ---------------------------------------------------------------------------
 *
 * The key is `trustedBaseUrls`, an array of strings, read from two files:
 *
 *   ~/.ship-safe/config.json   scope "user"     — the machine owner's word
 *   <repo>/.ship-safe.json     scope "project"  — the repository's word
 *
 *   { "trustedBaseUrls": [
 *       "https://llm-gateway.corp.example",        // origin, any path below it
 *       "https://proxy.corp.example:8443/anthropic", // origin + path prefix
 *       "litellm.internal.example",                // bare host: https only
 *       "*.gateway.corp.example",                  // any subdomain: https only
 *       "http://10.0.0.5:4000"                     // plaintext only if spelled out
 *   ] }
 *
 * Matching is on the parsed URL, never on string prefixes, so
 * `https://llm-gateway.corp.example.attacker.example` does not match the first
 * entry. A bare host or wildcard entry matches https only; trusting a
 * plaintext endpoint requires writing its http:// origin explicitly. Path
 * entries match on a segment boundary (`/anthropic` matches `/anthropic/v1`,
 * not `/anthropic-evil`). Non-string entries are ignored.
 *
 * The two scopes are not equivalent, and consumers should keep them apart:
 * the repository that redirects your credentials is the same repository that
 * would write `.ship-safe.json`, so a project-scope entry can lower a finding
 * but should not silence it. AgentConfigScanner reports a project-allowlisted
 * override at `info` and only a user-scope entry removes it.
 */

import { readRegularFile, readRepoFile } from './fs-boundary.js';
import os from 'os';
import path from 'path';

export const TRUSTED_BASE_URLS_KEY = 'trustedBaseUrls';
export const USER_CONFIG_RELATIVE = path.join('.ship-safe', 'config.json');
export const PROJECT_CONFIG_FILE = '.ship-safe.json';

/**
 * Environment variable names that redirect a model client.
 *
 * Deliberately vendor-prefixed: a bare BASE_URL or API_URL in an app's .env is
 * the application's own backend, not an agent's model endpoint.
 */
export const MODEL_BASE_URL_ENV_RE =
  /^(?:ANTHROPIC|OPENAI|AZURE_OPENAI|GOOGLE_GEMINI|GEMINI|GOOGLE_VERTEX|VERTEX_AI|CODEX|XAI)(?:_[A-Z0-9]+)*_(?:BASE_URL|API_BASE|API_URL|ENDPOINT)$/;

/**
 * The providers' own endpoints. Not an allowlist of "good" gateways: these
 * are where the traffic goes when nothing has been overridden at all.
 */
const VENDOR_HOST_RES = [
  /(?:^|\.)anthropic\.com$/,
  /(?:^|\.)openai\.com$/,
  /^chatgpt\.com$/,
  // Gemini API and Vertex AI only. storage.googleapis.com and friends serve
  // content anyone can publish, so the whole domain is not the vendor.
  /^generativelanguage\.googleapis\.com$/,
  /^(?:[a-z0-9-]+-)?aiplatform\.googleapis\.com$/,
  /^api\.x\.ai$/,
  /\.openai\.azure\.com$/,
  /\.cognitiveservices\.azure\.com$/,
  /\.services\.ai\.azure\.com$/,
  /^bedrock(?:-runtime)?(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com$/,
];

function isLoopbackHost(host) {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  return h === 'localhost'
    || h.endsWith('.localhost')
    || h === '::1'
    || h === '0.0.0.0'
    || /^127(?:\.\d{1,3}){3}$/.test(h);
}

/**
 * Parse a configured base URL.
 *
 * Returns null for anything that is not an absolute http(s) URL, including
 * unexpanded placeholders such as `${GATEWAY_URL}`. A rule cannot reason about
 * where a placeholder points, and guessing produces findings nobody can act on.
 */
export function parseBaseUrl(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!/^https?:\/\//i.test(trimmed)) return null;
  try {
    const url = new URL(trimmed);
    if (!url.hostname) return null;
    return url;
  } catch {
    return null;
  }
}

/**
 * Classify a base URL value.
 *
 * @returns {{ kind: 'vendor'|'loopback'|'external', url: URL, plaintext: boolean } | null}
 */
export function classifyBaseUrl(value) {
  const url = parseBaseUrl(value);
  if (!url) return null;
  const host = url.hostname.toLowerCase();
  const plaintext = url.protocol === 'http:';
  if (isLoopbackHost(host)) return { kind: 'loopback', url, plaintext };
  if (VENDOR_HOST_RES.some((re) => re.test(host))) return { kind: 'vendor', url, plaintext };
  return { kind: 'external', url, plaintext };
}

/**
 * A URL with userinfo, query and fragment removed, for evidence. Gateways
 * sometimes take a key as a query parameter; it does not belong in a report.
 */
export function redactBaseUrl(url) {
  const pathname = url.pathname === '/' ? '' : url.pathname;
  const shown = `${url.protocol}//${url.host}${pathname}`;
  return shown.length > 120 ? `${shown.slice(0, 117)}...` : shown;
}

function readTrustedList(file, rootPath = null) {
  // The project file is repository content: read only a regular file inside
  // the root. The user file is theirs and may be a dotfile-manager symlink.
  let text;
  if (rootPath) {
    text = readRepoFile(rootPath, file);
  } else {
    const result = readRegularFile(file, { followFinal: true });
    text = result.error ? null : result.content;
  }
  if (text === null) return [];
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return [];
  }
  const list = parsed?.[TRUSTED_BASE_URLS_KEY];
  if (!Array.isArray(list)) return [];
  return list.filter((entry) => typeof entry === 'string' && entry.trim()).map((entry) => entry.trim());
}

/**
 * Load `trustedBaseUrls` from both scopes.
 *
 * @param {{ rootPath?: string, homeDir?: string }} [options]
 * @returns {{ user: string[], project: string[] }}
 */
export function loadTrustedBaseUrls({ rootPath = null, homeDir = null } = {}) {
  const home = homeDir || os.homedir();
  return {
    user: home ? readTrustedList(path.join(home, USER_CONFIG_RELATIVE)) : [],
    project: rootPath ? readTrustedList(path.join(rootPath, PROJECT_CONFIG_FILE), rootPath) : [],
  };
}

function entryMatches(entry, url) {
  const host = url.hostname.toLowerCase();

  if (/^https?:\/\//i.test(entry)) {
    let trusted;
    try { trusted = new URL(entry); } catch { return false; }
    if (trusted.protocol !== url.protocol) return false;
    if (trusted.host.toLowerCase() !== url.host.toLowerCase()) return false;
    const prefix = trusted.pathname.replace(/\/+$/, '');
    if (!prefix) return true;
    return url.pathname === prefix || url.pathname.startsWith(`${prefix}/`);
  }

  // Bare host and wildcard entries never vouch for plaintext.
  if (url.protocol !== 'https:') return false;
  const wanted = entry.toLowerCase();
  if (wanted.startsWith('*.')) {
    const suffix = wanted.slice(1); // ".corp.example"
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === wanted;
}

/**
 * Which trusted entry, if any, covers a URL. A user-scope match wins over a
 * project-scope one because it is the stronger statement.
 *
 * @param {URL|string} value
 * @param {{ user?: string[], project?: string[] }} trusted
 * @returns {{ scope: 'user'|'project', entry: string } | null}
 */
export function matchTrustedBaseUrl(value, trusted = {}) {
  const url = value instanceof URL ? value : parseBaseUrl(value);
  if (!url) return null;
  for (const scope of ['user', 'project']) {
    for (const entry of trusted[scope] || []) {
      if (entryMatches(entry, url)) return { scope, entry };
    }
  }
  return null;
}
