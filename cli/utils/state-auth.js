/**
 * Authenticated scanner state
 * ===========================
 *
 * Ship Safe keeps state in the scanned folder's `.ship-safe/` directory: the
 * incremental cache (`context.json`), learned false positives (`memory.json`)
 * and cached AI classifications (`llm-cache.json`). All three can stop a
 * finding from being reported, and all three live in a folder the repository
 * controls. A repository can commit a `context.json` that claims every file is
 * unchanged and clean, or a `memory.json` that marks its own findings as known
 * false positives, and a local `audit` would believe it.
 *
 * So state that can suppress a finding is authenticated with an HMAC keyed by
 * a per-user secret that never lives in a scanned folder:
 *
 *   ~/.ship-safe/state-key      32 random bytes (hex), created 0600 on first
 *                               write, in a directory created 0700
 *
 * The MAC covers a domain tag, the kind of state, the real path of the scan
 * root and a canonical (key-sorted) JSON encoding of the content. Binding the
 * root means state written for one checkout does not verify in another, so a
 * genuine `context.json` copied (or accidentally committed) from elsewhere is
 * rebuilt rather than trusted.
 *
 * Anything that does not verify (no MAC, wrong MAC, no key on this machine,
 * another user's key) is treated as absent: the cache is rebuilt and memory
 * entries do not suppress. That is also what happens to state written by
 * versions before this one, which is the backward-compatible behaviour.
 *
 * Limits: this protects against state supplied by the repository, not against
 * a process running as the same user, which can read the key. Deleting or
 * changing the key invalidates every cache and memory entry on the machine.
 */

import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { realRoot, readRegularFile } from './fs-boundary.js';

const DOMAIN = 'ship-safe-state-v1';
const KEY_BYTES = 32;
const O_NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;

const keyCache = new Map();

/** Where the per-user key lives. Follows HOME, so tests can point it elsewhere. */
export function stateKeyPath() {
  return path.join(os.homedir(), '.ship-safe', 'state-key');
}

function parseKey(text) {
  const hex = String(text || '').trim();
  if (!/^[0-9a-f]{64}$/i.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}

function loadKey(file) {
  // The key file must be a regular file we own, never a link: a link would
  // let anything that can write the target choose our key.
  let st;
  try { st = fs.lstatSync(file); } catch { return null; }
  if (!st.isFile()) return null;
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) return null;
  if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) {
    try { fs.chmodSync(file, 0o600); } catch { return null; }
  }
  const read = readRegularFile(file, { maxBytes: 1024 });
  return read.error ? null : parseKey(read.content);
}

function createKey(file) {
  const dir = path.dirname(file);
  try {
    let st = null;
    try { st = fs.lstatSync(dir); } catch { /* missing */ }
    if (!st) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    else if (!st.isDirectory()) return null;

    const key = crypto.randomBytes(KEY_BYTES);
    const fd = fs.openSync(
      file,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | O_NOFOLLOW,
      0o600
    );
    try {
      fs.writeSync(fd, `${key.toString('hex')}\n`);
    } finally {
      fs.closeSync(fd);
    }
    return key;
  } catch (err) {
    // Another process created it first: use theirs.
    if (err?.code === 'EEXIST') return loadKey(file);
    return null;
  }
}

/**
 * The per-user state key, or null. With `create`, a missing key is created.
 * Verification never creates one: no key means nothing verifies.
 */
export function getStateKey({ create = false } = {}) {
  const file = stateKeyPath();
  if (keyCache.has(file)) return keyCache.get(file);
  let key = loadKey(file);
  if (!key && create) key = createKey(file);
  if (key) keyCache.set(file, key);
  return key;
}

/** Forget cached keys (tests that switch HOME). */
export function resetStateKeyCache() {
  keyCache.clear();
}

/** JSON with object keys sorted, so the MAC does not depend on key order after a parse. */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? 'null' : canonicalJson(v))).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function mac(key, kind, rootPath, content) {
  return crypto.createHmac('sha256', key)
    .update(`${DOMAIN}\0${kind}\0${realRoot(rootPath)}\0`)
    .update(canonicalJson(content))
    .digest('hex');
}

/**
 * MAC for `content` as state of `kind` for the scan root, creating the key if
 * needed. Returns null if no key could be created (state is then written
 * unauthenticated and will not be trusted on the next run).
 */
export function signState(kind, rootPath, content) {
  const key = getStateKey({ create: true });
  if (!key) return null;
  // Sign what will be read back: a JSON round trip turns Dates, Sets and
  // undefined fields into exactly what the verifier will parse.
  return mac(key, kind, rootPath, JSON.parse(JSON.stringify(content)));
}

/** Whether `tag` is a valid MAC for `content`. False when there is no key. */
export function verifyState(kind, rootPath, content, tag) {
  if (typeof tag !== 'string' || !/^[0-9a-f]{64}$/.test(tag)) return false;
  const key = getStateKey();
  if (!key) return false;
  const expected = Buffer.from(mac(key, kind, rootPath, content), 'hex');
  const given = Buffer.from(tag, 'hex');
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}

/** Allowed clock skew for timestamps in state. Anything later is forged or broken. */
export const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;

/** Whether an ISO timestamp is valid and not in the future (beyond skew). */
export function isPlausibleTimestamp(value, now = Date.now()) {
  const t = new Date(value).getTime();
  return Number.isFinite(t) && t <= now + MAX_FUTURE_SKEW_MS;
}

export default {
  stateKeyPath, getStateKey, resetStateKeyCache, canonicalJson, signState, verifyState,
  isPlausibleTimestamp, MAX_FUTURE_SKEW_MS,
};
