/**
 * What the MCP server may touch.
 *
 * All of it comes from the command line a person put in their MCP client's
 * config. Nothing sent over the protocol can widen it: not a tool argument,
 * not a client-supplied root, and not a file in the scanned repository.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import { isInside, realRoot } from './fs-boundary.js';

/** The home folder, anything above it, or a filesystem root is not a project. */
function isTooBroad(dir) {
  if (dir === path.parse(dir).root) return true;
  let home = '';
  try { home = os.homedir(); } catch { /* no home */ }
  return home !== '' && isInside(dir, realRoot(home));
}

/** Client configs are not run through a shell, so `~` has to be expanded here. */
function expandHome(dir) {
  return /^~(?=$|[\\/])/.test(dir) ? path.join(os.homedir(), dir.slice(1)) : dir;
}

/**
 * @param {{ root?: string[], allowLlm?: boolean, allowWrite?: boolean }} options  CLI flags
 * @param {string} cwd  Used as a root too, unless it is too broad to be a project.
 */
export function createMcpPolicy({ root = [], allowLlm = false, allowWrite = false } = {}, cwd = process.cwd()) {
  const added = root.map((dir) => {
    const real = realRoot(path.resolve(cwd, expandHome(dir)));
    if (!fs.statSync(real, { throwIfNoEntry: false })?.isDirectory()) {
      throw new Error(`--root is not a directory: ${dir}`);
    }
    return real;
  });
  const start = realRoot(cwd);
  const roots = [...new Set(isTooBroad(start) ? added : [start, ...added])];
  return Object.freeze({ roots: Object.freeze(roots), allowLlm: allowLlm === true, allowWrite: allowWrite === true });
}

/** The denial a caller sees, with the arguments a person would have to add. */
function notPermitted(reason, ...args) {
  return {
    error: `Not permitted: ${reason} To allow it, a person can add ${args.map((arg) => JSON.stringify(arg)).join(', ')} `
      + 'after "mcp" in the ship-safe entry of the MCP client config, then restart the server.',
    permitted: false,
  };
}

/**
 * Resolve a tool's path argument to its real location inside an authorized
 * root, or say why it is refused. The path may not exist yet; its nearest
 * existing parent is then what has to be inside. The answer is the same
 * whether or not a path outside the roots exists.
 *
 * This is a check before use. Callers open the returned path without following
 * a final symlink, but it does not claim to win every race with a local writer.
 *
 * @returns {{ path: string, root: string } | { error: string }}
 */
export function locate(policy, target) {
  if (policy.roots.length === 0) {
    return notPermitted('the server was started in a folder too broad to be a project, so it has no folder to work in.',
      '--root', '/path/to/your/project');
  }

  const requested = path.resolve(policy.roots[0], target);
  let existing = requested;
  let real = null;
  while (real === null) {
    try {
      real = fs.realpathSync.native(existing);
    } catch {
      let link = false;
      try { link = fs.lstatSync(existing).isSymbolicLink(); } catch { /* missing */ }
      if (link) return { error: `Refusing to follow a broken symlink: ${existing}` };
      const parent = path.dirname(existing);
      if (parent === existing) return { error: `Path cannot be resolved: ${requested}` };
      existing = parent;
    }
  }
  real = path.join(real, path.relative(existing, requested));

  const root = policy.roots.find((dir) => isInside(dir, real));
  if (root) return { path: real, root };
  const folder = path.extname(requested) ? path.dirname(requested) : requested;
  return notPermitted(`${requested} is outside the folders this server may read.`, '--root', folder);
}

/** Like `locate`, for a file about to be written: also needs `--allow-write`. */
export function locateForWrite(policy, target, action) {
  if (!policy.allowWrite) return notPermitted(`this server is read-only, so it cannot ${action}.`, '--allow-write');
  const located = locate(policy, target);
  if (located.error) return located;
  let link = false;
  try { link = fs.lstatSync(path.resolve(policy.roots[0], target)).isSymbolicLink(); } catch { /* new file */ }
  return link ? { error: `Refusing to write through a symlink: ${target}` } : located;
}

/** Sending code to a provider needs `--allow-llm`. Returns the denial, or null. */
export function denyLlm(policy) {
  return policy.allowLlm
    ? null
    : notPermitted('provider analysis sends code excerpts to an AI provider, and is off.', '--allow-llm');
}
