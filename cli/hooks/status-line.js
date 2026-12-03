#!/usr/bin/env node
/**
 * Claude Code status line for Ship Safe.
 *
 * This is intentionally self-contained because hooks are copied to a stable
 * user-owned directory during installation.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';

const stableDir = path.join(os.homedir(), '.ship-safe', 'hooks');
const settingsPath = path.join(os.homedir(), '.claude', 'settings.json');
const preCommand = `node "${path.join(stableDir, 'pre-tool-use.js')}"`;
const postCommand = `node "${path.join(stableDir, 'post-tool-use.js')}"`;

function hasHook(settings, event, command) {
  return Array.isArray(settings?.hooks?.[event]) && settings.hooks[event].some(entry =>
    Array.isArray(entry.hooks) && entry.hooks.some(hook => hook.command === command)
  );
}

function readSettings() {
  try {
    return JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
  } catch {
    return null;
  }
}

function hookState(settings) {
  if (!settings) return 'inactive';
  const pre = hasHook(settings, 'PreToolUse', preCommand) && fs.existsSync(path.join(stableDir, 'pre-tool-use.js'));
  const post = hasHook(settings, 'PostToolUse', postCommand) && fs.existsSync(path.join(stableDir, 'post-tool-use.js'));
  if (pre && post) return 'active';
  const any = hasHook(settings, 'PreToolUse', preCommand) || hasHook(settings, 'PostToolUse', postCommand);
  return any ? 'partial' : 'inactive';
}

// The label names what is true: the hooks are registered and their scripts are
// present. It does not say the session is "protected", because a hook that is
// ready is not proof that it ran, and the repository scanner is not running
// continuously.
const state = hookState(readSettings());
if (state === 'active') {
  process.stdout.write('\u001b[33m● Ship Safe hooks active\u001b[0m');
} else if (state === 'partial') {
  process.stdout.write('\u001b[33m◐ Ship Safe hooks incomplete · run ship-safe hooks status\u001b[0m');
} else {
  process.stdout.write('\u001b[90m○ Ship Safe hooks off\u001b[0m');
}
