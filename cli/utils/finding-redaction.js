/**
 * Credential redaction for finding output
 * =======================================
 *
 * A finding's `matched` field holds the text a rule matched. For a secret rule
 * that text is the credential itself; for a code rule it is a source line that
 * can carry one (`const key = "sk_live_..."`). Anything Ship Safe writes for
 * someone else to read (HTML reports, caches on disk, error text in machine
 * output) goes through here first.
 */

import { redactForLLM } from './llm-redaction.js';

const SECRET_CATEGORIES = new Set(['secret', 'secrets', 'history']);

/** Mask the middle of a credential, keeping enough to recognise it. */
export function maskCredential(value) {
  const text = String(value ?? '');
  if (text.length <= 6) return '***';
  if (text.length <= 12) return `${text.slice(0, 3)}***`;
  return `${text.slice(0, 4)}***${text.slice(-4)}`;
}

/** `matched` text that is safe to show outside the terminal. */
export function redactMatched(finding) {
  const matched = finding?.matched;
  if (matched === undefined || matched === null || matched === '') return matched ?? '';
  const text = String(matched);
  // Already masked upstream (git history, rotate, remediate).
  if (text.includes('***')) return text;
  const category = String(finding?.category ?? '').toLowerCase();
  if (SECRET_CATEGORIES.has(category)) return maskCredential(text);
  return redactForLLM(text);
}

/** Error text that is safe to put in a report. */
export function redactErrorText(message) {
  return redactForLLM(String(message ?? '')).slice(0, 500);
}

export default { maskCredential, redactMatched, redactErrorText };
