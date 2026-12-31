/**
 * `ship-safe-ignore` comments
 * ===========================
 *
 * In a pull request, only a comment that is already on the base branch counts.
 * The base report holds a hash of every such line. A line the change adds or
 * edits is looked at again.
 */

import crypto from 'crypto';

const MARK_RE = /ship-safe-ignore/i;
let trusted = null;
const refused = new Set();

export const markOf = (line) => crypto.createHash('sha256').update(line.trim()).digest('hex').slice(0, 16);

/** Marks of a file's text, for a base report. */
export const marksIn = (text) => (MARK_RE.test(text) ? text.split('\n').filter((l) => MARK_RE.test(l)).map(markOf) : []);

/** Only these count from here on. `null` trusts every comment again. */
export function trustOnlyMarks(marks) {
  trusted = marks ? new Set(marks) : null;
  refused.clear();
}

/** Whether a comment on this line may hide a finding. */
export function isMarked(line) {
  if (!MARK_RE.test(line)) return false;
  if (!trusted) return true;
  const mark = markOf(line);
  if (trusted.has(mark)) return true;
  refused.add(mark);
  return false;
}

/** How many comments did not count. */
export const refusedMarks = () => refused.size;
