import { glob, globSync } from 'tinyglobby';

const MAX_BRACE_NESTING = 100;

function assertSafePatterns(patterns, ignorePatterns = []) {
  const candidates = [
    ...(Array.isArray(patterns) ? patterns : [patterns]),
    ...(Array.isArray(ignorePatterns) ? ignorePatterns : [ignorePatterns]),
  ];

  for (const pattern of candidates) {
    if (typeof pattern !== 'string') continue;

    let depth = 0;
    let inCharacterClass = false;
    let escaped = false;

    for (const character of pattern) {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (character === '\\') {
        escaped = true;
        continue;
      }
      if (inCharacterClass) {
        if (character === ']') inCharacterClass = false;
        continue;
      }
      if (character === '[') {
        inCharacterClass = true;
      } else if (character === '{') {
        depth += 1;
        if (depth > MAX_BRACE_NESTING) {
          throw new Error(`Glob pattern exceeds the safe brace-nesting limit (${MAX_BRACE_NESTING})`);
        }
      } else if (character === '}' && depth > 0) {
        depth -= 1;
      }
    }
  }
}

/**
 * Options every discovery call gets, whatever the caller passed.
 *
 * Symlinks are never followed or returned. The scanned repository controls its
 * own tree, so a followed link lets it aim the scanner at any path on the
 * machine (`/proc/self/environ`, `~/.aws`), at a device that never ends
 * (`/dev/zero`), or at an ancestor directory (a loop). A link whose target is
 * inside the root loses nothing: the target is discovered at its real path.
 * What was not followed is recorded by the symlink census in fs-boundary.js
 * and reported as skipped coverage.
 */
const ENFORCED = Object.freeze({ followSymbolicLinks: false });

/**
 * Keep the fast-glob call shape while using the maintained, smaller matcher.
 * fast-glob does not expand directory arguments automatically, so preserve
 * that behavior explicitly when callers pass a directory-like pattern.
 */
async function fg(patterns, options = {}) {
  assertSafePatterns(patterns, options.ignore);
  return glob(patterns, { expandDirectories: false, ...options, ...ENFORCED });
}

fg.sync = (patterns, options = {}) => {
  assertSafePatterns(patterns, options.ignore);
  return globSync(patterns, { expandDirectories: false, ...options, ...ENFORCED });
};

export default fg;
