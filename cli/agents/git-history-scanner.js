/**
 * GitHistoryScanner Agent
 * ========================
 *
 * Scans git commit history for secrets that were committed
 * and later removed but remain in repository history.
 * These are the most dangerous secrets — developers think
 * they're deleted but they're still accessible.
 */

import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';
import { git, isInsideWorkTree } from '../utils/safe-git.js';
import { secretSeverity } from '../utils/content-scope.js';
import { SECRET_PATTERNS, SKIP_FILENAMES } from '../utils/patterns.js';

// Compile a fast combined regex from all secret patterns
const FAST_SECRET_PATTERNS = SECRET_PATTERNS.map(p => ({
  name: p.name,
  pattern: p.pattern,
  severity: p.severity,
}));

const HASH_FILE = /(?:\.lock|-lock\.\w+|\.wasm|\.svg)$|wasm\.[jt]s$/i;
const GENERATED_FILE = /\.(?:min\.\w+|map|snap)$/i;

export class GitHistoryScanner extends BaseAgent {
  constructor() {
    super('GitHistoryScanner', 'Scan git history for leaked secrets', 'history');
  }

  async analyze(context) {
    const { rootPath, options } = context;
    const findings = [];

    // Check if this is a git repository
    if (!this.isGitRepo(rootPath)) return [];

    try {
      // Get recent commits (default: last 50, configurable)
      const maxCommits = options?.maxCommits || 50;
      const since = options?.since || null;

      const count = Number.parseInt(maxCommits, 10);
      const gitArgs = [
        'log', '--all', '--diff-filter=A', '--diff-filter=M', '-p', '--no-color',
        // A repository's own diff drivers and textconv filters are programs;
        // history scanning must never run them.
        '--no-ext-diff', '--no-textconv',
        // Pin the header shape the parser below relies on, whatever
        // format.pretty or log.date the repository configures.
        '--format=commit %H%nDate: %ad', '--date=default',
        `--max-count=${Number.isInteger(count) && count > 0 ? count : 50}`,
      ];
      if (since) {
        // Attached with '=', so the value can never become a separate option.
        gitArgs.push(`--since=${String(since)}`);
      }

      let diffOutput;
      try {
        diffOutput = git(gitArgs, {
          cwd: rootPath,
          maxBuffer: 50 * 1024 * 1024, // 50MB buffer
          timeout: 60000, // 60s timeout
        });
      } catch {
        // git log failed — might be a shallow clone or no history
        return [];
      }

      if (!diffOutput) return [];

      // Parse the diff output
      let currentFile = '';
      let currentCommit = '';
      let currentDate = '';
      const lines = diffOutput.split('\n');
      const testPath = /(?:^|[\\/])(?:__tests__|test|tests|fixtures?)(?:[\\/]|$)|(?:\.test|\.spec)\.[^.]+$|(?:^|[\\/])\.env\.test$/i;

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];

        // Track current commit
        if (line.startsWith('commit ')) {
          currentCommit = line.slice(7, 17); // First 10 chars of hash
        }
        if (line.startsWith('Date:')) {
          currentDate = line.slice(5).trim();
        }

        // Track current file
        if (line.startsWith('diff --git ')) {
          const match = line.match(/diff --git a\/(.+) b\//);
          if (match) currentFile = match[1];
        }
        if (!options?.includeTests && testPath.test(currentFile)) continue;
        // Lock files and compiled output are long runs of hashes, and some of
        // them have the shape of a token. The working-tree scan skips them too.
        if (SKIP_FILENAMES.has(path.basename(currentFile)) || HASH_FILE.test(currentFile)) continue;
        const generated = GENERATED_FILE.test(currentFile);

        // Only check added lines (lines starting with +)
        if (!line.startsWith('+') || line.startsWith('+++')) continue;

        const addedLine = line.slice(1); // Remove the leading +

        // Check against all secret patterns
        for (const p of FAST_SECRET_PATTERNS) {
          // A bundle is full of long strings, and also ships real keys. Only a
          // format that cannot be mistaken for a hash is reported there.
          if (generated && p.severity !== 'critical') continue;
          p.pattern.lastIndex = 0;
          const match = p.pattern.exec(addedLine);
          if (match) {
            // Check if this secret still exists in current working tree
            const stillInFile = this._stillInFile(rootPath, currentFile, match[0]);
            const stillExists = stillInFile || this.existsInWorkingTree(rootPath, match[0]);

            findings.push(createFinding({
              file: path.join(rootPath, currentFile),
              line: 0, // Line number not meaningful in history
              // The scan of the current code reports a key that is still in this
              // file. Its copy in history is the same leak, not a second one.
              severity: stillInFile && p.severity === 'critical' ? 'high' : secretSeverity(currentFile, p.severity),
              category: 'history',
              rule: 'GIT_HISTORY_SECRET',
              title: `Historical Secret: ${p.name}`,
              description: stillExists
                ? `Secret found in current code AND in git history (commit ${currentCommit}).`
                : `Secret was removed from code but still exists in git history (commit ${currentCommit}, ${currentDate}). Anyone with repo access can retrieve it.`,
              matched: this.maskSecret(match[0]),
              confidence: 'high',
              fix: stillExists
                ? 'Remove from code, rotate the credential, then clean git history with BFG or git filter-repo'
                : 'Rotate this credential immediately, then clean history: npx bfg --replace-text passwords.txt',
            }));
          }
        }
      }

      // Deduplicate by matched value (same secret in multiple commits)
      // Keep the most serious place it was found, not a copy in the docs.
      const seen = new Set();
      const rank = ['critical', 'high', 'medium', 'low'];
      return findings.sort((a, b) => rank.indexOf(a.severity) - rank.indexOf(b.severity)).filter(f => {
        const key = `${f.matched}:${f.title}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      });

    } catch (err) {
      // Don't fail the entire scan if git history scan fails
      return [];
    }
  }

  isGitRepo(dir) {
    return isInsideWorkTree(dir);
  }

  /** Whether this exact secret is still in the file the commit added it to. */
  _stillInFile(rootPath, file, secret) {
    return this.readRepoFile(rootPath, path.join(rootPath, file))?.includes(secret) === true;
  }

  existsInWorkingTree(rootPath, secret) {
    try {
      // The secret comes from repository content. Passed bare, a value that
      // starts with '-' is parsed as a grep option: `-O<cmd>` opens matches
      // in an arbitrary pager command. `-e` makes it an argument, and -F
      // matches it literally instead of as a regular expression.
      const result = git([
        'grep', '-l', '-I', '-F', '-e', secret.slice(0, 12),
        '--', '*.js', '*.ts', '*.py', '*.env', '*.json',
      ], {
        cwd: rootPath,
        timeout: 5000,
      });
      return result.trim().length > 0;
    } catch {
      return false;
    }
  }

  maskSecret(secret) {
    if (secret.length <= 10) return secret.slice(0, 4) + '***';
    return secret.slice(0, 8) + '***' + secret.slice(-4);
  }
}

export default GitHistoryScanner;
