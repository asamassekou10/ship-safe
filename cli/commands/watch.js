/**
 * Watch Command
 * ==============
 *
 * Continuous file monitoring mode. Watches for file changes
 * and incrementally scans modified files.
 *
 * USAGE:
 *   npx ship-safe watch [path]     Start watching for changes
 *   npx ship-safe watch . --poll   Use polling (for network drives)
 */

import fs from 'fs';
import path from 'path';
import chalk from 'chalk';
import { execFileSync } from 'child_process';
import { childToolEnv, git } from '../utils/safe-git.js';
import { findingFingerprint, fingerprintMarker, extractFingerprint } from '../utils/finding-fingerprint.js';
import { SKIP_DIRS, SKIP_EXTENSIONS, SKIP_FILENAMES, SECRET_PATTERNS, SECURITY_PATTERNS } from '../utils/patterns.js';
import { isHighEntropyMatch, getConfidence } from '../utils/entropy.js';
import * as output from '../utils/output.js';
import { ScoringEngine } from '../agents/scoring-engine.js';

// Agent config files to watch
const AGENT_CONFIG_PATTERNS = [
  '.cursorrules', '.windsurfrules', 'CLAUDE.md', 'AGENTS.md',
  '.github/copilot-instructions.md', '.aider.conf.yml',
  '.continue/config.json', 'openclaw.json', 'openclaw.config.json',
  'clawhub.json', 'mcp.json', '.claude/settings.json',
  '.cursor/mcp.json', '.vscode/mcp.json',
];

// Watch state persistence
const WATCH_DB_DIR = '.ship-safe';
const WATCH_DB_FILE = 'watch.json';

export async function watchCommand(targetPath = '.', options = {}) {
  const absolutePath = path.resolve(targetPath);

  if (!fs.existsSync(absolutePath)) {
    output.error(`Path does not exist: ${absolutePath}`);
    process.exit(1);
  }

  // Status mode: print current watch state and exit
  if (options.status) {
    return showWatchStatus(absolutePath);
  }

  // Config-only watch mode
  if (options.configs) {
    return watchConfigs(absolutePath);
  }

  // Stateful mode: persistent Kimi session (subset of deep)
  if (options.stateful) {
    return watchStateful(absolutePath, options);
  }

  // Deep mode: run full orchestrator on changes
  if (options.deep) {
    return watchDeep(absolutePath, options);
  }

  console.log();
  output.header('Ship Safe — Watch Mode');
  console.log();
  console.log(chalk.cyan('  Watching for file changes...'));
  console.log(chalk.gray('  Use --deep for full agent scanning, --status for current findings'));
  console.log(chalk.gray('  Press Ctrl+C to stop'));
  console.log();

  const allPatterns = [...SECRET_PATTERNS, ...SECURITY_PATTERNS];
  const skipDirSet = SKIP_DIRS;
  let debounceTimer = null;
  const pendingFiles = new Set();

  // Use fs.watch recursively
  try {
    const watcher = fs.watch(absolutePath, { recursive: true }, (eventType, filename) => { // ship-safe-ignore — filename from fs.watch OS event, not user input
      if (!filename) return; // ship-safe-ignore

      const fullPath = path.join(absolutePath, filename); // ship-safe-ignore — filename from fs.watch, not user input
      const relPath = filename.replace(/\\/g, '/');

      // Skip directories we don't care about
      for (const skipDir of skipDirSet) {
        if (relPath.includes(`${skipDir}/`) || relPath.startsWith(`${skipDir}/`)) return;
      }

      // Skip non-code files
      const ext = path.extname(filename).toLowerCase(); // ship-safe-ignore — filename from fs.watch OS event
      if (SKIP_EXTENSIONS.has(ext)) return;
      if (SKIP_FILENAMES.has(path.basename(filename))) return; // ship-safe-ignore
      if (filename.endsWith('.min.js') || filename.endsWith('.min.css')) return;

      // Add to pending and debounce
      pendingFiles.add(fullPath);

      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        const filesToScan = [...pendingFiles];
        pendingFiles.clear();
        scanChangedFiles(filesToScan, allPatterns, absolutePath);
      }, 300);
    });

    // Keep the process alive
    process.on('SIGINT', () => {
      watcher.close();
      console.log();
      output.info('Watch mode stopped.');
      process.exit(0);
    });

    // Prevent Node from exiting
    setInterval(() => {}, 1000 * 60 * 60);

  } catch (err) {
    output.error(`Watch failed: ${err.message}`);
    console.log(chalk.gray('  Try: npx ship-safe watch . --poll'));
    process.exit(1);
  }
}

function scanChangedFiles(files, patterns, rootPath) {
  const timestamp = new Date().toLocaleTimeString();
  let totalFindings = 0;

  for (const filePath of files) {
    if (!fs.existsSync(filePath)) continue;

    try {
      const stats = fs.statSync(filePath);
      if (stats.size > 1_000_000) continue;
    } catch {
      continue;
    }

    const findings = scanFile(filePath, patterns);
    if (findings.length > 0) {
      totalFindings += findings.length;
      const relPath = path.relative(rootPath, filePath);

      for (const f of findings) {
        const sevColor = f.severity === 'critical' ? chalk.red.bold
          : f.severity === 'high' ? chalk.yellow
          : chalk.blue;

        console.log(
          chalk.gray(`  [${timestamp}] `) +
          sevColor(`[${f.severity.toUpperCase()}]`) +
          chalk.white(` ${relPath}:${f.line} `) +
          chalk.gray(f.patternName)
        );
      }
    }
  }

  if (totalFindings === 0 && files.length > 0) {
    console.log(chalk.gray(`  [${timestamp}] ${files.length} file(s) scanned — clean`));
  }
}

function scanFile(filePath, patterns) {
  const findings = [];
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    const lines = content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/ship-safe-ignore/i.test(line)) continue;

      for (const pattern of patterns) {
        pattern.pattern.lastIndex = 0;
        let match;
        while ((match = pattern.pattern.exec(line)) !== null) {
          if (pattern.requiresEntropyCheck && !isHighEntropyMatch(match[0])) continue;
          findings.push({
            line: i + 1,
            patternName: pattern.name,
            severity: pattern.severity,
            matched: match[0],
            category: pattern.category || 'secret',
          });
        }
      }
    }
  } catch { /* skip */ }

  const seen = new Set();
  return findings.filter(f => {
    const key = `${f.line}:${f.matched}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// =============================================================================
// CONFIG-ONLY WATCH MODE
// =============================================================================

async function watchConfigs(absolutePath) {
  console.log();
  output.header('Ship Safe — Agent Config Watch');
  console.log();
  console.log(chalk.cyan('  Watching agent config files for changes...'));
  console.log(chalk.gray('  Monitors: .cursorrules, CLAUDE.md, openclaw.json, mcp.json, .claude/settings.json, ...'));
  console.log(chalk.gray('  Press Ctrl+C to stop'));
  console.log();

  let debounceTimer = null;
  const pendingFiles = new Set();

  try {
    const watcher = fs.watch(absolutePath, { recursive: true }, (eventType, filename) => {
      if (!filename) return;

      // Check if this is an agent config file
      const relPath = filename.replace(/\\/g, '/');
      const isConfig = AGENT_CONFIG_PATTERNS.some(p => relPath === p || relPath.endsWith('/' + p));
      const isGlobMatch = relPath.match(/\.cursor\/rules\/.*\.mdc$/) ||
                          relPath.match(/\.openclaw\/.*\.json$/) ||
                          relPath.match(/\.claude\/commands\/.*\.md$/) ||
                          relPath.match(/\.claude\/memory\//);

      if (!isConfig && !isGlobMatch) return;

      const fullPath = path.join(absolutePath, filename);
      pendingFiles.add(fullPath);

      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(async () => {
        const filesToScan = [...pendingFiles];
        pendingFiles.clear();
        await scanConfigFiles(filesToScan, absolutePath);
      }, 300);
    });

    process.on('SIGINT', () => {
      watcher.close();
      console.log();
      output.info('Config watch stopped.');
      process.exit(0);
    });

    setInterval(() => {}, 1000 * 60 * 60);

  } catch (err) {
    output.error(`Watch failed: ${err.message}`);
    process.exit(1);
  }
}

// =============================================================================
// STATUS MODE
// =============================================================================

function showWatchStatus(rootPath) {
  const dbFile = path.join(rootPath, WATCH_DB_DIR, WATCH_DB_FILE);
  if (!fs.existsSync(dbFile)) {
    console.log('\n  No watch data found. Run: ship-safe watch . --deep\n');
    return;
  }

  try {
    const data = JSON.parse(fs.readFileSync(dbFile, 'utf-8'));
    console.log(`\n  ${chalk.cyan.bold('Ship Safe Watch — Status')}`);
    console.log(`  ${'─'.repeat(40)}`);
    console.log(`  Last scan:  ${data.lastScan || 'never'}`);
    console.log(`  Scans run:  ${data.scanCount || 0}`);
    console.log(`  Score:      ${data.score?.score ?? '?'}/100 ${data.score?.grade ?? ''}`);
    console.log(`  Findings:   ${data.score?.totalFindings ?? 0}`);

    if (data.agentic) {
      console.log(`  Agentic:    ${data.agentic.flagged}/${data.agentic.total} OWASP Agentic risks flagged`);
    }

    // Severity breakdown
    const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of (data.findings || [])) {
      sevCounts[f.severity] = (sevCounts[f.severity] || 0) + 1;
    }
    console.log(`    Critical: ${sevCounts.critical}`);
    console.log(`    High:     ${sevCounts.high}`);
    console.log(`    Medium:   ${sevCounts.medium}`);
    console.log(`    Low:      ${sevCounts.low}\n`);
  } catch {
    console.log('\n  Failed to read watch data. File may be corrupted.\n');
  }
}

// =============================================================================
// DEEP WATCH MODE (full orchestrator)
// =============================================================================

async function watchStateful(absolutePath, options = {}) {
  const { StatefulWatcher } = await import('../agents/stateful-watcher.js');
  const { ReconAgent } = await import('../agents/recon-agent.js');

  const debounceMs = options.debounce || 2000;
  const scoringEngine = new ScoringEngine();

  console.log();
  output.header('Ship Safe — Stateful Watch Mode (Kimi K3)');
  console.log();
  console.log(chalk.cyan('  Persistent security session — context builds over time'));
  console.log(chalk.gray(`  Debounce: ${debounceMs}ms`));
  console.log(chalk.gray('  Press Ctrl+C to stop'));
  console.log();

  const watcher = StatefulWatcher.create(absolutePath, {
    provider: options.provider || 'kimi',
    model: options.model || 'kimi-k3',
    verbose: options.verbose,
  });

  if (!watcher) {
    output.error('Stateful watch requires MOONSHOT_API_KEY or KIMI_API_KEY. Set one and retry.');
    process.exit(1);
  }

  // Prime session with baseline
  const reconAgent = new ReconAgent();
  console.log(chalk.gray('  Building baseline...'));
  let recon;
  try {
    const reconResult = await reconAgent.analyze({ rootPath: absolutePath });
    recon = Array.isArray(reconResult) ? {} : reconResult;
  } catch { recon = {}; }
  const files = await reconAgent.discoverFiles(absolutePath);
  await watcher.setBaseline(recon, files);
  console.log(chalk.green(`  Baseline set (${watcher.provider.name} / ${watcher.provider.model}). Watching...\n`));

  const pendingFiles = new Set();
  let debounceTimer = null;
  let allFindings = [];

  const dbDir = path.join(absolutePath, WATCH_DB_DIR);
  const dbFile = path.join(dbDir, WATCH_DB_FILE);

  const processChanges = async () => {
    const changedFiles = [...pendingFiles];
    pendingFiles.clear();
    if (changedFiles.length === 0) return;

    const timestamp = new Date().toLocaleTimeString();
    console.log(chalk.gray(`  [${timestamp}] ${changedFiles.length} file(s) changed — stateful scan...`));

    try {
      const newFindings = await watcher.analyzeChanges(changedFiles);

      if (newFindings.length === 0) {
        console.log(chalk.green(`  [${timestamp}] ✔ Clean\n`));
      } else {
        allFindings = allFindings.concat(newFindings);
        const scoreResult = scoringEngine.compute(allFindings);
        const scoreColor = scoreResult.score >= 75 ? chalk.cyan : scoreResult.score >= 50 ? chalk.yellow : chalk.red;
        console.log(`  [${timestamp}] ${chalk.white(`${newFindings.length} new finding(s)`)}: Score ${scoreColor(`${scoreResult.score}/100`)}`);
        for (const f of newFindings.filter(f => f.severity === 'critical' || f.severity === 'high')) {
          const relFile = path.relative(absolutePath, f.file || '');
          const sev = f.severity === 'critical' ? chalk.red.bold('!!') : chalk.yellow(' !');
          console.log(`    ${sev} ${f.title} — ${relFile}:${f.line}`);
        }
        console.log('');

        // Persist
        try {
          if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });
          const stats = watcher.getStats();
          fs.writeFileSync(dbFile, JSON.stringify({
            mode: 'stateful',
            lastScan: new Date().toISOString(),
            scanCount: stats.scanCount,
            provider: stats.provider,
            model: stats.model,
            findings: allFindings.map(f => ({
              file: path.relative(absolutePath, f.file || ''),
              line: f.line,
              severity: f.severity,
              rule: f.rule,
              title: f.title,
            })),
          }, null, 2));
        } catch { /* non-fatal */ }
      }
    } catch (err) {
      console.log(chalk.red(`  [${timestamp}] Scan error: ${err.message}\n`));
    }
  };

  try {
    const fsWatcher = fs.watch(absolutePath, { recursive: true }, (eventType, filename) => {
      if (!filename) return;
      const relPath = filename.replace(/\\/g, '/');
      for (const skipDir of SKIP_DIRS) {
        if (relPath.includes(`${skipDir}/`)) return;
      }
      const ext = path.extname(filename).toLowerCase();
      if (SKIP_EXTENSIONS.has(ext)) return;
      if (SKIP_FILENAMES.has(path.basename(filename))) return;
      if (filename.endsWith('.min.js') || filename.endsWith('.min.css')) return;

      const fullPath = path.join(absolutePath, filename);
      if (!fs.existsSync(fullPath)) return;

      pendingFiles.add(fullPath);
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(processChanges, debounceMs);
    });

    process.on('SIGINT', () => {
      fsWatcher.close();
      const stats = watcher.getStats();
      console.log(`\n  Stateful watch stopped. ${stats.scanCount} scan(s), ${allFindings.length} total finding(s).\n`);
      process.exit(0);
    });

    setInterval(() => {}, 1000 * 60 * 60);
  } catch (err) {
    output.error(`Stateful watch failed: ${err.message}`);
    process.exit(1);
  }
}

async function watchDeep(absolutePath, options = {}) {
  const { buildOrchestratorAsync } = await import('../agents/index.js');
  const { ReconAgent } = await import('../agents/recon-agent.js');

  const debounceMs    = options.debounce   || 1500;
  const threshold     = options.threshold  || null;
  const slackWebhook  = options.slack      || process.env.SHIP_SAFE_SLACK_WEBHOOK || null;
  const prComments    = options.prComment  || false;
  const scoringEngine = new ScoringEngine();

  console.log();
  output.header('Ship Safe — Deep Watch Mode');
  console.log();
  console.log(chalk.cyan('  Running full agent scans on file changes'));
  console.log(chalk.gray(`  Debounce: ${debounceMs}ms`));
  if (threshold)   console.log(chalk.gray(`  Threshold: ${threshold}/100`));
  if (slackWebhook) console.log(chalk.gray('  Slack:     notifications enabled'));
  if (prComments)  console.log(chalk.gray('  PR:        inline comments enabled (requires gh CLI)'));
  console.log(chalk.gray('  Press Ctrl+C to stop'));
  console.log();

  // Initial recon
  const reconAgent = new ReconAgent();
  console.log(chalk.gray('  Running initial recon...'));
  let recon;
  try {
    const reconResults = await reconAgent.analyze({ rootPath: absolutePath });
    recon = Array.isArray(reconResults) ? {} : reconResults;
  } catch { recon = {}; }
  console.log(chalk.gray('  Recon complete. Watching...\n'));

  const pendingFiles = new Set();
  let debounceTimer = null;
  let scanCount = 0;

  const dbDir = path.join(absolutePath, WATCH_DB_DIR);
  const dbFile = path.join(dbDir, WATCH_DB_FILE);

  const processChanges = async () => {
    const files = [...pendingFiles];
    pendingFiles.clear();
    if (files.length === 0) return;

    scanCount++;
    const timestamp = new Date().toLocaleTimeString();
    console.log(chalk.gray(`  [${timestamp}] ${files.length} file(s) changed — deep scanning...`));

    try {
      const orchestrator = await buildOrchestratorAsync(absolutePath, { quiet: true, allowPlugins: options.allowPlugins === true });
      const context = {
        rootPath: absolutePath,
        files,
        changedFiles: files,
        recon,
        options: { incremental: true },
      };

      const findings = await orchestrator.run(context);
      const scoreResult = scoringEngine.compute(findings);

      // Persist results
      try {
        if (!fs.existsSync(dbDir)) fs.mkdirSync(dbDir, { recursive: true });
        fs.writeFileSync(dbFile, JSON.stringify({
          lastScan: new Date().toISOString(),
          scanCount,
          score: {
            score: scoreResult.score,
            grade: scoreResult.grade?.letter,
            totalFindings: scoreResult.totalFindings,
          },
          agentic: scoreResult.agenticSummary
            ? { flagged: scoreResult.agenticSummary.flagged, total: scoreResult.agenticSummary.total }
            : null,
          findings: findings.map(f => ({
            file: path.relative(absolutePath, f.file || ''),
            line: f.line,
            severity: f.severity,
            rule: f.rule,
            title: f.title,
            agenticRisk: f.agenticRisk || null,
          })),
        }, null, 2));
      } catch { /* non-fatal */ }

      // Output
      const criticals = findings.filter(f => f.severity === 'critical').length;
      const highs = findings.filter(f => f.severity === 'high').length;

      if (findings.length === 0) {
        console.log(chalk.green(`  [${timestamp}] ✔ Clean — Score: ${scoreResult.score}/100 ${scoreResult.grade?.letter}\n`));
      } else {
        const scoreColor = scoreResult.score >= 75 ? chalk.cyan : scoreResult.score >= 50 ? chalk.yellow : chalk.red;
        console.log(`  [${timestamp}] ${chalk.white(`${findings.length} finding(s)`)}: ${criticals ? chalk.red.bold(`${criticals} critical`) : ''}${criticals && highs ? ', ' : ''}${highs ? chalk.yellow(`${highs} high`) : ''}. Score: ${scoreColor(`${scoreResult.score}/100 ${scoreResult.grade?.letter}`)}`);

        for (const f of findings.filter(f => f.severity === 'critical' || f.severity === 'high')) {
          const relFile = path.relative(absolutePath, f.file || '');
          const sev = f.severity === 'critical' ? chalk.red.bold('!!') : chalk.yellow(' !');
          const agentic = f.agenticRisk ? chalk.gray(` [${f.agenticRisk.id}]`) : '';
          console.log(`    ${sev} ${f.title} — ${relFile}:${f.line}${agentic}`);
        }
        console.log('');
      }

      if (threshold && scoreResult.score < threshold) {
        console.log(chalk.red.bold(`  ⚠ Score ${scoreResult.score} below threshold ${threshold}\n`));
      }

      // ── Slack Notification ──────────────────────────────────────────────
      if (slackWebhook && findings.length > 0) {
        await postSlackAlert(slackWebhook, findings, scoreResult, absolutePath).catch(() => {});
      }

      // ── GitHub PR Inline Comments ────────────────────────────────────────
      if (prComments && findings.length > 0) {
        await postPRComments(findings, absolutePath).catch(() => {});
      }
    } catch (err) {
      console.log(chalk.red(`  [${timestamp}] Scan error: ${err.message}\n`));
    }
  };

  try {
    const watcher = fs.watch(absolutePath, { recursive: true }, (eventType, filename) => {
      if (!filename) return;

      // Skip non-scannable
      const relPath = filename.replace(/\\/g, '/');
      for (const skipDir of SKIP_DIRS) {
        if (relPath.includes(`${skipDir}/`)) return;
      }
      const ext = path.extname(filename).toLowerCase();
      if (SKIP_EXTENSIONS.has(ext)) return;
      if (SKIP_FILENAMES.has(path.basename(filename))) return;
      if (filename.endsWith('.min.js') || filename.endsWith('.min.css')) return;

      const fullPath = path.join(absolutePath, filename);
      if (!fs.existsSync(fullPath)) return;

      pendingFiles.add(fullPath);
      if (debounceTimer) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(processChanges, debounceMs);
    });

    process.on('SIGINT', () => {
      watcher.close();
      console.log(`\n  Watch stopped. ${scanCount} scan(s) completed.\n`);
      process.exit(0);
    });

    setInterval(() => {}, 1000 * 60 * 60);
  } catch (err) {
    output.error(`Watch failed: ${err.message}`);
    process.exit(1);
  }
}

// =============================================================================
// SLACK NOTIFICATIONS
// =============================================================================

/**
 * Post a security alert to a Slack webhook.
 * Webhook URL can be set via --slack or SHIP_SAFE_SLACK_WEBHOOK env var.
 */
async function postSlackAlert(webhookUrl, findings, scoreResult, rootPath) {
  const repoName  = path.basename(rootPath);
  const criticals = findings.filter(f => f.severity === 'critical').length;
  const highs     = findings.filter(f => f.severity === 'high').length;

  const color = criticals > 0 ? 'danger' : highs > 0 ? 'warning' : 'good';
  const emoji = criticals > 0 ? ':rotating_light:' : highs > 0 ? ':warning:' : ':shield:';

  const topFindings = findings
    .filter(f => f.severity === 'critical' || f.severity === 'high')
    .slice(0, 5)
    .map(f => `• *${f.severity.toUpperCase()}* ${f.title} — \`${f.file ? path.basename(f.file) : '?'}${f.line ? `:${f.line}` : ''}\``)
    .join('\n');

  const payload = {
    attachments: [{
      color,
      fallback: `Ship Safe: ${findings.length} security finding(s) in ${repoName}`,
      title:    `${emoji} Ship Safe — Security Alert`,
      text:     `*${repoName}* — Score: *${scoreResult.score ?? '?'}/100* — ${findings.length} finding(s) (${criticals} critical, ${highs} high)`,
      fields:   topFindings ? [{ title: 'Top Findings', value: topFindings, short: false }] : [],
      footer:   'ship-safe watch --deep',
      ts:       Math.floor(Date.now() / 1000),
    }],
  };

  const res = await fetch(webhookUrl, {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    body:    JSON.stringify(payload),
    signal:  AbortSignal.timeout(10000),
  });

  if (!res.ok) {
    console.log(chalk.yellow(`  [Slack] Notification failed: HTTP ${res.status}`));
  }
}

// =============================================================================
// GITHUB PR INLINE COMMENTS
// =============================================================================

/**
 * Post inline security comments to the currently open PR (if any).
 * Requires `gh` CLI to be installed and authenticated.
 *
 * Posts a review comment for each critical/high finding in a changed file.
 */
export async function postPRComments(findings, rootPath, source = 'watch') {
  // Check if gh is available
  try {
    execFileSync('gh', ['--version'], { stdio: 'pipe' });
  } catch {
    console.log(chalk.gray('  [PR] gh CLI not found — skipping PR comments'));
    return;
  }

  // Get current PR number
  let prNumber;
  try {
    const prJson = execFileSync('gh', ['pr', 'view', '--json', 'number'], {
      cwd: rootPath, encoding: 'utf-8', stdio: 'pipe', env: childToolEnv(),
    });
    prNumber = JSON.parse(prJson).number;
  } catch {
    return; // No open PR on this branch
  }

  // Get current commit SHA
  let sha;
  try {
    sha = git(['rev-parse', '--verify', '--end-of-options', 'HEAD'], {
      cwd: rootPath, timeout: 10_000,
    }).trim();
  } catch {
    return;
  }

  // Review comments survive reruns, so use a hidden marker rather than the
  // rendered text to keep repeated watch scans idempotent.
  const existingFingerprints = new Set();
  try {
    const commentsJson = execFileSync('gh', [
      'api', `repos/{owner}/{repo}/pulls/${prNumber}/comments`,
      '--paginate', '--slurp',
    ], { cwd: rootPath, encoding: 'utf-8', stdio: 'pipe', env: childToolEnv() });
    const pages = JSON.parse(commentsJson || '[]');
    for (const comment of pages.flat()) {
      const fingerprint = extractFingerprint(comment.body);
      if (fingerprint) existingFingerprints.add(fingerprint);
    }
  } catch {
    // If the lookup fails, continue with posting. A failed dedup lookup must
    // never prevent a security alert from being delivered.
  }

  const criticalOrHigh = findings.filter(f =>
    (f.severity === 'critical' || f.severity === 'high') && f.file && f.line
  ).slice(0, 10); // Max 10 comments per scan

  for (const f of criticalOrHigh) {
    const relFile = path.relative(rootPath, f.file).replace(/\\/g, '/');
    const fingerprint = findingFingerprint(f, rootPath);
    if (existingFingerprints.has(fingerprint)) continue;
    const body = [
      fingerprintMarker(fingerprint),
      `**Ship Safe — ${f.severity.toUpperCase()} finding**`,
      '',
      `**${f.title}**`,
      f.description || '',
      '',
      f.remediation ? `**Fix:** ${f.remediation}` : '',
      '',
      `_[${f.rule}] — detected by ship-safe ${source}_`,
    ].filter(l => l !== undefined).join('\n');

    try {
      execFileSync('gh', [
        'api',
        `repos/{owner}/{repo}/pulls/${prNumber}/comments`,
        '--method', 'POST',
        '--field', `body=${body}`,
        '--field', `commit_id=${sha}`,
        '--field', `path=${relFile}`,
        '--field', `line=${f.line}`,
        '--field', 'side=RIGHT',
      ], { cwd: rootPath, stdio: 'pipe', env: childToolEnv() });
      existingFingerprints.add(fingerprint);
    } catch { /* individual comment failure is non-fatal */ }
  }

  if (criticalOrHigh.length > 0) {
    console.log(chalk.gray(`  [PR #${prNumber}] Posted ${criticalOrHigh.length} inline comment(s)`));
  }
}

// =============================================================================
// CONFIG WATCH — scanConfigFiles
// =============================================================================

async function scanConfigFiles(files, rootPath) {
  // Dynamic import to avoid circular dependency
  const { AgentConfigScanner } = await import('../agents/agent-config-scanner.js');
  const { MCPSecurityAgent } = await import('../agents/mcp-security-agent.js');

  const timestamp = new Date().toLocaleTimeString();
  const scanner = new AgentConfigScanner();
  const mcpScanner = new MCPSecurityAgent();

  for (const filePath of files) {
    if (!fs.existsSync(filePath)) {
      console.log(chalk.gray(`  [${timestamp}] ${path.relative(rootPath, filePath)} — deleted`));
      continue;
    }

    const relPath = path.relative(rootPath, filePath).replace(/\\/g, '/');
    console.log(chalk.cyan(`  [${timestamp}] Changed: ${relPath}`));

    // Git blame (best-effort)
    try {
      const blame = git(['log', '-1', '--no-ext-diff', '--no-textconv', '--format=%an (%ar)', '--', filePath], { cwd: rootPath, timeout: 5000 }).trim();
      if (blame) console.log(chalk.gray(`    Last modified by: ${blame}`));
    } catch { /* not a git repo or git not available */ }

    // Run agent config scanner
    const context = { rootPath, files: [] };
    const [configFindings, mcpFindings] = await Promise.all([
      scanner.analyze(context),
      mcpScanner.analyze(context),
    ]);

    const findings = [...configFindings, ...mcpFindings].filter(f =>
      f.file && path.resolve(f.file) === path.resolve(filePath)
    );

    if (findings.length > 0) {
      for (const f of findings) {
        const sevColor = f.severity === 'critical' ? chalk.red.bold
          : f.severity === 'high' ? chalk.yellow
          : chalk.blue;
        console.log(`    ${sevColor(`[${f.severity.toUpperCase()}]`)} ${f.title || f.rule}`);
      }
    } else {
      console.log(chalk.green('    ✔ Clean'));
    }
    console.log();
  }
}
