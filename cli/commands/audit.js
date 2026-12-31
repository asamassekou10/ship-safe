/**
 * Audit Command — Full Security Audit
 * =====================================
 *
 * One command to run everything: secrets, agents, deps, score, and
 * generate a comprehensive report with a prioritized remediation plan.
 *
 * USAGE:
 *   npx ship-safe audit [path]                 Full audit with HTML report
 *   npx ship-safe audit . --json               JSON output
 *   npx ship-safe audit . --html report.html   Custom report path
 *   npx ship-safe audit . --no-deps            Skip dependency audit
 */

import fs from 'fs';
import path from 'path';
import { artifactUri } from '../utils/sarif.js';
import chalk from 'chalk';
import ora from 'ora';
import fg from '../utils/glob.js';
import { buildOrchestrator, buildOrchestratorAsync } from '../agents/index.js';
import { LegalRiskAgent } from '../agents/legal-risk-agent.js';
import { ScoringEngine } from '../agents/scoring-engine.js';
import { isSuppressible, normalizeFindingMetadata, projectFindings, resolveCodeScopes } from '../agents/base-agent.js';
import { PolicyEngine } from '../agents/policy-engine.js';
import { HTMLReporter } from '../agents/html-reporter.js';
import { SBOMGenerator } from '../agents/sbom-generator.js';
import { autoDetectProvider } from '../providers/llm-provider.js';
import { dependencyName, runDepsAudit } from './deps.js';
import { coverageOf, describeCoverage, gradeShown } from '../utils/coverage.js';
import { describeLeftOut, leftOut } from '../utils/left-out.js';
import {
  SECRET_PATTERNS,
  SECURITY_PATTERNS,
  SKIP_DIRS,
  SKIP_EXTENSIONS,
  SKIP_FILENAMES,
  MAX_FILE_SIZE,
  loadGitignorePatterns,
  isTestFile,
  isExampleFile
} from '../utils/patterns.js';
import { isHighEntropyMatch, getConfidence } from '../utils/entropy.js';
import { printBanner } from '../utils/output.js';
import { secretSeverity } from '../utils/content-scope.js';
import { CacheManager } from '../utils/cache-manager.js';
import { filterBaseline } from './baseline.js';
import { SecurityMemory } from '../utils/security-memory.js';
import { ScanPlaybook } from '../utils/scan-playbook.js';
import { generatePDF, generatePrintHTML, isChromeAvailable } from '../utils/pdf-generator.js';
import { SecretsVerifier } from '../utils/secrets-verifier.js';
import { applyInlineAnnotations } from './autofix.js';
import { hasEvidence, summarizeEvidence } from '../utils/evidence.js';
import { STDOUT_WRITE_TIMEOUT_MS, writeStdout } from '../utils/stdout.js';
import { decodeText, describeSkipReason, resetBoundaryState, skippedCoverage, summarizeSkipped } from '../utils/fs-boundary.js';
import { redactLocalPaths } from '../utils/path-redaction.js';
import { listPluginFiles } from '../utils/plugin-loader.js';

const PACKAGE_VERSION = JSON.parse(
  fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
).version;

// =============================================================================
// CONSTANTS
// =============================================================================

// Completion covers these selected local phases, not dependencies, live probes,
// or every file/check in the repository. Inapplicable agents are not failures.
export function summarizeScanCompletion(failedPhases, agentResults) {
  const failedAgents = agentResults.filter(result => result.success === false).length;
  return { scope: 'secrets_and_agents', complete: failedPhases.length === 0 && failedAgents === 0,
    failedPhases: [...failedPhases], failedAgents };
}

const ALL_PATTERNS = [...SECRET_PATTERNS, ...SECURITY_PATTERNS];

const SEV_ORDER = ['critical', 'high', 'medium', 'low'];

const CATEGORY_LABELS = {
  secrets: 'Secrets',
  injection: 'Code Vulnerabilities',
  deps: 'Dependencies',
  auth: 'Auth & Access Control',
  config: 'Configuration',
  'supply-chain': 'Supply Chain',
  api: 'API Security',
  llm: 'AI/LLM Security',
  legal: 'Legal Risk',
};

const EFFORT_MAP = {
  secrets: 'low',
  config: 'low',
  deps: 'medium',
  injection: 'medium',
  auth: 'medium',
  'supply-chain': 'medium',
  api: 'medium',
  llm: 'high',
  legal: 'low',
};

// =============================================================================
// MAIN COMMAND
// =============================================================================

export async function auditCommand(targetPath = '.', options = {}) {
  const absolutePath = path.resolve(targetPath);
  const machineOutput = options.json || options.sarif || options.csv || options.md;
  const failedPhases = [];

  if (!fs.existsSync(absolutePath)) {
    console.error(chalk.red(`  Path does not exist: ${absolutePath}`));
    process.exit(1);
  }
  if (!fs.statSync(absolutePath).isDirectory()) {
    console.error(chalk.red(`  ${absolutePath} is a file. Give the project folder. Nothing was checked.`));
    process.exit(1);
  }

  if (!machineOutput) {
    printBanner();
  }
  resetBoundaryState(absolutePath);

  // ── Cache Layer ──────────────────────────────────────────────────────────
  const useCache = options.cache !== false;
  const cache = new CacheManager(absolutePath);
  const cacheData = useCache ? cache.load() : null;
  let cacheDiff = null;
  let allFiles = [];

  // ── Phase 1: Secret Scan ──────────────────────────────────────────────────
  const secretSpinner = machineOutput ? null : ora({ text: chalk.white('[Phase 1/4] Scanning for secrets...'), color: 'cyan' }).start();
  let secretFindings = [];
  let filesScanned = 0;

  try {
    allFiles = await findFiles(absolutePath, { includeTests: options.includeTests });
    filesScanned = allFiles.length;

    // Determine which files need scanning (incremental if cache exists)
    let filesToScan = allFiles;
    let cachedSecretFindings = [];

    if (cacheData) {
      cacheDiff = cache.diff(allFiles);
      filesToScan = cacheDiff.changedFiles;
      // Reuse cached findings for unchanged files (secrets only)
      cachedSecretFindings = cacheDiff.cachedFindings.filter(
        f => f.category === 'secrets' || f.category === 'secret'
      );
    }

    for (const file of filesToScan) {
      const fileResults = scanFileForSecrets(file);
      for (const f of fileResults) {
        secretFindings.push({
          file,
          line: f.line,
          column: f.column,
          severity: f.severity,
          category: f.category || 'secrets',
          rule: f.patternName,
          title: f.patternName.replace(/_/g, ' '),
          description: f.description,
          matched: f.matched,
          confidence: f.confidence,
          fix: file.match(/\.env(\..*)?$/)
            ? `Ensure .env is in .gitignore and use a secrets manager for production`
            : `Move to environment variable or secrets manager`,
        });
      }
    }

    // The same rules as every other command: see secretSeverity().
    for (const f of secretFindings) {
      const before = f.severity;
      f.severity = secretSeverity(f.file, before, absolutePath);
      if (f.severity === 'low' || f.severity === 'medium') f.confidence = f.severity === before ? f.confidence : 'low';
      if (f.severity === 'low' && before !== 'low') f.fix = 'Git leaves this file out of the repository. Use a secrets manager for production deploys.';
    }

    // Merge with cached findings for unchanged files
    secretFindings = [...secretFindings, ...cachedSecretFindings];

    const cacheNote = cacheDiff && cacheDiff.changedFiles.length < allFiles.length
      ? ` (${cacheDiff.changedFiles.length} changed, ${cacheDiff.unchangedCount} cached)`
      : '';

    if (secretSpinner) secretSpinner.succeed(
      secretFindings.length === 0
        ? chalk.green(`[Phase 1/4] Secrets: none found${cacheNote}`)
        : chalk.red(`[Phase 1/4] Secrets: ${secretFindings.length} found${cacheNote}`)
    );
  } catch (err) {
    failedPhases.push('secrets');
    if (secretSpinner) secretSpinner.fail(chalk.red(`[Phase 1/4] Secret scan failed: ${err.message}`));
  }

  // ── Phase 2: Agent Scan ───────────────────────────────────────────────────
  // Plugins are code from the scanned folder. They load only when the person
  // running the scan asked for it; the folder cannot opt itself in.
  const orchestrator = await buildOrchestratorAsync(absolutePath, { quiet: true, allowPlugins: options.allowPlugins === true });
  if (options.allowPlugins !== true && !options._agenticInner) {
    const pluginCount = listPluginFiles(absolutePath).length;
    if (pluginCount > 0) {
      console.error(chalk.yellow(`  ${pluginCount} custom agent plugin(s) in .ship-safe/agents/ were not loaded. Plugins are code from the scanned folder; pass --allow-plugins if you wrote or reviewed them.`));
    }
  }

  // --hermes-only: filter to llm + supply-chain category agents only
  if (options.hermesOnly && orchestrator.agents) {
    const hermesCategories = new Set(['llm', 'supply-chain']);
    orchestrator.agents = orchestrator.agents.filter(a =>
      hermesCategories.has(a.category) || hermesCategories.has(a.constructor?.category)
    );
  }

  const registeredAgentCount = orchestrator.agents?.length || 15;
  const agentSpinner = machineOutput ? null : ora({ text: chalk.white(`[Phase 2/4] Running ${registeredAgentCount} security agents...`), color: 'cyan' }).start();
  let agentFindings = [];
  let recon = null;
  let agentResults = [];

  try {
    // Suppress individual agent spinners by using quiet mode
    // Pass changedFiles for incremental scanning if cache is valid
    const orchestratorOpts = { quiet: true };
    if (options.includeTests) orchestratorOpts.includeTests = true;
    if (options.deep) orchestratorOpts.deep = true;
    if (options.local) orchestratorOpts.local = true;
    if (options.model) orchestratorOpts.model = options.model;
    if (options.provider) orchestratorOpts.provider = options.provider;
    if (options.baseUrl) orchestratorOpts.baseUrl = options.baseUrl;
    if (options.budget) orchestratorOpts.budget = options.budget;
    if (options.verbose) orchestratorOpts.verbose = true;
    if (options.includeDocExamples) orchestratorOpts.includeDocExamples = true;
    if (cacheDiff && cacheDiff.changedFiles.length < allFiles.length) {
      orchestratorOpts.changedFiles = cacheDiff.changedFiles;
    }
    const results = await orchestrator.runAll(absolutePath, orchestratorOpts); // ship-safe-ignore — orchestrator result, not LLM output triggering actions
    recon = results.recon;
    agentFindings = results.findings;
    agentResults = results.agentResults;

    const totalAgentFindings = agentFindings.length;
    const agentCount = agentResults.filter(a => a.success).length;
    if (agentSpinner) agentSpinner.succeed(
      totalAgentFindings === 0
        ? chalk.green(`[Phase 2/4] ${agentCount} agents: nothing found`)
        : chalk.yellow(`[Phase 2/4] ${agentCount} agents: ${totalAgentFindings} finding(s)`)
    );
  } catch (err) {
    failedPhases.push('agents');
    if (agentSpinner) agentSpinner.fail(chalk.red(`[Phase 2/4] Agent scan failed: ${err.message}`));
  }

  // ── Phase 3: Dependency Audit ─────────────────────────────────────────────
  let depVulns = [];
  let depResult = null;
  if (options.deps !== false) {
    const depSpinner = machineOutput ? null : ora({ text: chalk.white('[Phase 3/4] Auditing dependencies...'), color: 'cyan' }).start();
    depResult = await runDepsAudit(absolutePath);
    depVulns = depResult.vulns;
    if (depSpinner) depSpinner.stopAndPersist({ symbol: ' ', text: `[Phase 3/4] Dependencies: ${depsStatus(depResult)}` });
  } else if (!machineOutput) {
    console.log(chalk.gray('  [Phase 3/4] Dependencies: skipped (--no-deps)'));
  }

  // ── Phase 3b: Legal Risk Scan (opt-in) ───────────────────────────────────
  let legalFindings = [];
  if (options.includeLegal) {
    const legalSpinner = machineOutput ? null : ora({ text: chalk.white('[Phase 3b] Legal risk scan…'), color: 'cyan' }).start();
    try {
      const legalAgent = new LegalRiskAgent();
      legalFindings = await legalAgent.analyze({ rootPath: absolutePath, files: allFiles });
      if (legalSpinner) legalSpinner.succeed(
        legalFindings.length === 0
          ? chalk.green('[Phase 3b] Legal: nothing found')
          : chalk.yellow(`[Phase 3b] Legal: ${legalFindings.length} finding(s)`)
      );
    } catch {
      if (legalSpinner) legalSpinner.succeed(chalk.gray('[Phase 3b] Legal: skipped'));
    }
  }

  // ── Phase 4: Merge, Score, and Build Plan ─────────────────────────────────
  const scoreSpinner = machineOutput ? null : ora({ text: chalk.white('[Phase 4/4] Computing security score...'), color: 'cyan' }).start();

  // Merge secret findings + agent findings + legal findings, deduplicate
  const allFindings = deduplicateFindings([...secretFindings, ...agentFindings, ...legalFindings]);

  // Apply policy
  const policy = PolicyEngine.load(absolutePath);
  let filteredFindings = policy.applyPolicy(allFindings);

  // Apply baseline filter (only show new findings)
  if (options.baseline) {
    const beforeCount = filteredFindings.length;
    filteredFindings = filterBaseline(filteredFindings, absolutePath);
    if (!machineOutput && beforeCount !== filteredFindings.length) {
      console.log(chalk.gray(`  Baseline: ${beforeCount - filteredFindings.length} known finding(s) filtered, ${filteredFindings.length} new`));
    }
  }

  // ── Security Memory Filter ──────────────────────────────────────────────
  // Auto-learn false positives from deep analysis results, then suppress
  // any finding that memory recognises from a previous scan.
  const secMemory = new SecurityMemory(absolutePath);
  if (options.deep) {
    // After deep analysis ran, learn any new false positives
    const newFPs = secMemory.learnFromAnalysis(filteredFindings);
    if (newFPs > 0 && !machineOutput) {
      console.log(chalk.gray(`  Memory: ${newFPs} new false positive(s) learned and will be suppressed in future scans`));
    }
  }
  const { kept: memFiltered, suppressedCount: memSuppressed } = secMemory.filter(filteredFindings);
  filteredFindings = resolveCodeScopes(memFiltered.map(normalizeFindingMetadata), absolutePath);
  if (memSuppressed > 0 && !machineOutput) {
    console.log(chalk.gray(`  Memory: ${memSuppressed} previously-confirmed false positive(s) suppressed`));
  }

  // Count suppressions (ship-safe-ignore comments)
  const suppressions = countSuppressions(allFiles);

  // Score
  const scoringEngine = new ScoringEngine();
  const scoreResult = scoringEngine.compute(filteredFindings, depVulns);
  // Round score to 1 decimal place to avoid floating-point noise (e.g., 63.300000000000004)
  scoreResult.score = Math.round(scoreResult.score * 10) / 10;
  scoringEngine.saveToHistory(absolutePath, scoreResult, suppressions);
  const left = leftOut(absolutePath, allFiles, { includeTests: options.includeTests });
  const coverage = coverageOf(absolutePath, allFiles, { includeTests: options.includeTests, deps: depResult, left });
  scoreResult.rated = gradeShown(coverage, scoreResult.score);
  options = { ...options, coverage, depResult, coverageNotes: [...describeCoverage(coverage), ...describeLeftOut(left)] };

  // ── Scan Playbook — update with latest recon + scored findings ──────────
  try {
    const playbook = new ScanPlaybook(absolutePath);
    const suppressedRules = new SecurityMemory(absolutePath).list().map(e => e.rule).filter(Boolean);
    playbook.update(recon, {
      score: scoreResult.score,
      grade: scoreResult.grade?.letter || scoreResult.grade,
      totalFindings: filteredFindings.length,
    }, filteredFindings, suppressedRules);
  } catch { /* non-fatal */ }

  const gradeColor = scoreResult.score >= 75 ? chalk.green.bold : scoreResult.score >= 60 ? chalk.yellow.bold : chalk.red.bold;
  if (scoreSpinner) scoreSpinner.succeed(
    chalk.white('[Phase 4/4] Score: ') + (scoreResult.rated ? gradeColor(`${scoreResult.score}/100 ${scoreResult.grade.letter}`) : chalk.yellow('not rated'))
  );

  // ── AI Classification (optional, with LLM cache) ───────────────────────
  if (options.ai !== false && !options.noAi) {
    const provider = autoDetectProvider(absolutePath, {
      provider:   options.provider,
      baseUrl:    options.baseUrl,
      model:      options.model,
      think:      options.think || false,
    });
    if (provider && filteredFindings.length > 0 && filteredFindings.length <= 50) {
      const aiSpinner = machineOutput ? null : ora({ text: `Classifying with ${provider.name}...`, color: 'cyan' }).start();
      try {
        // Check LLM cache for existing classifications
        const llmCache = cache.loadLLMClassifications();
        const uncachedFindings = [];
        let cachedCount = 0;

        for (const finding of filteredFindings) {
          const key = cache.getLLMCacheKey(finding);
          const cached = llmCache[key];
          if (cached) {
            finding.aiClassification = cached.classification;
            finding.aiReason = cached.reason;
            finding.aiFix = cached.fix;
            cachedCount++;
          } else {
            uncachedFindings.push(finding);
          }
        }

        // Only send uncached findings to LLM
        if (uncachedFindings.length > 0) {
          const classifications = await provider.classify(uncachedFindings);
          const newCacheEntries = {};
          for (const cl of classifications) {
            const finding = filteredFindings.find(f => `${f.file}:${f.line}` === cl.id);
            if (finding) {
              finding.aiClassification = cl.classification;
              finding.aiReason = cl.reason;
              finding.aiFix = cl.fix;
              const key = cache.getLLMCacheKey(finding);
              newCacheEntries[key] = {
                classification: cl.classification,
                reason: cl.reason,
                fix: cl.fix,
                cachedAt: new Date().toISOString(),
              };
            }
          }
          cache.saveLLMClassifications(newCacheEntries);
        }

        const cacheNote = cachedCount > 0 ? `, ${cachedCount} cached` : '';
        if (aiSpinner) aiSpinner.succeed(chalk.green(`AI classification complete (${provider.name}${cacheNote})`));
      } catch (err) {
        if (aiSpinner) aiSpinner.fail(chalk.yellow(`AI classification failed: ${err.message}`));
      }
    }
  }

  // ── Secrets Verification (optional, --verify flag) ─────────────────────
  if (options.verify) {
    const verifySpinner = machineOutput ? null : ora({ text: 'Verifying leaked secrets against provider APIs...', color: 'cyan' }).start();
    try {
      const verifier = new SecretsVerifier();
      const verifyResults = await verifier.verify(filteredFindings);
      const activeCount = verifyResults.filter(r => r.result.active === true).length;
      const inactiveCount = verifyResults.filter(r => r.result.active === false).length;
      if (verifySpinner) {
        verifySpinner.succeed(chalk.green(
          `Secrets verified: ${activeCount} active, ${inactiveCount} inactive, ${verifyResults.length - activeCount - inactiveCount} unknown`
        ));
      }
      // Show active secrets warning
      if (activeCount > 0 && !machineOutput) {
        console.log(chalk.red.bold('  ⚠ ACTIVE SECRETS DETECTED — rotate immediately:'));
        for (const r of verifyResults.filter(r => r.result.active === true)) {
          const rel = path.relative(absolutePath, r.finding.file).replace(/\\/g, '/');
          console.log(chalk.red(`    ${r.result.provider}: ${rel}:${r.finding.line} — ${r.result.info}`));
        }
      }
    } catch (err) {
      if (verifySpinner) verifySpinner.fail(chalk.yellow(`Secrets verification failed: ${err.message}`));
    }
  }

  // ── Save Cache ──────────────────────────────────────────────────────────
  if (useCache) {
    try {
      // Merge agent findings back for cache (secret + agent findings from changed files)
      // plus cached findings from unchanged files
      const cachedAgentFindings = cacheData && cacheDiff
        ? cacheDiff.cachedFindings.filter(f => f.category !== 'secrets' && f.category !== 'secret')
        : [];
      const allFindingsForCache = [...secretFindings, ...agentFindings, ...cachedAgentFindings];
      cache.save(allFiles, deduplicateFindings(allFindingsForCache), recon, scoreResult);
    } catch {
      // Silent — caching should never break a scan
    }
  }

  // ── Build Remediation Plan ────────────────────────────────────────────────
  const remediationPlan = buildRemediationPlan(filteredFindings, depVulns, absolutePath);

  // Skip all output and file generation for inner agentic re-scans
  if (options._agenticInner) {
    return { score: scoreResult.score, findings: filteredFindings,
      scanCompletion: summarizeScanCompletion(failedPhases, agentResults) };
  }

  // ── Output ────────────────────────────────────────────────────────────────
  console.log();

  // Machine output is shared: uploaded to code scanning, committed, pasted into
  // tickets. Environment findings describe the developer's own machine, so they
  // stay on the terminal and out of every serialized format.
  const emittedFindings = projectFindings(filteredFindings);

  // Reports that people read get no letter for code that was hardly looked at.
  const shownScore = scoreResult.rated ? scoreResult
    : { ...scoreResult, grade: { letter: '–', label: `Not rated. ${options.coverageNotes[0] ?? 'Too little of this code was checked.'}`, color: 'gray' } };

  if (options.csv) {
    outputCSV(emittedFindings, depVulns, scoreResult, absolutePath);
  } else if (options.md) {
    outputMarkdown(shownScore, emittedFindings, depVulns, remediationPlan, absolutePath);
  } else if (options.json) {
    await outputJSON(scoreResult, emittedFindings, depVulns, recon, agentResults, remediationPlan, suppressions, options.compare ? scoringEngine.loadHistory(absolutePath) : null, absolutePath, options);
  } else if (options.sarif) {
    await outputSARIF(emittedFindings, absolutePath);
  } else {
    printReport(scoreResult, filteredFindings, depVulns, recon, remediationPlan, absolutePath, filesScanned, options);
  }

  // ── HTML Report (always generate unless machine output) ───────────────────
  if (!options.json && !options.sarif && !options.csv && !options.md) {
    const htmlPath = typeof options.html === 'string' ? options.html : 'ship-safe-report.html';
    const reporter = new HTMLReporter();
    reporter.generateFullReport(shownScore, filteredFindings, depVulns, recon, remediationPlan, absolutePath, htmlPath);
    console.log();
    console.log(chalk.cyan(`  Full report: ${chalk.white.bold(htmlPath)}`));
    console.log(chalk.gray(`  Dashboard:   `) + chalk.cyan('https://shipsafe.sh/app'));

    // PDF export
    if (options.pdf) {
      const pdfPath = typeof options.pdf === 'string' ? options.pdf : 'ship-safe-report.pdf';
      const result = generatePDF(path.resolve(htmlPath), path.resolve(pdfPath));
      if (result) {
        console.log(chalk.cyan(`  PDF report:  ${chalk.white.bold(pdfPath)}`));
      } else {
        // Fallback: print-optimized HTML
        const fallbackPath = pdfPath.replace(/\.pdf$/, '.print.html');
        generatePrintHTML(path.resolve(htmlPath), path.resolve(fallbackPath));
        console.log(chalk.yellow(`  Chrome not found — saved print-optimized HTML: ${fallbackPath}`));
        console.log(chalk.gray('  Open in a browser and Print → Save as PDF'));
      }
    }
  }

  if (!machineOutput && !options.csv && !options.md) {
    // ── Policy Violations ──────────────────────────────────────────────────
    const violations = policy.evaluate(scoreResult, filteredFindings);
    if (violations.length > 0) {
      console.log();
      console.log(chalk.red.bold('  Policy Violations:'));
      for (const v of violations.slice(0, 5)) {
        console.log(chalk.red(`    ✗ ${v.message}`));
      }
    }

    // ── Trend ───────────────────────────────────────────────────────────────
    const trend = scoringEngine.getTrend(absolutePath, scoreResult.score);
    if (trend) {
      const arrow = trend.diff > 0 ? chalk.green('↑') : trend.diff < 0 ? chalk.red('↓') : chalk.gray('→');
      const roundedDiff = Math.round(trend.diff * 10) / 10;
      const diffLabel = roundedDiff === 0 ? chalk.gray('no change') : chalk.white(`${roundedDiff > 0 ? '+' : ''}${roundedDiff}`);
      console.log(chalk.gray(`  Trend: ${trend.previousScore} → ${trend.currentScore} ${arrow} (`) + diffLabel + chalk.gray(')'));
    }

    // ── Detailed Comparison ────────────────────────────────────────────────
    if (options.compare) {
      printComparison(scoringEngine, absolutePath, scoreResult);
    }

    // ── Upgrade prompt ────────────────────────────────────────────────────
    const criticalCount = filteredFindings.filter(f => f.severity === 'critical').length;
    const highCount     = filteredFindings.filter(f => f.severity === 'high').length;
    const fixable       = criticalCount + highCount;
    if (fixable > 0 && scoreResult.score < 80) {
      console.log();
      console.log(chalk.yellow('  ┌─────────────────────────────────────────────────────────┐'));
      console.log(chalk.yellow('  │') + chalk.white.bold(`  ${fixable} critical/high finding${fixable === 1 ? '' : 's'} — fix them automatically`) + chalk.yellow('        │'));
      console.log(chalk.yellow('  │') + chalk.cyan('  npx ship-safe agent .') + chalk.gray('  ·  ') + chalk.cyan('shipsafe.sh/pricing') + chalk.yellow('     │'));
      console.log(chalk.yellow('  └─────────────────────────────────────────────────────────┘'));
    }

    console.log();
    console.log(chalk.cyan('═'.repeat(60)));
    console.log();
  }

  // ── Agentic Loop (--agentic) ────────────────────────────────────────────
  // Scan → annotate fixes → re-scan cycle until score >= target or maxIter.
  // NOTE: process.exit() is deferred until after the loop so all iterations
  // can run. The inner re-scans use _agenticInner: true to skip process.exit.
  if (options.agentic && !options._agenticInner) {
    const maxIter = typeof options.agentic === 'number' ? options.agentic : 3;
    const targetScore = options.agenticTarget ?? 75;
    let iteration = 1;
    let currentScore = scoreResult.score;
    let currentFindings = filteredFindings;

    if (!machineOutput) {
      console.log();
      console.log(chalk.cyan.bold(`  Agentic mode: scan→fix→verify loop (max ${maxIter} iterations, target score: ${targetScore})`));
    }

    while (currentScore < targetScore && iteration <= maxIter) {
      if (!machineOutput) {
        console.log(chalk.cyan(`\n  ─── Agentic iteration ${iteration}/${maxIter} (current score: ${currentScore}) ───`));
      }

      const actionable = currentFindings.filter(f => f.fix && f.severity !== 'low');
      if (actionable.length === 0) {
        if (!machineOutput) console.log(chalk.gray('  No auto-fixable findings — stopping agentic loop.'));
        break;
      }

      // Delegate annotation to autofix module (handles comment style, idempotency, NEVER_EDIT list)
      const fixCount = applyInlineAnnotations(actionable);
      if (!machineOutput) {
        console.log(chalk.yellow(`  Annotated ${fixCount} finding(s). Re-scanning...`));
      }
      if (fixCount === 0) break;

      // Re-scan without recursing into the agentic loop or calling process.exit
      const innerResult = await runAuditInner(targetPath, {
        ...options,
        agentic: false,
        _agenticInner: true,
        json: false,
        sarif: false,
        csv: false,
        md: false,
        html: false,
        pdf: false,
        quiet: true,
      });

      const prevScore = currentScore;
      currentScore = innerResult?.score ?? currentScore;
      currentFindings = innerResult?.findings ?? currentFindings;

      if (!machineOutput) {
        const diff = currentScore - prevScore;
        const arrow = diff > 0 ? chalk.green(`↑ +${diff.toFixed(1)}`) : diff < 0 ? chalk.red(`↓ ${diff.toFixed(1)}`) : chalk.gray('→ 0');
        console.log(chalk.cyan(`  Re-scan score: ${currentScore} ${arrow}`));
      }

      iteration++;
    }

    if (!machineOutput) {
      if (currentScore >= targetScore) {
        console.log(chalk.green.bold(`\n  Agentic loop complete — target score ${targetScore} reached (${currentScore}).`));
      } else {
        console.log(chalk.yellow(`\n  Agentic loop stopped after ${iteration - 1} iteration(s). Final score: ${currentScore}`));
      }
    }
  }

  // ── Exit code logic ─────────────────────────────────────────────────────
  let threshold = 75;
  if (options.failBelow !== undefined) {
    if (options.failBelow === 'baseline') {
      // Read baseline score from .ship-safe/hermes-baseline.json
      const baselinePath = path.join(absolutePath, '.ship-safe', 'hermes-baseline.json');
      try {
        const baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf-8'));
        threshold = baseline.score || 0;
        if (!machineOutput) {
          console.log(chalk.gray(`  Baseline threshold: ${threshold}/100 (from ${baselinePath})`));
        }
      } catch {
        if (!machineOutput) {
          console.log(chalk.yellow(`  Warning: could not read baseline — using score 0 as threshold`));
        }
        threshold = 0;
      }
    } else {
      threshold = parseInt(options.failBelow, 10) || 75;
    }
  }

  process.exit(scoreResult.score >= threshold ? 0 : 1);
}

/**
 * Run a lightweight inner audit that returns { score, findings } without
 * calling process.exit(). Used exclusively by the --agentic loop.
 */
async function runAuditInner(targetPath, options) {
  try {
    return await auditCommand(targetPath, options);
  } catch {
    return null;
  }
}

// =============================================================================
// REMEDIATION PLAN BUILDER
// =============================================================================

function buildRemediationPlan(findings, depVulns, rootPath) {
  const plan = [];
  let priority = 1;

  // Exclude low-confidence findings (test files, docs, comments) from remediation plan
  const actionable = findings.filter(f => f.confidence !== 'low');

  // Priority order: secrets first, then by severity
  const secretFindings = actionable.filter(f => f.category === 'secrets' || f.category === 'secret');
  const otherFindings = actionable.filter(f => f.category !== 'secrets' && f.category !== 'secret');

  // Group and sort
  for (const sev of SEV_ORDER) {
    // Secrets at this severity — group .env findings by file
    const sevSecrets = secretFindings.filter(s => s.severity === sev);
    const envGroups = new Map();
    const nonEnvSecrets = [];

    for (const f of sevSecrets) {
      const relFile = path.relative(rootPath, f.file).replace(/\\/g, '/');
      if (f.file.match(/\.env(\..*)?$/)) {
        if (!envGroups.has(relFile)) envGroups.set(relFile, []);
        envGroups.get(relFile).push(f);
      } else {
        nonEnvSecrets.push(f);
      }
    }

    // One plan item per .env file
    for (const [relFile, envFindings] of envGroups) {
      const names = envFindings.map(f => f.title || f.rule).join(', ');
      plan.push({
        priority: priority++,
        severity: sev,
        category: 'secrets',
        categoryLabel: 'SECRETS',
        title: `${envFindings.length} secret${envFindings.length > 1 ? 's' : ''} in ${relFile} (${names})`,
        file: relFile,
        action: envFindings[0].fix || 'Ensure .env is in .gitignore and use a secrets manager for production',
        effort: 'low',
      });
    }

    // Individual items for non-.env secrets
    for (const f of nonEnvSecrets) {
      plan.push({
        priority: priority++,
        severity: sev,
        category: 'secrets',
        categoryLabel: 'SECRETS',
        title: f.title || f.rule,
        file: `${path.relative(rootPath, f.file).replace(/\\/g, '/')}:${f.line}`,
        action: f.aiFix || f.fix || f.description,
        effort: 'low',
      });
    }

    // Other findings at this severity
    for (const f of otherFindings.filter(s => s.severity === sev)) {
      plan.push({
        priority: priority++,
        severity: sev,
        category: f.category,
        categoryLabel: (CATEGORY_LABELS[f.category] || f.category).toUpperCase(),
        title: f.title || f.rule,
        file: `${path.relative(rootPath, f.file).replace(/\\/g, '/')}:${f.line}`,
        action: f.aiFix || f.fix || f.description,
        effort: EFFORT_MAP[f.category] || 'medium',
        note: ['critical', 'high'].includes(sev) ? f.severityNote : null,
        posture: f.posture || null,
      });
    }

    // Dep vulns at this severity
    for (const d of depVulns.filter(v => v.severity === sev || (sev === 'medium' && v.severity === 'moderate'))) {
      plan.push({
        priority: priority++,
        severity: sev,
        category: 'deps',
        categoryLabel: 'DEPENDENCIES',
        title: `Vulnerable: ${dependencyName(d)}`,
        file: 'package.json',
        action: d.description ? `${d.description.slice(0, 80)}` : 'Update to patched version',
        effort: 'medium',
      });
    }
  }

  return plan;
}

// =============================================================================
// CONSOLE OUTPUT
// =============================================================================

function printReport(scoreResult, findings, depVulns, recon, plan, rootPath, filesScanned, options = {}) {
  const GRADE_COLOR = { A: chalk.green.bold, B: chalk.cyan.bold, C: chalk.yellow.bold, D: chalk.red, F: chalk.red.bold };
  const SEV_ICON = { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵' };
  const SEV_LABEL = { critical: 'CRITICAL — fix immediately', high: 'HIGH — fix before deploy', medium: 'MEDIUM — fix soon', low: 'LOW — review when possible' };

  // ── Score ─────────────────────────────────────────────────────────────────
  const gradeColor = GRADE_COLOR[scoreResult.grade.letter] || chalk.white;
  const scoreColor = scoreResult.score >= 75 ? chalk.green.bold : scoreResult.score >= 60 ? chalk.yellow.bold : chalk.red.bold;

  console.log(chalk.cyan('  ' + '═'.repeat(56)));
  console.log(
    chalk.white.bold('  Security Score: ') +
    (scoreResult.rated === false
      ? chalk.yellow.bold('not rated') + chalk.gray(' — too little of this code was checked')
      : scoreColor(`${scoreResult.score}/100 `) + gradeColor(scoreResult.grade.letter) + chalk.gray(` — ${scoreResult.grade.label}`))
  );
  console.log(chalk.cyan('  ' + '═'.repeat(56)));
  console.log();

  for (const note of options.coverageNotes ?? []) console.log(chalk.yellow(`  ${note}`));
  if (options.coverageNotes?.length) console.log();

  // ── Skipped coverage ────────────────────────────────────────────────────
  const coverage = skippedCoverage(rootPath);
  const skippedLine = summarizeSkipped(coverage);
  if (skippedLine) {
    console.log(chalk.gray(`  ${skippedLine}`));
    for (const entry of coverage.entries.filter(e => e.reason === 'symlink-outside-root').slice(0, 5)) {
      console.log(chalk.yellow(`    ${entry.path} -> ${entry.link} (${describeSkipReason(entry.reason)})`));
    }
    console.log();
  }

  // ── Category Breakdown ────────────────────────────────────────────────────
  console.log(chalk.white.bold('  Category Breakdown'));
  console.log(chalk.gray('  ' + '─'.repeat(56)));

  for (const [key, cat] of Object.entries(scoreResult.categories)) {
    const count = Object.values(cat.counts).reduce((a, b) => a + b, 0);
    const isDeps = /depend/i.test(cat.label ?? '');
    // A row about code says nothing when hardly any code was read.
    const skipped = count === 0 && (isDeps ? !options.depResult?.checked.length : key !== 'secrets' && options.coverage?.rated === false);
    const icon = skipped ? chalk.gray('–') : count === 0 ? chalk.green('✔') : chalk.red('✘');
    const status = skipped ? chalk.gray('not checked') : count === 0 ? chalk.green('none found') : chalk.red(`${count} issue(s)`);
    const deduction = cat.deduction > 0 ? chalk.red(`-${Math.round(cat.deduction * 10) / 10} pts`) : chalk.gray('+0');
    console.log(`  ${icon}  ${chalk.white(cat.label.padEnd(22))} ${status.padEnd(25)} ${deduction}`);
  }

  // Deps row — only print if not already included in scoreResult.categories
  const hasDepsCategory = Object.values(scoreResult.categories).some(c => c.label?.toLowerCase().includes('depend'));
  if (!hasDepsCategory) {
    const depIcon = depVulns.length ? chalk.red('✘') : options.depResult?.checked.length ? chalk.green('✔') : chalk.gray('–');
    const depStatus = depsStatus(options.depResult);
    console.log(`  ${depIcon}  ${chalk.white('Dependencies'.padEnd(22))} ${depStatus}`);
  }

  console.log(chalk.gray(`\n  Files scanned: ${filesScanned} | Findings: ${findings.length} | CVEs: ${options.depResult?.checked.length || depVulns.length ? depVulns.length : 'not checked'}`));

  // ── Remediation Plan ──────────────────────────────────────────────────────
  if (plan.length > 0) {
    console.log();
    console.log(chalk.cyan('  ' + '═'.repeat(56)));
    console.log(chalk.cyan.bold('  Remediation Plan'));
    console.log(chalk.cyan('  ' + '═'.repeat(56)));

    let currentSev = null;
    let shown = 0;
    const maxItems = 30;

    for (const item of plan) {
      if (shown >= maxItems) {
        console.log(chalk.gray(`\n  ... and ${plan.length - maxItems} more items in the full report`));
        break;
      }

      if (item.severity !== currentSev) {
        currentSev = item.severity;
        console.log();
        console.log(chalk.white.bold(`  ${SEV_ICON[currentSev] || '⚪'} ${SEV_LABEL[currentSev] || currentSev.toUpperCase()}`));
        console.log(chalk.gray('  ' + '─'.repeat(56)));
      }

      // A `hygiene` tag marks a finding that the target's own security policy
      // does not treat as a vulnerability. Currently only Hermes findings
      // carry a posture; see docs/hermes-security-model.md. Marking the
      // weaker half is less noisy than decorating every line, and it stops a
      // policy-aware reader from dismissing the whole report when they hit an
      // item their maintainers would close as out of scope.
      const postureTag = item.posture === 'hygiene'
        ? chalk.gray.dim(' (hygiene)')
        : '';

      console.log(
        chalk.white(`  ${String(item.priority).padStart(2)}.`) +
        chalk.gray(` [${item.categoryLabel}] `) +
        chalk.white(item.title) +
        postureTag
      );
      console.log(
        chalk.gray(`      ${item.file}`) +
        chalk.gray(' → ') +
        chalk.green((item.action || '').slice(0, 70))
      );
      if (item.note) console.log(chalk.gray(`      ${item.note}`));
      shown++;
    }
  } else {
    console.log();
    console.log((options.coverage?.rated === false ? chalk.yellow : chalk.green)(`  No findings${options.coverageNotes?.length ? ' in what was checked' : ''}. That does not prove it is safe.`));
  }

  // ── Attack Surface ────────────────────────────────────────────────────────
  if (recon) {
    console.log();
    console.log(chalk.gray('  Attack Surface:'));
    if (recon.frameworks?.length) console.log(chalk.gray(`    Frameworks:  ${recon.frameworks.join(', ')}`));
    if (recon.databases?.length) console.log(chalk.gray(`    Databases:   ${recon.databases.join(', ')}`));
    if (recon.authPatterns?.length) console.log(chalk.gray(`    Auth:        ${recon.authPatterns.join(', ')}`));
    if (recon.apiRoutes?.length) console.log(chalk.gray(`    API Routes:  ${recon.apiRoutes.length} discovered`));
  }
}

// =============================================================================
// JSON OUTPUT
// =============================================================================

async function outputJSON(scoreResult, findings, depVulns, recon, agentResults, remediationPlan, suppressions, history, rootPath = process.cwd(), options = {}) {
  const output = {
    schemaVersion: 1,
    tool: {
      name: 'ship-safe',
      version: PACKAGE_VERSION,
    },
    generatedAt: new Date().toISOString(),
    scoreVersion: scoreResult.scoreVersion,
    score: scoreResult.score,
    postureScore: scoreResult.postureScore,
    // null when too little of the code was checked for a good grade.
    grade: scoreResult.rated === false ? null : scoreResult.grade.letter,
    gradeLabel: scoreResult.rated === false ? 'Not rated' : scoreResult.grade.label,
    ...(options.coverage ? { coverage: options.coverage } : {}),
    totalFindings: findings.length,
    postureFindings: scoreResult.postureFindings,
    excludedFromPosture: scoreResult.excludedFromPosture,
    excludedByCodeScope: scoreResult.excludedByCodeScope,
    aiAffectsScore: scoreResult.aiAffectsScore,
    totalDepVulns: depVulns.length,
    categories: Object.fromEntries(
      Object.entries(scoreResult.categories).map(([k, v]) => [k, {
        label: v.label,
        findingCount: Object.values(v.counts).reduce((a, b) => a + b, 0),
        deduction: v.deduction,
        counts: v.counts,
      }])
    ),
    findings: findings.map(f => ({
      file: options.absolutePaths || !path.isAbsolute(f.file)
        ? f.file
        : path.relative(rootPath, f.file).replace(/\\/g, '/'),
      line: f.line, severity: f.severity, category: f.category,
      rule: f.rule, title: f.title, description: f.description, fix: f.fix,
      ...(f.severityNote ? { severityNote: f.severityNote } : {}),
      ...(f.outsideInput ? { outsideInput: true } : {}),
      ...(f.signatureState ? { signatureState: f.signatureState } : {}),
      cwe: f.cwe, owasp: f.owasp, scope: f.scope,
      codeScope: f.codeScope, evidenceLevel: f.evidenceLevel,
      reachability: f.reachability, exposure: f.exposure,
      ...(f.posture ? { posture: f.posture } : {}),
      ...(f.hermesBoundary ? { hermesBoundary: f.hermesBoundary } : {}),
      ...(f.hermesCronLifecycle ? { hermesCronLifecycle: f.hermesCronLifecycle } : {}),
      ...(f.hermesCredentialFlow ? { hermesCredentialFlow: f.hermesCredentialFlow } : {}),
      // Only findings some pass actually investigated carry evidence; an empty
      // container on every finding would be noise in every report.
      ...(hasEvidence(f) ? { evidence: summarizeEvidence(f, rootPath) } : {}),
    })),
    depVulns: depVulns.map(d => ({
      severity: d.severity, package: dependencyName(d), description: d.description,
    })),
    remediationPlan,
    recon,
    agents: agentResults,
    // Paths the scan deliberately did not read, so a clean result is not
    // mistaken for full coverage.
    skippedCoverage: redactLocalPaths(skippedCoverage(rootPath), rootPath),
  };
  if (scoreResult.compliance) output.compliance = scoreResult.compliance;
  if (suppressions) output.suppressions = suppressions;
  if (history && history.length >= 2) {
    const prev = history[history.length - 2];
    output.comparison = {
      previousScore: prev.score,
      previousGrade: prev.grade,
      previousDate: prev.timestamp,
      diff: scoreResult.score - prev.score,
      categoryComparison: Object.fromEntries(
        Object.entries(scoreResult.categories).map(([k, v]) => {
          const prevCat = prev.categoryScores?.[k];
          return [k, {
            label: v.label,
            current: -v.deduction,
            previous: prevCat ? -prevCat.deduction : 0,
            delta: prevCat ? prevCat.deduction - v.deduction : 0,
          }];
        })
      ),
    };
  }
  await writeMachineOutput(`${JSON.stringify(output, null, 2)}\n`);
}

// =============================================================================
// SARIF OUTPUT
// =============================================================================

async function outputSARIF(findings, rootPath) {
  const rules = {};
  for (const f of findings) {
    if (!rules[f.rule]) {
      rules[f.rule] = {
        id: f.rule,
        name: f.title || f.rule,
        shortDescription: { text: f.title || f.rule },
        fullDescription: { text: f.description || '' },
        defaultConfiguration: {
          level: ['critical', 'high'].includes(f.severity) ? 'error' : 'warning',
        },
      };
    }
  }

  await writeMachineOutput(`${JSON.stringify({
    version: '2.1.0',
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    runs: [{
      tool: {
        driver: {
          name: 'ship-safe',
          version: '4.0.0',
          informationUri: 'https://github.com/asamassekou10/ship-safe',
          rules: Object.values(rules),
        }
      },
      results: findings.map(f => ({
        ruleId: f.rule,
        level: ['critical', 'high'].includes(f.severity) ? 'error' : 'warning',
        message: { text: `${f.title}: ${f.description}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: artifactUri(rootPath, f.file), uriBaseId: '%SRCROOT%' },
            region: { startLine: f.line, startColumn: f.column || 1 },
          }
        }],
        ...((f.hermesBoundary?.evidence?.slice(1) || f.hermesCronLifecycle?.evidence || f.hermesCredentialFlow?.evidence)?.length > 0 ? {
          relatedLocations: (f.hermesBoundary?.evidence?.slice(1) || f.hermesCronLifecycle?.evidence || f.hermesCredentialFlow.evidence).map((item, index) => ({
            id: index + 1,
            physicalLocation: {
              artifactLocation: { uri: artifactUri(rootPath, item.file), uriBaseId: '%SRCROOT%' },
              region: { startLine: Math.max(1, item.line || 1) },
            },
            message: { text: item.role },
          })),
        } : {}),
        ...((f.posture || f.hermesBoundary || f.hermesCronLifecycle || f.hermesCredentialFlow) ? {
          properties: {
            ...(f.posture ? { posture: f.posture } : {}),
            ...(f.hermesBoundary ? {
              hermesBackend: f.hermesBoundary.backend,
              hermesSurface: f.hermesBoundary.surface,
              caller: f.hermesBoundary.caller,
              transport: f.hermesBoundary.transport,
              authentication: f.hermesBoundary.authentication,
              bindScope: f.hermesBoundary.bindScope,
              handler: f.hermesBoundary.handler,
              reachableTool: f.hermesBoundary.tool,
              permission: f.hermesBoundary.permission,
              claimedBoundary: f.hermesBoundary.claimedBoundary,
              reachableOperation: f.hermesBoundary.reachableOperation,
              effect: f.hermesBoundary.effect,
              executesIn: f.hermesBoundary.executesIn,
              reachabilityBasis: f.hermesBoundary.reachabilityBasis,
            } : {}),
            ...(f.hermesCronLifecycle ? {
              hermesCronStage: f.hermesCronLifecycle.stage,
              retainedAuthority: f.hermesCronLifecycle.retainedAuthority,
              errorAndRetryImpact: f.hermesCronLifecycle.errorAndRetryImpact,
              reachabilityBasis: f.hermesCronLifecycle.reachabilityBasis,
            } : {}),
            ...(f.hermesCredentialFlow ? {
              credential: f.hermesCredentialFlow.credential,
              credentialScope: f.hermesCredentialFlow.scope,
              credentialRecipient: f.hermesCredentialFlow.recipient,
              reachableOperation: f.hermesCredentialFlow.reachableOperation,
              externalEffect: f.hermesCredentialFlow.externalEffect,
              reachabilityBasis: f.hermesCredentialFlow.reachabilityBasis,
            } : {}),
          },
        } : {}),
      })),
    }],
  }, null, 2)}\n`);
}

async function writeMachineOutput(value) {
  try {
    await writeStdout(value);
  } catch (error) {
    const message = error.code === 'SHIP_SAFE_STDOUT_TIMEOUT'
      ? `Timed out writing machine output to stdout after ${STDOUT_WRITE_TIMEOUT_MS}ms; the downstream consumer may not be reading.`
      : `Could not write machine output to stdout: ${error.message}`;
    console.error(`[ship-safe] ${message}`);
    process.exit(1);
  }
}

// =============================================================================
// FILE SCANNING (inline from scan.js to avoid circular deps)
// =============================================================================

// Walk up from `start` looking for `name`. Returns the absolute path or null.
// Bounded to 8 ancestors to avoid runaway loops on weird filesystems.
export function findUpwards(start, name) {
  let dir = path.resolve(start);
  for (let i = 0; i < 8; i++) {
    const candidate = path.join(dir, name);
    if (fs.existsSync(candidate)) return candidate;
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
  return null;
}

async function findFiles(rootPath, { includeTests = false } = {}) {
  const globIgnore = Array.from(SKIP_DIRS).map(dir => `**/${dir}/**`);

  // Respect .gitignore patterns
  const gitignoreGlobs = loadGitignorePatterns(rootPath);
  globIgnore.push(...gitignoreGlobs);

  // Load .ship-safeignore — walk up to the project root so subdirectory scans
  // still honor the repo-level ignore file.
  const ignorePath = findUpwards(rootPath, '.ship-safeignore');
  if (ignorePath) {
    try {
      const patterns = fs.readFileSync(ignorePath, 'utf-8')
        .split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
      for (const p of patterns) {
        if (p.endsWith('/')) { globIgnore.push(`**/${p}**`); }
        else { globIgnore.push(`**/${p}`); globIgnore.push(p); }
      }
    } catch { /* skip */ }
  }

  const files = await fg('**/*', {
    cwd: rootPath, absolute: true, onlyFiles: true, ignore: globIgnore, dot: true
  });

  return files.filter(file => {
    // Test and example code is illustrative by nature: it deliberately contains
    // credential-shaped strings and minimal apps that skip production controls.
    // `scan` has always excluded it; `audit` and `ci` did not, so the same repo
    // could pass one command and fail another.
    if (!includeTests && (isTestFile(file, rootPath) || isExampleFile(file, rootPath))) return false;
    const ext = path.extname(file).toLowerCase();
    if (SKIP_EXTENSIONS.has(ext)) return false;
    if (SKIP_FILENAMES.has(path.basename(file))) return false;
    if (path.basename(file).endsWith('.min.js') || path.basename(file).endsWith('.min.css')) return false;
    try { if (fs.statSync(file).size > MAX_FILE_SIZE) return false; } catch { return false; }
    return true;
  });
}

function scanFileForSecrets(filePath) {
  const findings = [];
  try {
    const content = decodeText(fs.readFileSync(filePath));
    const lines = content.split('\n');
    for (let lineNum = 0; lineNum < lines.length; lineNum++) {
      const line = lines[lineNum];
      // Suppression is decided per pattern so the floor can key off severity:
      // a critical secret is reported even on a suppressed line, because the
      // comment is writable by the same agent that wrote the leak.
      const lineMarked = /ship-safe-ignore/i.test(line);
      for (const pattern of SECRET_PATTERNS) {
        if (lineMarked && isSuppressible(pattern.severity)) continue;
        pattern.pattern.lastIndex = 0;
        let match;
        while ((match = pattern.pattern.exec(line)) !== null) {
          if (pattern.requiresEntropyCheck && !isHighEntropyMatch(match[0])) continue;
          findings.push({
            line: lineNum + 1, column: match.index + 1, matched: match[0],
            patternName: pattern.name, severity: pattern.severity,
            confidence: getConfidence(pattern, match[0]),
            description: pattern.description, category: pattern.category || 'secret'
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

/** One phrase for a dependency check, or for one that did not happen. */
function depsStatus(result) {
  if (result?.vulns.length) return chalk.red(`${result.vulns.length} CVE(s)`);
  if (result?.checked.length) return chalk.green(`none known in ${result.checked.join(', ')}`);
  return chalk.gray(result?.notChecked.length ? 'not checked' : result ? 'no manifest found' : 'not checked (--no-deps)');
}

function deduplicateFindings(findings) {
  const seen = new Set();
  return findings.filter(f => {
    const key = `${f.file}:${f.line}:${f.rule}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// =============================================================================
// SUPPRESSION COUNTING
// =============================================================================

function countSuppressions(files) {
  const suppressions = {};
  let total = 0;
  for (const file of files) {
    try {
      const content = fs.readFileSync(file, 'utf-8');
      const lines = content.split('\n');
      for (const line of lines) {
        if (/ship-safe-ignore/i.test(line)) {
          total++;
          // Try to extract rule name from comment: ship-safe-ignore RULE_NAME
          const match = line.match(/ship-safe-ignore\s+(\w+)/i);
          const rule = match ? match[1] : '_unspecified';
          suppressions[rule] = (suppressions[rule] || 0) + 1;
        }
      }
    } catch { /* skip */ }
  }
  return total > 0 ? { total, rules: suppressions } : null;
}

// =============================================================================
// CSV OUTPUT
// =============================================================================

function outputCSV(findings, depVulns, scoreResult, rootPath) {
  const escape = (s) => {
    if (!s) return '';
    const str = String(s).replace(/"/g, '""');
    return str.includes(',') || str.includes('"') || str.includes('\n') ? `"${str}"` : str;
  };

  console.log('severity,category,rule,file,line,title,description,fix');
  for (const f of findings) {
    const relFile = path.relative(rootPath, f.file).replace(/\\/g, '/');
    console.log([
      escape(f.severity), escape(f.category), escape(f.rule),
      escape(relFile), f.line || '', escape(f.title),
      escape(f.description), escape(f.fix),
    ].join(','));
  }
  for (const d of depVulns) {
    console.log([
      escape(d.severity), 'deps', escape(d.id || dependencyName(d)),
      'package.json', '', escape(`Vulnerable: ${dependencyName(d)}`),
      escape(d.description), escape('Update to patched version'),
    ].join(','));
  }
}

// =============================================================================
// MARKDOWN OUTPUT
// =============================================================================

function outputMarkdown(scoreResult, findings, depVulns, remediationPlan, rootPath) {
  const lines = [];
  lines.push('# Ship Safe Security Report');
  lines.push('');
  lines.push(`**Score: ${scoreResult.score}/100 (${scoreResult.grade.letter})** — ${scoreResult.grade.label}`);
  lines.push('');
  lines.push(`> Generated: ${new Date().toISOString()}`);
  lines.push('');

  // Category breakdown
  lines.push('## Category Breakdown');
  lines.push('');
  lines.push('| Category | Issues | Deduction |');
  lines.push('|----------|--------|-----------|');
  for (const [, cat] of Object.entries(scoreResult.categories)) {
    const count = Object.values(cat.counts).reduce((a, b) => a + b, 0);
    lines.push(`| ${cat.label} | ${count} | -${cat.deduction} |`);
  }
  lines.push('');

  // Findings by severity
  for (const sev of SEV_ORDER) {
    const sevFindings = findings.filter(f => f.severity === sev);
    if (sevFindings.length === 0) continue;

    lines.push(`## ${sev.charAt(0).toUpperCase() + sev.slice(1)} (${sevFindings.length})`);
    lines.push('');
    lines.push('| File | Rule | Description | Fix |');
    lines.push('|------|------|-------------|-----|');
    for (const f of sevFindings) {
      const relFile = path.relative(rootPath, f.file).replace(/\\/g, '/');
      lines.push(`| ${relFile}:${f.line} | ${f.rule} | ${(f.description || '').slice(0, 80)} | ${(f.fix || '').slice(0, 60)} |`);
    }
    lines.push('');
  }

  // Dep vulns
  if (depVulns.length > 0) {
    lines.push('## Dependency Vulnerabilities');
    lines.push('');
    lines.push('| Severity | Package | Description |');
    lines.push('|----------|---------|-------------|');
    for (const d of depVulns) {
      lines.push(`| ${d.severity} | ${dependencyName(d)} | ${(d.description || '').slice(0, 80)} |`);
    }
    lines.push('');
  }

  console.log(lines.join('\n'));
}

// =============================================================================
// COMPARISON OUTPUT
// =============================================================================

function printComparison(scoringEngine, rootPath, scoreResult) {
  const history = scoringEngine.loadHistory(rootPath);
  if (history.length < 2) {
    console.log(chalk.gray('\n  No previous scan to compare against.'));
    return;
  }

  const prev = history[history.length - 2];
  console.log();
  console.log(chalk.cyan.bold('  Detailed Comparison'));
  console.log(chalk.gray('  ' + '─'.repeat(56)));
  console.log(chalk.gray(`  Previous scan: ${new Date(prev.timestamp).toLocaleString()}`));
  console.log();
  console.log(chalk.white('  Category'.padEnd(26)) + chalk.white('Previous'.padEnd(12)) + chalk.white('Current'.padEnd(12)) + chalk.white('Delta'));
  console.log(chalk.gray('  ' + '─'.repeat(56)));

  for (const [key, cat] of Object.entries(scoreResult.categories)) {
    const prevCat = prev.categoryScores?.[key];
    const prevDed = prevCat ? prevCat.deduction : 0;
    const curDed = cat.deduction;
    const delta = prevDed - curDed;

    let deltaStr;
    if (delta > 0) deltaStr = chalk.green(`+${delta} improved`);
    else if (delta < 0) deltaStr = chalk.red(`${delta} regressed`);
    else deltaStr = chalk.gray('→ unchanged');

    console.log(
      `  ${chalk.white(cat.label.padEnd(24))}` +
      `${chalk.gray(String(-prevDed).padEnd(12))}` +
      `${chalk.gray(String(-curDed).padEnd(12))}` +
      deltaStr
    );
  }

  const overallDiff = scoreResult.score - prev.score;
  let overallDelta;
  if (overallDiff > 0) overallDelta = chalk.green(`+${overallDiff} improved`);
  else if (overallDiff < 0) overallDelta = chalk.red(`${overallDiff} regressed`);
  else overallDelta = chalk.gray('→ unchanged');

  console.log(chalk.gray('  ' + '─'.repeat(56)));
  console.log(
    `  ${chalk.white.bold('Overall'.padEnd(24))}` +
    `${chalk.gray(`${prev.score}/100 ${prev.grade}`.padEnd(12))}` +
    `${chalk.gray(`${scoreResult.score}/100 ${scoreResult.grade.letter}`.padEnd(12))}` +
    overallDelta
  );
}
