/**
 * CI Command — Optimized for CI/CD Pipelines
 * =============================================
 *
 * Single command for CI pipelines with:
 *   - Exit code 1 if any finding meets the failure severity (default: critical)
 *   - SARIF output for GitHub Code Scanning upload
 *   - JSON output for custom integrations
 *   - Compact summary for CI logs
 *   - --threshold for score-based gating, for pipelines that already use it
 *
 * USAGE:
 *   npx ship-safe ci .                         Default: fail on any critical
 *   npx ship-safe ci . --fail-on high          Fail on critical or high
 *   npx ship-safe ci . --fail-on none          Report only, never fail
 *   npx ship-safe ci . --threshold 60          Gate on score instead
 *   npx ship-safe ci . --sarif results.sarif   SARIF for GitHub Code Scanning
 *   npx ship-safe ci . --baseline              Only check new findings
 *
 * WHY SEVERITY AND NOT SCORE:
 *   The gate used to be `score < 75`. A composite score is a poor gate and
 *   every comparable tool avoids it — Snyk gates on --severity-threshold,
 *   Trivy on --severity, SonarQube rates on the worst finding rather than the
 *   volume of findings. Our own score could not tell 30 findings from 7,000
 *   (see the scoring engine), so a pipeline gating on it was gating on noise.
 *
 *   `--threshold` still works and still takes precedence when set explicitly,
 *   so pipelines that pinned a number keep their behaviour.
 */

import fs from 'fs';
import path from 'path';
import { artifactUri } from '../utils/sarif.js';
import { execFileSync } from 'child_process';
import { buildOrchestrator } from '../agents/index.js';
import { ScoringEngine } from '../agents/scoring-engine.js';
import { PolicyEngine } from '../agents/policy-engine.js';
import { dependencyName, runDepsAudit } from './deps.js';
import { filterBaseline } from './baseline.js';
import {
  SECRET_PATTERNS,
  SKIP_DIRS,
  SKIP_EXTENSIONS,
  SKIP_FILENAMES,
  MAX_FILE_SIZE,
  loadGitignorePatterns,
  loadShipSafeIgnorePatterns,
  distrustRules,
  isTestFile,
  isExampleFile
} from '../utils/patterns.js';
import { isSuppressible, normalizeFindingMetadata, postureFindings, projectFindings, resolveCodeScopes } from '../agents/base-agent.js';
import { isHighEntropyMatch, getConfidence } from '../utils/entropy.js';
import { postPRComments } from './watch.js';
import { compareFindingSets, snapshotFinding } from '../utils/finding-delta.js';
import fg from '../utils/glob.js';
import { STDOUT_WRITE_TIMEOUT_MS, writeStdout } from '../utils/stdout.js';
import { decodeText, printable, resetBoundaryState, skippedCoverage, summarizeSkipped, writeFileNoFollow } from '../utils/fs-boundary.js';
import { redactLocalPaths } from '../utils/path-redaction.js';
import { childToolEnv } from '../utils/safe-git.js';
import { redactMatched } from '../utils/finding-redaction.js';
import { secretSeverity } from '../utils/content-scope.js';
import { coverageOf, describeCoverage, gradeShown } from '../utils/coverage.js';
import { isMarked, marksIn, refusedMarks, trustOnlyMarks } from '../utils/inline-ignore.js';
import { pullRequestBase } from '../utils/pull-request-base.js';
import { describeLeftOut, distrustAdded, hidingSettings, leftOut } from '../utils/left-out.js';

const PACKAGE_VERSION = JSON.parse(
  fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8'),
).version;

// =============================================================================
// MAIN COMMAND
// =============================================================================

export async function ciCommand(targetPath = '.', options = {}) {
  const absolutePath = path.resolve(targetPath);
  // Score gating is now opt-in. `--threshold 0` remains a legitimate request
  // to report without gating, which is why this stays `??` and not `||`.
  const thresholdSet = options.threshold !== undefined && options.threshold !== null;
  const threshold = Number(options.threshold ?? 75);

  // Severity is the default gate. An explicit --threshold wins, so pipelines
  // that already pinned a score keep the behaviour they configured.
  const failOn = options.failOn ? String(options.failOn).trim().toLowerCase() : (thresholdSet ? null : 'critical');
  const failOnVerdict = options.failOnVerdict ? String(options.failOnVerdict).trim().toLowerCase() : null;
  // A gate that does not understand its setting must not pass.
  const wrong = failOn && !FAIL_ON.includes(failOn) ? ['--fail-on', options.failOn, FAIL_ON]
    : failOnVerdict && ![...VERDICT_ORDER, 'none'].includes(failOnVerdict) ? ['--fail-on-verdict', options.failOnVerdict, [...VERDICT_ORDER, 'none']]
      : thresholdSet && !(threshold >= 0 && threshold <= 100) ? ['--threshold', options.threshold, ['a number from 0 to 100']] : null;
  if (wrong) {
    console.error(`[ship-safe] ${wrong[0]} does not know "${String(wrong[1]).slice(0, 40)}". Use ${wrong[2].join(', ')}. Nothing was checked.`);
    process.exit(1);
  }
  options = { ...options, failOnVerdict };
  const sarifPath = options.sarif || null;

  if (!fs.existsSync(absolutePath)) {
    console.error(`[ship-safe] Path does not exist: ${absolutePath}`);
    process.exit(1);
  }
  if (!fs.statSync(absolutePath).isDirectory()) {
    console.error(`[ship-safe] ${absolutePath} is a file. Give the project folder. Nothing was checked.`);
    process.exit(1);
  }

  const startTime = Date.now();
  resetBoundaryState(absolutePath);

  // Read before the scan: it decides which ignore rules count.
  let baseReport = null;
  let addedRules = [];
  let rulesUnknown = false;
  distrustRules({});
  trustOnlyMarks(null);
  let baselineChanged = false;
  let baseSettings;
  let baseMissing = false;
  if (options.baseReport) {
    try {
      baseReport = JSON.parse(fs.readFileSync(path.resolve(options.baseReport), 'utf-8'));
      if (!Array.isArray(baseReport?.findingSnapshots || baseReport?.findings)) throw new Error('report has no findingSnapshots or findings array');
    } catch (error) {
      console.error(`[ship-safe] Could not load base report: ${error.message}`);
      process.exit(1);
    }
    baseSettings = baseReport.settings && typeof baseReport.settings === 'object' ? baseReport.settings : null;
    if (!baseSettings || !Array.isArray(baseSettings.inline)) rulesUnknown = true;
  } else {
    // A pull request without a base report. The change brings its own ignore
    // rules along, so they are compared with the ones on the base branch.
    const base = pullRequestBase(absolutePath);
    baseSettings = base?.settings ?? null;
    baseMissing = Boolean(base) && !baseSettings;
  }
  if (baseSettings) {
    addedRules = distrustAdded(absolutePath, baseSettings);
    if (Array.isArray(baseSettings.inline)) trustOnlyMarks(baseSettings.inline);
    // A baseline the change brings along is not one the project agreed to.
    baselineChanged = Boolean(options.baseline) && 'baseline' in baseSettings && hidingSettings(absolutePath).baseline !== baseSettings.baseline;
  }
  const settings = { ...hidingSettings(absolutePath), inline: [] };

  // ── Secret Scan ──────────────────────────────────────────────────────────
  // A pipeline cannot act on the runner's home directory, so environment
  // checks are off unless explicitly requested.
  const checkGlobalAgents = options.checkGlobalAgents === true;

  const allFiles = await findFiles(absolutePath, { includeTests: options.includeTests });
  const secretFindings = [];

  for (const file of allFiles) {
    try {
      const content = decodeText(fs.readFileSync(file));
      const lines = content.split('\n');
      settings.inline.push(...marksIn(content));
      for (let lineNum = 0; lineNum < lines.length; lineNum++) {
        const line = lines[lineNum];
        const marked = isMarked(line);
        for (const pattern of SECRET_PATTERNS) {
          if (marked && isSuppressible(pattern.severity)) continue;
          pattern.pattern.lastIndex = 0;
          let match;
          while ((match = pattern.pattern.exec(line)) !== null) {
            if (pattern.requiresEntropyCheck && !isHighEntropyMatch(match[0])) continue;
            secretFindings.push({
              file, line: lineNum + 1, column: match.index + 1,
              matched: match[0], severity: secretSeverity(file, pattern.severity, absolutePath),
              category: pattern.category || 'secrets',
              rule: pattern.name, title: pattern.name.replace(/_/g, ' '),
              description: pattern.description,
              confidence: getConfidence(pattern, match[0]),
              fix: 'Move to environment variable or secrets manager',
            });
          }
        }
      }
    } catch { /* skip */ }
  }

  // ── Agent Scan ───────────────────────────────────────────────────────────
  const orchestrator = buildOrchestrator();
  const results = await orchestrator.runAll(absolutePath, { quiet: true, includeTests: options.includeTests, includeDocExamples: options.includeDocExamples, checkGlobalAgents }); // ship-safe-ignore — orchestrator result, not LLM output triggering actions
  const agentFindings = results.findings;

  // ── Dependency Audit ─────────────────────────────────────────────────────
  const depResult = options.deps === false ? null : await runDepsAudit(absolutePath);
  const depVulns = depResult?.vulns ?? [];

  // ── Merge & Deduplicate ──────────────────────────────────────────────────
  const seen = new Set();
  let allFindings = [...secretFindings, ...agentFindings].filter(f => {
    const key = `${f.file}:${f.line}:${f.rule}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  // Apply policy
  const policy = PolicyEngine.load(absolutePath);
  if (addedRules.some((r) => r.file === '.ship-safe.policy.json')) {
    // Only what the base branch already had.
    policy.policy.ignoreRules = baseSettings.policyRules ?? [];
    policy.policy.customSeverityOverrides = baseSettings.policySeverities ?? {};
  }
  allFindings = policy.applyPolicy(allFindings);

  // Apply baseline filter
  let inBaseline = 0;
  let worse = 0;
  if (options.baseline && !baselineChanged) {
    const before = allFindings.length;
    allFindings = filterBaseline(allFindings, absolutePath);
    inBaseline = before - allFindings.length;
    worse = allFindings.filter((f) => f.worseThanAccepted).length;
  }
  allFindings = resolveCodeScopes(allFindings.map(normalizeFindingMetadata), absolutePath);

  // A base report turns a repository scan into a true PR comparison. Reports
  // carry hashed snapshots, so this does not require storing raw secret matches.
  let prDelta = null;
  if (options.baseReport) {
    try {
      prDelta = compareFindingSets(baseReport.findingSnapshots || baseReport.findings, allFindings, { headRoot: absolutePath });
    } catch (error) {
      console.error(`[ship-safe] Could not load base report: ${error.message}`);
      process.exit(1);
    }
  }

  // ── Score ────────────────────────────────────────────────────────────────
  const scoringEngine = new ScoringEngine();
  const scoreResult = scoringEngine.compute(allFindings, depVulns, {
    includeEnvironment: checkGlobalAgents,
    includeNonProduction: options.includeTests,
  });
  const posture = postureFindings(allFindings, { includeNonProduction: options.includeTests });
  const findingSnapshots = allFindings.map(finding => snapshotFinding(finding, absolutePath));
  const introducedFindings = prDelta
    ? prDelta.introduced.map(entry => entry.finding)
    : allFindings;
  const gateScoreResult = prDelta
    ? scoringEngine.compute(introducedFindings, [], { includeNonProduction: options.includeTests })
    : scoreResult;
  // Round like audit does; without this the JSON emitted 29.900000000000006.
  scoreResult.score = Math.round(scoreResult.score * 10) / 10;
  scoringEngine.saveToHistory(absolutePath, scoreResult);

  if (options.writeBaselineReport) {
    const baselineReportPath = path.resolve(options.writeBaselineReport);
    const baselineReport = {
      schemaVersion: 1,
      scoreVersion: scoreResult.scoreVersion,
      createdAt: new Date().toISOString(),
      settings,
      findingSnapshots,
      dependencies: depResult ? { checked: depResult.checked, vulns: depVulns.map(depIdentity) } : null,
    };
    fs.mkdirSync(path.dirname(baselineReportPath), { recursive: true });
    // Output paths often sit inside the scanned checkout; never write through
    // a symlink the checkout planted there.
    writeFileNoFollow(baselineReportPath, `${JSON.stringify(baselineReport, null, 2)}\n`);
  }

  const duration = ((Date.now() - startTime) / 1000).toFixed(1);

  // ── SARIF Output ─────────────────────────────────────────────────────────
  if (sarifPath) {
    // Environment findings describe the developer's machine. Publishing the
    // names of someone's globally configured agent servers into a repository's
    // security tab is not acceptable, so machine output carries project only —
    // unless --check-global-agents was passed, which is the caller declaring
    // the environment in scope. A flag that ran a check and then discarded its
    // result would be worse than no flag.
    const sarif = buildSARIF(checkGlobalAgents ? allFindings : projectFindings(allFindings), absolutePath);
    try {
      writeFileNoFollow(sarifPath, JSON.stringify(sarif, null, 2));
    } catch (error) {
      console.error(`[ship-safe] Could not write ${sarifPath}: ${error.message}`);
      process.exit(1);
    }
  }

  const left = leftOut(absolutePath, allFiles, { includeTests: options.includeTests });
  const coverage = coverageOf(absolutePath, allFiles, { includeTests: options.includeTests, deps: depResult, left });
  // Rules nobody could compare with the base branch may have hidden something.
  const unproven = baseMissing && (settings.ignore.length > 0 || settings.policyRules.length > 0 || Object.keys(settings.policySeverities).length > 0 || settings.inline.length > 0 || (options.baseline && inBaseline > 0));
  if (unproven) coverage.complete = false;
  // Known holes in packages count like any other finding. In a pull request
  // only the ones it adds do, and a baseline has no way to accept one.
  const baseDeps = baseReport?.dependencies ?? null;
  const depsCompared = !depVulns.length || (!options.baseline && (!baseReport || Boolean(baseDeps)));
  const knownDeps = new Set(baseDeps?.vulns ?? []);
  const newDeps = depsCompared ? depVulns.filter((v) => !knownDeps.has(depIdentity(v))) : [];
  const blockingDeps = failOn && !failOnVerdict ? newDeps.filter((v) => severitiesFor(failOn).includes(depSeverity(v))) : [];
  const reportOnly = (failOnVerdict ?? failOn) === 'none';
  const unchecked = !reportOnly && (coverage.nothing || (options.failOnUnchecked === true && !coverage.complete));
  const findingsPass = determinePass(gateScoreResult, introducedFindings, threshold, failOn, options.includeTests, options);
  const pass = findingsPass && !blockingDeps.length && !unchecked;
  const blocking = findingsPass ? [] : blockingFindings(introducedFindings, failOn, options.includeTests, options);
  const rated = gradeShown(coverage, scoreResult.score);
  // A PR delta names files relative to the project already.
  const shown = (f) => `${f.rule} at ${relativeTo(absolutePath, f.file)}:${f.line}`;

  // ── JSON Output ──────────────────────────────────────────────────────────
  if (options.json) {
    // A large report can be buffered by stdout. Wait for the write callback
    // before the command's forced exit, otherwise CI consumers may receive a
    // truncated JSON document.
    try {
      await writeStdout(`${JSON.stringify({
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
        grade: rated ? scoreResult.grade.letter : null,
        totalFindings: allFindings.length,
        postureFindings: scoreResult.postureFindings,
        excludedFromPosture: scoreResult.excludedFromPosture,
        excludedByCodeScope: scoreResult.excludedByCodeScope,
        aiAffectsScore: scoreResult.aiAffectsScore,
        findingSnapshots,
        // What the project hides on purpose, for a later --base-report run.
        settings,
        rulesNotUsed: addedRules,
        // True when a pull request's own ignore rules could not be told from the project's.
        rulesNotCompared: Boolean(unproven || rulesUnknown),
        leftOut: left,
        coverage,
        prDelta,
        prRiskScore: prDelta ? gateScoreResult.postureScore : null,
        prRiskGrade: prDelta ? gateScoreResult.grade.letter : null,
        totalDepVulns: depVulns.length,
        blockingDependencies: blockingDeps.map((v) => ({ package: dependencyName(v), severity: depSeverity(v), title: v.title, cve: v.cve, fix: v.fix })),
        critical: allFindings.filter(f => f.severity === 'critical').length,
        high: allFindings.filter(f => f.severity === 'high').length,
        medium: allFindings.filter(f => f.severity === 'medium').length,
        low: allFindings.filter(f => f.severity === 'low').length,
        postureCritical: posture.filter(f => f.severity === 'critical').length,
        postureHigh: posture.filter(f => f.severity === 'high').length,
        postureMedium: posture.filter(f => f.severity === 'medium').length,
        postureLow: posture.filter(f => f.severity === 'low').length,
        // What the investigation layer concluded, so a pipeline can act on
        // evidence rather than on a severity label alone.
        verdicts: countVerdicts(allFindings),
        findings: portableFindings(projectFindings(allFindings), absolutePath, options),
        // Paths the scan deliberately did not read (symlinks out of the root,
        // special files, oversized files), so a clean result is not mistaken
        // for full coverage.
        skippedCoverage: redactLocalPaths(skippedCoverage(absolutePath), absolutePath),
        threshold,
        pass,
        duration: `${duration}s`,
        })}\n`);
    } catch (error) {
      const message = error.code === 'SHIP_SAFE_STDOUT_TIMEOUT'
        ? `Timed out writing JSON output to stdout after ${STDOUT_WRITE_TIMEOUT_MS}ms; the downstream consumer may not be reading.`
        : `Could not write JSON output to stdout: ${error.message}`;
      console.error(`[ship-safe] ${message}`);
      // The report cannot be delivered once stdout is stalled or broken. Exit
      // immediately so a blocked stream cannot keep the CI process alive.
      process.exit(1);
    }
  } else {
    // ── Compact CI Summary ───────────────────────────────────────────────
    const critical = posture.filter(f => f.severity === 'critical').length;
    const high = posture.filter(f => f.severity === 'high').length;
    const medium = posture.filter(f => f.severity === 'medium').length;

    const deltaSummary = prDelta
      ? ` | PR delta: +${prDelta.counts.introduced} -${prDelta.counts.resolved} ?${prDelta.counts.uncertain}`
      : '';
    console.log(`[ship-safe] Posture: ${rated ? `${scoreResult.score}/100 (${scoreResult.grade.letter})` : 'not rated'} | Findings: ${posture.length} (${critical}C ${high}H ${medium}M) | Observed: ${allFindings.length}${deltaSummary} | CVEs: ${!depResult || (depResult.notChecked.length && !depResult.checked.length) ? 'not checked' : depVulns.length} | ${duration}s`);

    // Everything that fails the check, or the criticals when nothing does.
    const listed = blocking.length ? blocking
      : postureFindings(introducedFindings, { includeNonProduction: options.includeTests }).filter(f => f.severity === 'critical');
    if (listed.length > 0) {
      const kind = listed.every(f => f.severity === 'critical') ? 'critical findings' : 'findings';
      console.log(`[ship-safe] ${prDelta ? `Introduced ${kind}` : `${kind[0].toUpperCase()}${kind.slice(1)}`}:`);
      for (const f of listed.slice(0, MAX_LISTED)) console.log(`  - ${kind === 'findings' ? `[${f.severity}] ` : ''}${shown(f)}${f.title && f.title !== f.rule ? ` (${printable(f.title, 90)})` : ''}`);
      if (listed.length > MAX_LISTED) console.log(`  and ${listed.length - MAX_LISTED} more. Use --json for all of them.`);
    }

    if (blockingDeps.length) {
      console.log(`[ship-safe] ${baseReport ? 'Introduced vulnerable' : 'Vulnerable'} packages:`);
      for (const v of blockingDeps.slice(0, MAX_LISTED)) console.log(`  - [${depSeverity(v)}] ${printable(`${dependencyName(v)} ${v.range ?? ''}: ${v.title ?? ''}`, 160)}${v.fix ? ` (fix: ${printable(v.fix, 80)})` : ''}`);
      if (blockingDeps.length > MAX_LISTED) console.log(`  and ${blockingDeps.length - MAX_LISTED} more. Run \`ship-safe deps\` for all of them.`);
    }
    if (!depsCompared) console.log(`[ship-safe] Not counted: ${depVulns.length} vulnerable package(s). ${options.baseline ? 'A baseline does not cover packages' : 'The base report has no packages to compare with, so make it without --no-deps'}.`);
    const passed = failOn && !failOnVerdict ? postureFindings(introducedFindings, { includeNonProduction: options.includeTests }).filter((f) => f.severity === 'high' && !blocking.includes(f)) : [];
    const reached = passed.filter((f) => f.outsideInput).length;
    if (passed.length) console.log(`[ship-safe] ${passed.length} ${prDelta ? 'introduced ' : ''}high finding(s) do not fail this check${reached ? `, and outside input reaches ${reached} of them` : ''}. See them with \`ship-safe audit\`, or use --fail-on high.`);
    if (refusedMarks()) console.log(`[ship-safe] This change adds or edits ${refusedMarks()} line(s) with a ship-safe-ignore comment. Not used here: only comments on the base branch count.`);
    if (baselineChanged) console.log('[ship-safe] This change adds or edits the baseline file. Not used here, so every finding counts.');

    for (const { file, added } of addedRules) {
      console.log(`[ship-safe] This change adds ${added.length === 1 ? 'a rule' : `${added.length} rules`} to ${file} (${added.slice(0, 3).map((l) => printable(l, 60)).join(', ')}${added.length > 3 ? ', ...' : ''}). Not used here: only rules on the base branch count.`);
    }
    if (rulesUnknown) console.log('[ship-safe] The base report does not say which ignore rules and comments the base branch has, so one that this change adds can hide findings. Make a new base report with this version.');
    if (unproven) console.log('[ship-safe] This is a pull request, and the base branch is not in this checkout. The ignore rules and comments used here can be ones this change adds, and those can hide findings. Check out with `fetch-depth: 2`, or use --base-report.');
    if (worse) console.log(`[ship-safe] Counted again: ${worse} finding(s) you accepted in the baseline are more serious now`);
    if (inBaseline > 0) console.log(`[ship-safe] Not counted: ${inBaseline} finding(s) in the baseline`);
    if (prDelta?.counts.uncertain > 0) console.log(`[ship-safe] Not counted: ${prDelta.counts.uncertain} finding(s) that could not be matched to the base branch`);
    for (const line of [...describeCoverage(coverage), ...describeLeftOut(left)]) console.log(`[ship-safe] ${line}`);

    const skippedLine = summarizeSkipped(skippedCoverage(absolutePath));
    if (skippedLine) console.log(`[ship-safe] ${skippedLine}`);

    if (sarifPath) {
      console.log(`[ship-safe] SARIF: ${sarifPath}`);
    }
  }

  // ── GitHub PR Comment ──────────────────────────────────────────────────
  if (options.githubPr) {
    try {
      postPRComment(scoreResult, allFindings, depVulns, absolutePath, duration, options.includeTests, prDelta, gateScoreResult, { rated, notes: [...describeCoverage(coverage), ...describeLeftOut(left)] });
    } catch (err) {
      console.log(`[ship-safe] Warning: Could not post PR comment: ${err.message}`);
    }
  }

  // Inline comments are opt-in because they require pull request write
  // permission and should never be enabled accidentally on untrusted events.
  if (options.githubInline) {
    try {
      const inlineFindings = prDelta ? introducedFindings : projectFindings(allFindings);
      await postPRComments(projectFindings(inlineFindings), absolutePath, 'ci');
    } catch (err) {
      console.log(`[ship-safe] Warning: Could not post inline PR comments: ${err.message}`);
    }
  }

  // ── Exit Code ────────────────────────────────────────────────────────────
  if (!pass) {
    if (!options.json) {
      if (blockingDeps.length) console.log(`[ship-safe] FAIL: ${blockingDeps.length} vulnerable package(s) at ${failOn} severity or above`);
      if (unchecked) console.log(`[ship-safe] FAIL: ${coverage.nothing ? 'nothing was checked' : 'some of the project was not checked (--fail-on-unchecked)'}`);
      if (findingsPass) { /* named above */ } else if (options.failOnVerdict && options.failOnVerdict !== 'none') {
        const n = blocking.length;
        console.log(`[ship-safe] FAIL: ${n} finding(s) at verdict ${options.failOnVerdict} or stronger`);
      } else if (failOn) {
        const n = blocking.length;
        const label = prDelta ? 'introduced finding(s)' : 'finding(s)';
        console.log(`[ship-safe] FAIL: ${n} ${label} at ${failOn} severity or above`);
      } else {
        const label = prDelta ? 'PR risk score' : 'Score';
        console.log(`[ship-safe] FAIL: ${label} ${gateScoreResult.score} < threshold ${threshold}`);
      }
      if (!findingsPass) console.log('[ship-safe] For the reason and the fix of each finding: npx ship-safe audit .\n[ship-safe] If you read one and it is wrong, accept it with `npx ship-safe baseline .`, commit .ship-safe/baseline.json and run ci with --baseline.');
    }
    process.exit(1);
  } else {
    if (!options.json) {
      console.log(`[ship-safe] ${coverage.complete ? 'PASS' : coverage.rated ? 'PASS for what was checked. The lines above name the rest.' : 'PASS for what was checked, which is less than half of this code. It says little about the rest.'}`);
    }
    process.exit(0);
  }
}

// =============================================================================
// HELPERS
// =============================================================================

/**
 * Verdicts, from strongest evidence to weakest. A gate set at one level blocks
 * on it and everything above it.
 */
const VERDICT_ORDER = ['confirmed', 'likely'];

/** What --fail-on takes. */
const FAIL_ON = ['critical', 'high', 'medium', 'low', 'none'];
const MAX_LISTED = 50;

const severitiesFor = (failOn) => (failOn === 'none' ? [] : FAIL_ON.slice(0, FAIL_ON.indexOf(failOn) + 1));

/** npm says "moderate". A severity nobody gave counts as high, never as nothing. */
const depSeverity = (v) => ({ moderate: 'medium', info: 'low' }[v.severity] ?? (FAIL_ON.includes(v.severity) ? v.severity : 'high'));
const depIdentity = (v) => `${dependencyName(v)}|${v.cve ?? v.url ?? v.title}|${depSeverity(v)}`;

/** A path below the root, also when it is written that way already. */
const relativeTo = (rootPath, file) => (path.isAbsolute(file) ? path.relative(rootPath, file) : file).replace(/\\/g, '/');

/** The findings that fail the check, or none when a score decides. */
function blockingFindings(findings, failOn, includeNonProduction, options) {
  let gateFindings = postureFindings(findings, { includeNonProduction });

  // A finding the investigation layer argued away, with a citation, is not a
  // reason to stop a build -- but only when asked. Refutation is a judgement,
  // and a wrong one silently lets a real issue through, so it never changes
  // what blocks a pipeline unless the pipeline opts in.
  if (options.ignoreRefuted) {
    gateFindings = gateFindings.filter(f => f.evidence?.verdict !== 'refuted');
  }

  // Gating on evidence rather than severity: block what was actually
  // established, whatever its severity label says.
  if (options.failOnVerdict) {
    const verdicts = VERDICT_ORDER.slice(0, VERDICT_ORDER.indexOf(options.failOnVerdict) + 1);
    return gateFindings.filter(f => verdicts.includes(f.evidence?.verdict));
  }
  const severities = severitiesFor(failOn);
  return failOn && failOn !== 'none' ? gateFindings.filter(f => severities.includes(f.severity)) : [];
}

export function determinePass(scoreResult, findings, threshold, failOn, includeNonProduction = false, options = {}) {
  const verdict = options.failOnVerdict;
  if (verdict ? verdict === 'none' : failOn === 'none') return true;
  // A setting nobody knows fails the check. It must never pass one.
  if (verdict ? !VERDICT_ORDER.includes(verdict) : failOn && !FAIL_ON.includes(failOn)) return false;
  if (verdict || failOn) return blockingFindings(findings, failOn, includeNonProduction, options).length === 0;
  return scoreResult.score >= threshold;
}

function countVerdicts(findings) {
  const counts = { confirmed: 0, likely: 0, unknown: 0, refuted: 0 };
  for (const finding of findings) {
    const verdict = finding.evidence?.verdict || 'unknown';
    if (verdict in counts) counts[verdict] += 1;
  }
  return counts;
}

function portableFindings(findings, rootPath, options = {}) {
  return findings.map(finding => ({
    ...finding,
    // CI JSON is captured in logs and artifacts. A secret finding's matched
    // text is the credential itself, so it leaves masked.
    ...(finding.matched ? { matched: redactMatched(finding) } : {}),
    file: options.absolutePaths || !path.isAbsolute(finding.file)
      ? finding.file
      : path.relative(rootPath, finding.file).replace(/\\/g, '/'),
  }));
}

function buildSARIF(findings, rootPath) {
  const rules = {};
  for (const f of findings) {
    if (!rules[f.rule]) {
      rules[f.rule] = {
        id: f.rule, name: f.title || f.rule,
        shortDescription: { text: f.title || f.rule },
        fullDescription: { text: f.description || '' },
        defaultConfiguration: {
          level: ['critical', 'high'].includes(f.severity) ? 'error' : 'warning',
        },
      };
    }
  }

  return {
    version: '2.1.0',
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    runs: [{
      tool: {
        driver: {
          name: 'ship-safe', version: PACKAGE_VERSION,
          informationUri: 'https://github.com/asamassekou10/ship-safe',
          rules: Object.values(rules),
        },
      },
      results: findings.map(f => ({
        ruleId: f.rule,
        level: ['critical', 'high'].includes(f.severity) ? 'error' : 'warning',
        message: { text: `${f.title}: ${f.description}` },
        locations: [{
          physicalLocation: {
            artifactLocation: {
              uri: artifactUri(rootPath, f.file),
              uriBaseId: '%SRCROOT%',
            },
            region: { startLine: Math.max(1, f.line || 1), startColumn: f.column || 1 },
          },
        }],
        ...((f.hermesBoundary?.evidence?.slice(1) || f.hermesCronLifecycle?.evidence || f.hermesCredentialFlow?.evidence)?.length > 0 ? {
          relatedLocations: (f.hermesBoundary?.evidence?.slice(1) || f.hermesCronLifecycle?.evidence || f.hermesCredentialFlow.evidence).map((item, index) => ({
            id: index + 1,
            physicalLocation: {
              artifactLocation: {
                uri: artifactUri(rootPath, item.file),
                uriBaseId: '%SRCROOT%',
              },
              region: { startLine: Math.max(1, item.line || 1) },
            },
            message: { text: item.role },
          })),
        } : {}),
        // Carried into SARIF so a policy-aware consumer can filter on it. Only
        // findings whose target publishes a trust model have one today, so the
        // key is omitted rather than defaulted when absent.
        // The verdict travels into code scanning, where a severity label is
        // otherwise the only thing distinguishing a traced finding from an
        // unexamined one.
        ...((f.posture || f.evidence?.verdict || f.hermesBoundary || f.hermesCronLifecycle || f.hermesCredentialFlow) ? {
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
            ...(f.evidence?.verdict ? {
              verdict: f.evidence.verdict,
              ...(f.evidence.decidedBy ? { decidedBy: f.evidence.decidedBy.join(', ') } : {}),
            } : {}),
          },
        } : {}),
      })),
    }],
  };
}

/**
 * Post a summary comment on the current GitHub PR using the `gh` CLI.
 * Requires: `gh` installed and authenticated, running in a PR context.
 */
function postPRComment(scoreResult, findings, depVulns, rootPath, duration, includeNonProduction = false, prDelta = null, gateScoreResult = scoreResult, { rated = true, notes = [] } = {}) {
  // Detect PR number from environment (GitHub Actions sets GITHUB_REF)
  let prNumber = process.env.GITHUB_PR_NUMBER || '';

  if (!prNumber) {
    // Try to detect from GITHUB_REF (refs/pull/123/merge)
    const ref = process.env.GITHUB_REF || '';
    const match = ref.match(/refs\/pull\/(\d+)\//);
    if (match) prNumber = match[1];
  }

  if (!prNumber) {
    // Try gh pr view to get current PR
    try {
      const prJson = execFileSync('gh', ['pr', 'view', '--json', 'number'], { // ship-safe-ignore — execFileSync, not MCP
        cwd: rootPath, stdio: ['pipe', 'pipe', 'pipe'], env: childToolEnv(), // ship-safe-ignore
      }).toString();
      const parsed = JSON.parse(prJson);
      prNumber = String(parsed.number);
    } catch {
      console.log('[ship-safe] No PR detected — skipping PR comment');
      return;
    }
  }

  const posture = postureFindings(findings, { includeNonProduction });
  const critical = posture.filter(f => f.severity === 'critical').length;
  const high = posture.filter(f => f.severity === 'high').length;
  const medium = posture.filter(f => f.severity === 'medium').length;
  const low = posture.filter(f => f.severity === 'low').length;

  const gradeEmoji = { A: '🟢', B: '🔵', C: '🟡', D: '🟠', F: '🔴' };
  const emoji = (rated && gradeEmoji[scoreResult.grade.letter]) || '⚪';

  // Build markdown body
  let body = `## ${emoji} Ship Safe Security Report\n\n`;
  body += `| Metric | Value |\n|--------|-------|\n`;
  body += `| **Score** | ${rated ? `${scoreResult.score}/100 (${scoreResult.grade.letter})` : 'not rated, too little of the code was checked'} |\n`;
  body += `| **Posture findings** | ${scoreResult.postureFindings} |\n`;
  if (scoreResult.excludedFromPosture > 0) {
    body += `| **Non-production evidence** | ${scoreResult.excludedFromPosture} excluded from posture score |\n`;
  }
  body += `| **Posture severity** | ${critical}C ${high}H ${medium}M ${low}L |\n`;
  body += `| **Observed findings** | ${findings.length} total |\n`;
  body += `| **Dep CVEs** | ${depVulns.length} |\n`;
  body += `| **Duration** | ${duration}s |\n\n`;

  if (prDelta) {
    body += `### Pull request risk\n\n`;
    body += `| Introduced | Resolved | Unchanged | Uncertain | Risk score |\n`;
    body += `|------------|----------|-----------|-----------|------------|\n`;
    body += `| ${prDelta.counts.introduced} | ${prDelta.counts.resolved} | ${prDelta.counts.unchanged} | ${prDelta.counts.uncertain} | ${gateScoreResult.score}/100 (${gateScoreResult.grade.letter}) |\n\n`;
    if (prDelta.counts.uncertain > 0) {
      body += `> Ambiguous matches are reported as uncertain and do not block this pull request.\n\n`;
    }
  }

  const detailedFindings = prDelta
    ? prDelta.introduced.map(entry => entry.finding)
    : posture;
  const detailedCritical = detailedFindings.filter(f => f.severity === 'critical').length;
  const detailedHigh = detailedFindings.filter(f => f.severity === 'high').length;

  if (detailedCritical > 0 || detailedHigh > 0) {
    body += `### Critical & High Findings\n\n`;
    body += `| Severity | File | Issue |\n|----------|------|-------|\n`;
    for (const f of detailedFindings.filter(f => f.severity === 'critical' || f.severity === 'high').slice(0, 20)) {
      const rel = relativeTo(rootPath, f.file);
      body += `| ${f.severity.toUpperCase()} | \`${rel}:${f.line}\` | ${(f.title || f.rule).slice(0, 60)} |\n`;
    }
    body += '\n';
  }

  if (findings.length === 0 && depVulns.length === 0) {
    body += notes.length ? '> No findings in what was checked.\n\n' : '> No findings. That does not prove the code is safe.\n\n';
  }
  if (notes.length) body += `${notes.map((n) => `- ${n}`).join('\n')}\n\n`;

  body += `\n---\n<sub>Generated by <a href="https://shipsafe.sh">Ship Safe</a> · <a href="https://shipsafe.sh/app">View full report in dashboard</a></sub>`;

  // Post comment via gh CLI
  execFileSync('gh', ['pr', 'comment', prNumber, '--body', body], { // ship-safe-ignore — execFileSync, not MCP
    cwd: rootPath,
    env: childToolEnv(),
    stdio: ['pipe', 'pipe', 'pipe'], // ship-safe-ignore
  });

  console.log(`[ship-safe] PR comment posted on #${prNumber}`);
}

async function findFiles(rootPath, { includeTests = false } = {}) {
  const globIgnore = Array.from(SKIP_DIRS).map(dir => `**/${dir}/**`);
  const gitignoreGlobs = loadGitignorePatterns(rootPath);
  globIgnore.push(...gitignoreGlobs);
  // Honor .ship-safeignore. Without this, `ci` was the only command that
  // ignored the user's own suppression config, which is exactly backwards for
  // the command that gates their pipeline.
  globIgnore.push(...loadShipSafeIgnorePatterns(rootPath));

  const files = await fg('**/*', {
    cwd: rootPath, absolute: true, onlyFiles: true, ignore: globIgnore, dot: true,
  });

  return files.filter(file => {
    // Same reasoning as audit: test and example code is illustrative, and
    // scoring a pipeline on it produces failures nobody can act on.
    if (!includeTests && (isTestFile(file, rootPath) || isExampleFile(file, rootPath))) return false;
    const ext = path.extname(file).toLowerCase();
    if (SKIP_EXTENSIONS.has(ext)) return false;
    if (SKIP_FILENAMES.has(path.basename(file))) return false;
    if (path.basename(file).endsWith('.min.js') || path.basename(file).endsWith('.min.css')) return false;
    try { if (fs.statSync(file).size > MAX_FILE_SIZE) return false; } catch { return false; }
    return true;
  });
}
