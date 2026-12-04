/**
 * Enhanced Scoring Engine
 * ========================
 *
 * Risk-based scoring with 8 categories, EPSS integration,
 * KEV flagging, and historical trend tracking.
 *
 * Score = 100 - sum(category deductions)
 * Each category has a weight and max deduction cap.
 */

import { normalizeFindingMetadata, postureFindings, projectFindings } from './base-agent.js';
import path from 'path';
import { writeFileNoFollow, readStateFile } from '../utils/fs-boundary.js';
import { getComplianceSummary, getAgenticSummary, enrichAgenticRisk } from '../utils/compliance-map.js';

// =============================================================================
// SCORING CONFIGURATION
// =============================================================================

// Weights aligned with OWASP Top 10 2025:
//   A01 Broken Access Control (auth: 15), A02 Security Misconfiguration (config: 8),
//   A03 Software Supply Chain Failures (supply-chain: 12, deps: 13),
//   A05 Injection (injection: 15), A07 Auth Failures (secrets: 15),
//   A10 Mishandling of Exceptional Conditions (→ injection category)
//   + API Security (10), AI/LLM Security (12) — weights sum to 100
const CATEGORIES = {
  secrets:       { weight: 15, label: 'Secrets',                deductions: { critical: 25, high: 15, medium: 5 } },
  injection:     { weight: 15, label: 'Code Vulnerabilities',   deductions: { critical: 20, high: 10, medium: 3 } },
  deps:          { weight: 13, label: 'Dependencies',           deductions: { critical: 20, high: 10, medium: 5, moderate: 5 } },
  auth:          { weight: 15, label: 'Auth & Access Control',  deductions: { critical: 20, high: 10, medium: 3 } },
  config:        { weight: 8,  label: 'Configuration',          deductions: { critical: 15, high: 8,  medium: 3 } },
  'supply-chain':{ weight: 12, label: 'Supply Chain',           deductions: { critical: 15, high: 8,  medium: 3 } },
  api:           { weight: 10, label: 'API Security',           deductions: { critical: 15, high: 8,  medium: 3 } },
  llm:           { weight: 12, label: 'AI/LLM Security',       deductions: { critical: 15, high: 8,  medium: 3 } },

  // Reported, never scored. `weight: 0` keeps it out of the total, and
  // `scored: false` is what the rest of the pipeline checks.
  //
  // These are maintainability findings, not vulnerabilities. `.unwrap()` in
  // Rust and a bare `except:` in Python are worth telling someone about and
  // are not security defects, and mixing them into a security grade is how a
  // report earns the reputation of being noise. SonarQube draws the same line:
  // its security rating moves on vulnerabilities only, and code smells never
  // touch it. On hermes-agent this is 58 RUST_UNWRAP_IN_PROD findings that
  // were dragging a security score down.
  quality:       { weight: 0,  label: 'Code Quality',           scored: false, deductions: {} },
};

/** Categories that contribute to the score. */
const SCORED_CATEGORIES = Object.fromEntries(
  Object.entries(CATEGORIES).filter(([, c]) => c.scored !== false)
);

// Fallback categories for findings that don't match a known category
const FALLBACK_CATEGORY_MAP = {
  'secret': 'secrets',
  'vulnerability': 'injection',
  'ssrf': 'injection',        // OWASP 2025: SSRF merged into A01 Broken Access Control
  'history': 'secrets',
  'cicd': 'config',
  'mobile': 'injection',
  'privacy': 'config',
  'mcp': 'llm',
  'agentic': 'llm',
  'rag': 'llm',
  'vibe': 'injection',        // Vibe coding findings → Code Vulnerabilities
  'exception': 'injection',   // OWASP A10:2025 — Mishandling of Exceptional Conditions
  'agent-config': 'llm',      // Agent config security → AI/LLM category
  'memory-poisoning': 'llm',  // Memory poisoning → AI/LLM category
  'recon': null,               // skip recon findings
};

const GRADES = [
  { min: 90, letter: 'A', label: 'Ship it!',                    color: 'green' },
  { min: 75, letter: 'B', label: 'Minor issues to review',       color: 'cyan' },
  { min: 60, letter: 'C', label: 'Fix before shipping',          color: 'yellow' },
  { min: 40, letter: 'D', label: 'Significant security risks',   color: 'red' },
  { min: 0,  letter: 'F', label: 'Not safe to ship',             color: 'red' },
];

export const SCORE_VERSION = 2;

/**
 * Bound a category's deduction by its weight without ever reaching it.
 *
 *   d = weight * raw / (raw + weight)
 *
 * A hard `Math.min(raw, weight)` saturates, and it saturates almost at once:
 * every category's weight is worth only 3 to 5 medium-severity findings, so
 * roughly thirty findings spread across categories bottom out the score of a
 * project of any size. hermes-agent scored 13/F at 6,948 findings and 13/F at
 * 799 — an 89% reduction the number could not see.
 *
 * This curve keeps the same bound and the same ceiling on any one category's
 * influence, but stays strictly monotonic, so more findings always cost more
 * and two runs are always comparable:
 *
 *   raw = 0          → 0
 *   raw = weight     → weight / 2
 *   raw = 5 × weight → weight × 5/6
 *   raw → ∞          → weight
 *
 * The first finding in a category still costs the most, which is the property
 * the hard cap was reaching for.
 */
function softCap(raw, weight) {
  if (raw <= 0 || weight <= 0) return 0;
  return (weight * raw) / (raw + weight);
}

// =============================================================================
// SCORING ENGINE
// =============================================================================

export class ScoringEngine {
  /**
   * Compute the security score from agent findings + dependency vulnerabilities.
   *
   * @param {object[]} findings   — Array of finding objects from agents
   * @param {object[]} depVulns   — Array of dependency CVE objects
   * @returns {object}            — { score, grade, categories, breakdown }
   */
  compute(findings = [], depVulns = [], {
    includeEnvironment = false,
    includeNonProduction = false,
  } = {}) {
    // A grade describes the repository. Environment findings are about the
    // machine running the scan, so a maintainer having an agent tool installed
    // must not move the project's score. A caller that passed
    // --check-global-agents has declared the environment in scope and opts in.
    if (!includeEnvironment) findings = projectFindings(findings);

    // Normalize legacy/plugin findings at the scoring boundary. This keeps the
    // public finding shape additive and lets older integrations participate in
    // score v2 without being rewritten in lockstep.
    findings = findings.map(normalizeFindingMetadata);

    const allProjectFindings = findings;
    findings = includeEnvironment
      ? findings.filter(f => includeNonProduction || !['test', 'fixture', 'benchmark', 'docs', 'generated'].includes(f.codeScope))
      : postureFindings(findings, { includeNonProduction });
    const excludedFromPosture = allProjectFindings.filter(f => !findings.includes(f));

    const categoryResults = {};

    // Initialize all categories
    for (const [key, config] of Object.entries(CATEGORIES)) {
      categoryResults[key] = {
        label: config.label,
        weight: config.weight,
        counts: { critical: 0, high: 0, medium: 0, low: 0 },
        deduction: 0,
        maxDeduction: config.weight, // Cap at category weight
        findings: [],
      };
    }

    // ── Enrich findings with OWASP Agentic AI Top 10 metadata ──────────────
    for (const finding of findings) {
      enrichAgenticRisk(finding);
    }

    // ── Classify findings into categories ─────────────────────────────────────
    for (const finding of findings) {
      const cat = this.resolveCategory(finding.category);
      if (!cat || !categoryResults[cat]) continue;

      const sev = finding.deterministicSeverity || finding.severity || 'medium';
      categoryResults[cat].counts[sev] = (categoryResults[cat].counts[sev] || 0) + 1;
      categoryResults[cat].findings.push(finding);
    }

    // ── Add dependency vulnerabilities ────────────────────────────────────────
    for (const vuln of depVulns) {
      const sev = vuln.severity || 'medium';
      categoryResults.deps.counts[sev] = (categoryResults.deps.counts[sev] || 0) + 1;
    }

    // ── Compute deductions per category (confidence-weighted) ─────────────────
    const CONFIDENCE_MULTIPLIER = { high: 1.0, medium: 0.6, low: 0.3 };

    for (const [key, config] of Object.entries(SCORED_CATEGORIES)) {
      const result = categoryResults[key];
      let deduction = 0;

      // Count-based deductions for deps (no per-finding confidence)
      for (const [sev, pts] of Object.entries(config.deductions)) {
        if (key === 'deps') {
          deduction += (result.counts[sev] || 0) * pts;
        }
      }

      // Per-finding confidence-weighted deductions for agent findings
      if (key !== 'deps') {
        for (const finding of result.findings) {
          const sev = finding.deterministicSeverity || finding.severity || 'medium';
          const pts = config.deductions[sev] || 0;
          const confidence = finding.deterministicConfidence || finding.confidence || 'high';
          const multiplier = CONFIDENCE_MULTIPLIER[confidence] || 1.0;
          deduction += pts * multiplier;
        }
      }

      result.rawDeduction = deduction;
      result.deduction = softCap(deduction, result.maxDeduction);
    }

    // ── Compute total score ───────────────────────────────────────────────────
    const totalDeduction = Object.values(categoryResults).reduce(
      (sum, r) => sum + r.deduction, 0
    );
    const score = Math.max(0, 100 - totalDeduction);

    // The worst finding caps the grade, regardless of score.
    //
    // Without this a repository with a single command injection scored 91.4
    // and graded "A — Ship it!", while `ci` on the same repository exited 1.
    // Two parts of the tool were telling a user opposite things about the same
    // code, and the friendlier one was wrong.
    //
    // The score answers "how much is there", which is a volume question and is
    // why it needs a curve. A grade answers "can I ship this", which is a
    // worst-case question. SonarQube draws the same line: its security rating
    // is set by the most severe issue, not by how many there are.
    //
    // Only critical caps today. Highs are confidence-weighted and noisier, and
    // capping on them would move most of the corpus for less reason.
    const criticalCount = Object.values(categoryResults)
      .reduce((n, r) => n + (r.counts.critical || 0), 0);

    let grade = GRADES.find(g => score >= g.min);
    if (criticalCount > 0) {
      const capped = GRADES.find(g => g.letter === 'D');
      if (GRADES.indexOf(grade) < GRADES.indexOf(capped)) grade = capped;
    }

    // ── Compliance mapping ─────────────────────────────────────────────────
    let compliance;
    try {
      compliance = getComplianceSummary(findings);
    } catch {
      compliance = null;
    }

    // ── OWASP Agentic AI Top 10 summary ──────────────────────────────────
    let agenticSummary;
    try {
      agenticSummary = getAgenticSummary(findings);
    } catch {
      agenticSummary = null;
    }

    return {
      scoreVersion: SCORE_VERSION,
      score,
      postureScore: score,
      grade,
      postureGrade: grade,
      categories: categoryResults,
      totalFindings: findings.length,
      totalObservedFindings: allProjectFindings.length,
      postureFindings: findings.length,
      excludedFromPosture: excludedFromPosture.length,
      excludedByCodeScope: excludedFromPosture.reduce((counts, finding) => {
        const scope = finding.codeScope || 'unknown';
        counts[scope] = (counts[scope] || 0) + 1;
        return counts;
      }, {}),
      totalDepVulns: depVulns.length,
      aiAffectsScore: false,
      compliance,
      agenticSummary,
    };
  }

  /**
   * Map a finding category to a scoring category.
   */
  resolveCategory(findingCategory) {
    if (CATEGORIES[findingCategory]) return findingCategory;
    if (FALLBACK_CATEGORY_MAP[findingCategory] !== undefined) {
      return FALLBACK_CATEGORY_MAP[findingCategory];
    }
    return 'injection'; // default fallback
  }

  /**
   * Save score to history file for trend tracking.
   */
  saveToHistory(rootPath, scoreResult, suppressions = null) {
    const historyDir = path.join(rootPath, '.ship-safe');
    const historyFile = path.join(historyDir, 'history.json');

    try {
      let history = [];
      const existing = readStateFile(rootPath, historyFile);
      if (existing !== null) {
        try {
          history = JSON.parse(existing);
          if (!Array.isArray(history)) history = [];
        } catch { history = []; }
      }

      const entry = {
        timestamp: new Date().toISOString(),
        scoreVersion: scoreResult.scoreVersion || 1,
        score: scoreResult.score,
        grade: scoreResult.grade.letter,
        totalFindings: scoreResult.totalFindings,
        totalDepVulns: scoreResult.totalDepVulns,
        categoryScores: Object.fromEntries(
          Object.entries(scoreResult.categories).map(([k, v]) => [k, {
            deduction: v.deduction,
            counts: v.counts,
          }])
        ),
      };
      if (suppressions) entry.suppressions = suppressions;
      history.push(entry);

      // Keep last 100 entries
      if (history.length > 100) history = history.slice(-100);

      // The scanned folder controls .ship-safe/; never write through a link there.
      writeFileNoFollow(historyFile, JSON.stringify(history, null, 2), { root: rootPath });
    } catch {
      // Don't fail if history save fails
    }
  }

  /**
   * Load score history for trend display.
   */
  loadHistory(rootPath) {
    const historyFile = path.join(rootPath, '.ship-safe', 'history.json');
    try {
      const text = readStateFile(rootPath, historyFile);
      if (text !== null) {
        const history = JSON.parse(text);
        return Array.isArray(history) ? history : [];
      }
    } catch { /* ignore */ }
    return [];
  }

  /**
   * Get trend summary comparing current to last scan.
   */
  getTrend(rootPath, currentScore) {
    const history = this.loadHistory(rootPath);
    if (history.length < 2) return null;

    const previous = history[history.length - 2];
    const diff = currentScore - previous.score;

    return {
      previousScore: previous.score,
      currentScore,
      diff,
      direction: diff > 0 ? 'improved' : diff < 0 ? 'regressed' : 'unchanged',
      previousDate: previous.timestamp,
    };
  }
}

export { GRADES, CATEGORIES };
export default ScoringEngine;
