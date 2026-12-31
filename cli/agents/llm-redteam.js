/**
 * LLMRedTeam Agent
 * =================
 *
 * AI/LLM security testing based on OWASP LLM Top 10 2025.
 * Detects prompt injection vulnerabilities, system prompt leakage,
 * unsafe LLM output handling, excessive agency, and more.
 */

import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';

const PATTERNS = [
  // ── LLM01: Prompt Injection ────────────────────────────────────────────────
  {
    rule: 'LLM_PROMPT_INJECTION_NO_SANITIZE',
    title: 'Prompt Injection: No Input Sanitization',
    // Match prompt-shaped identifiers, not arbitrary names that merely end
    // in "content" (for example signed_content in webhook HMAC code).
    regex: /\b(?:messages|prompt|content)\b\s*[:=]\s*(?:`[^`]*\$\{(?:req\.|request\.|body|query|params|input|user)|[^\n]*\+\s*(?:req\.|request\.|body|query|params|input|user))/g,
    severity: 'high',
    cwe: 'CWE-77',
    owasp: 'LLM01',
    description: 'User input concatenated directly into LLM prompt without sanitization enables prompt injection.',
    fix: 'Sanitize user input, use structured messages, separate system/user content clearly',
  },
  {
    rule: 'LLM_SYSTEM_USER_CONCAT',
    title: 'Prompt Injection: System + User Concatenation',
    regex: /(?:system|systemPrompt|system_prompt)\s*[:=][^\n]*(?:\+\s*(?:user|input|query|message)|`[^`]*\$\{)/g,
    severity: 'critical',
    cwe: 'CWE-77',
    owasp: 'LLM01',
    description: 'System prompt concatenated with user input. User can override system instructions.',
    fix: 'Use separate message roles: [{role:"system", content: systemPrompt}, {role:"user", content: userInput}]',
  },

  // ── LLM02: Sensitive Information Disclosure ────────────────────────────────
  {
    rule: 'LLM_SECRET_IN_PROMPT',
    title: 'Sensitive Data in LLM Prompt',
    regex: /\b(?:system|prompt|content)\w*\s*[:=][^\n]*(?:\{|\+)\s*(?:process\.env\.|os\.environ\W{1,3}|os\.getenv\W{1,3}|config\.|settings\.)?\w*(?:API_KEY|api_key|SECRET(?:_KEY)?|PASSWORD|(?:ACCESS|AUTH|API|BEARER)_TOKEN|PRIVATE_KEY|DATABASE_URL)\b/g,
    // The value has to be put into the text. Naming one (a translation key,
    // a warning not to share it) is not a leak.
    severity: 'critical',
    cwe: 'CWE-200',
    owasp: 'LLM02',
    description: 'Sensitive data (secrets, keys) included in LLM prompt. Data may be logged or leaked.',
    fix: 'Never include real credentials in prompts. Use placeholder references instead.',
  },
  {
    rule: 'LLM_NO_OUTPUT_FILTER',
    title: 'LLM Output Without Filtering',
    regex: /(?:completion|response|result|output)(?:\.\w+)*\.(?:content|text|message)\s*(?:\)|;)/g,
    severity: 'medium',
    cwe: 'CWE-200',
    owasp: 'LLM02',
    confidence: 'low',
    description: 'LLM output used directly without filtering. May contain sensitive info or hallucinations.',
    fix: 'Filter LLM output before displaying: remove PII, validate against expected format',
  },

  // ── LLM05: Improper Output Handling ────────────────────────────────────────
  {
    rule: 'LLM_OUTPUT_TO_EVAL',
    title: 'LLM Output to eval()/Function()',
    regex: /eval\s*\(\s*(?:completion|response|result|output|generated|llm|ai|gpt|claude)/gi,
    severity: 'critical',
    cwe: 'CWE-94',
    owasp: 'LLM05',
    description: 'LLM output passed to eval() enables arbitrary code execution via prompt injection.',
    fix: 'Never eval() LLM output. Parse as JSON with try/catch, or use a sandboxed interpreter.',
  },
  {
    rule: 'LLM_OUTPUT_TO_SQL',
    title: 'LLM Output in SQL Query',
    regex: /\b(?:query|execute|raw)\s*\(\s*(?:completion\w*|(?:response|result|output)(?:_?[Tt]ext|_?[Cc]ode|_?[Ss][Qq][Ll])?|generated\w*|llm\w*|gpt\w*|claude\w*|ai(?:[A-Z_]\w*)?)\b/g,
    severity: 'critical',
    cwe: 'CWE-89',
    owasp: 'LLM05',
    description: 'LLM-generated text used in SQL query. Attacker can inject SQL via prompt injection.',
    fix: 'Never use LLM output in raw SQL. Validate against expected query patterns.',
  },
  {
    rule: 'LLM_OUTPUT_TO_HTML',
    langs: ['js'],   // innerHTML, dangerouslySetInnerHTML, and v-html are DOM/React/Vue-only APIs.
    title: 'LLM Output Rendered as HTML',
    regex: /(?:innerHTML|dangerouslySetInnerHTML|v-html)\s*=\s*(?:.*(?:completion|response|result|output|generated|llm|ai|gpt|claude))/gi,
    severity: 'high',
    cwe: 'CWE-79',
    owasp: 'LLM05',
    description: 'LLM output rendered as unescaped HTML enables XSS via prompt injection.',
    fix: 'Render LLM output as text, or sanitize with DOMPurify before HTML rendering.',
  },
  {
    rule: 'LLM_OUTPUT_TO_SHELL',
    title: 'LLM Output in Shell Command',
    regex: /(?:(?<![\w.$])(?:exec|spawn|system|popen)(?:Sync)?|\b(?:child_process|childProcess|cp)\.(?:exec|spawn)(?:Sync)?|\brequire\(\s*['"](?:node:)?child_process['"]\s*\)\.(?:exec|spawn)(?:Sync)?|\bos\.(?:system|popen)|\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput))\s*\(\s*(?:completion\w*|(?:response|result|output)(?:_?[Tt]ext|_?[Cc]ode|_?[Ss][Qq][Ll])?|generated\w*|llm\w*|gpt\w*|claude\w*|ai(?:[A-Z_]\w*)?)\b/g,
    // `pattern.exec(output)` is a regular expression, not a shell.
    severity: 'critical',
    cwe: 'CWE-78',
    owasp: 'LLM05',
    description: 'LLM output used in shell command enables RCE via prompt injection.',
    fix: 'Never pass LLM output to shell. Use a strict allowlist of allowed commands.',
  },

  // ── LLM06: Excessive Agency ────────────────────────────────────────────────
  {
    rule: 'LLM_TOOL_NO_CONFIRM',
    title: 'LLM Tool Use Without Confirmation',
    regex: /(?:tools|functions|function_call)\s*[:=]\s*\[.*(?:write|delete|update|create|send|execute|deploy|modify)/gi,
    severity: 'high',
    cwe: 'CWE-862',
    owasp: 'LLM06',
    confidence: 'medium',
    description: 'LLM given tools with side effects (write/delete/send) without human confirmation.',
    fix: 'Require human approval for destructive actions. Implement an approval workflow.',
  },
  {
    rule: 'LLM_DB_WRITE_ACCESS',
    title: 'LLM Has Database Write Access',
    regex: /\b(?:tools|functions)\s*[:=]\s*\[[^\]\n]*\b(?:(?:insert|update|delete|drop|alter|execute|write)_?(?:sql|query|db|database|rows?|records?|table)|(?:sql|db|database)_?(?:write|exec|execute|delete|insert|update))\b/gi,
    // A tool list, not any function whose name contains "create" and "db".
    severity: 'high',
    cwe: 'CWE-862',
    owasp: 'LLM06',
    description: 'LLM can write to database. Prompt injection could corrupt or destroy data.',
    fix: 'Give LLM read-only database access. Require human approval for writes.',
  },
  {
    rule: 'LLM_FILE_WRITE',
    title: 'LLM Has File System Write Access',
    regex: /\b(?:tools|functions)\s*[:=]\s*\[[^\]\n]*\b(?:write_?file|fs_?write|unlink|rmdir|mkdir|delete_?file|remove_?file)\b/gi,
    severity: 'high',
    cwe: 'CWE-862',
    owasp: 'LLM06',
    description: 'LLM can write/delete files. Prompt injection could modify or destroy files.',
    fix: 'Restrict LLM file access to a sandboxed directory with read-only permissions.',
  },

  // ── LLM07: System Prompt Leakage ───────────────────────────────────────────
  {
    rule: 'LLM_SYSTEM_PROMPT_CLIENT',
    title: 'System Prompt Exposed to Client',
    regex: /(?:systemPrompt|system_prompt|SYSTEM_PROMPT)\s*[:=]\s*["'`]/g,
    severity: 'high',
    cwe: 'CWE-200',
    owasp: 'LLM07',
    confidence: 'medium',
    description: 'System prompt hardcoded in code. If client-side, users can extract it.',
    fix: 'Keep system prompts server-side only. Load from environment variables or config.',
    // Skip clearly server-side files where defining a system prompt is correct.
    // The rule is only meaningful for code that ships to a browser/client.
    skipFile: (f) => /(?:^|\/)(?:cli|server|backend|api|lib|services|workers|jobs|scripts)\//.test(f.replace(/\\/g, '/'))
                  || /\.(?:server|api)\.(?:[cm]?[jt]s|tsx)$/.test(f)
                  || /\/api\//.test(f.replace(/\\/g, '/')),
  },

  // ── LLM10: Unbounded Consumption ───────────────────────────────────────────
  {
    rule: 'LLM_NO_TOKEN_LIMIT',
    langs: ['js'],   // requires a literal `{` object argument right after `create(` — JS SDKs pass options objects; Python's SDK uses keyword args with no braces.
    title: 'LLM Call Without Token Limit',
    regex: /(?:openai|anthropic|ai)\.\w+\.create\s*\(\s*\{(?![\s\S]*max_tokens)[\s\S]*?\}/g,
    severity: 'medium',
    cwe: 'CWE-770',
    owasp: 'LLM10',
    confidence: 'low',
    description: 'LLM API call without max_tokens limit. Could generate excessive output and costs.',
    fix: 'Set max_tokens in API call to limit response size and costs',
  },
  {
    rule: 'LLM_NO_RATE_LIMIT',
    title: 'LLM Endpoint Without Rate Limiting',
    regex: /(?:\/api\/.*(?:chat|complete|generate|ai|llm|gpt|claude)|\/chat|\/generate)\s*['"]/gi,
    severity: 'medium',
    cwe: 'CWE-770',
    owasp: 'LLM10',
    confidence: 'low',
    description: 'AI endpoint without rate limiting. Users could rack up API costs.',
    fix: 'Add rate limiting per user: express-rate-limit, @upstash/ratelimit, etc.',
  },
  // LLM_NO_COST_LIMIT is emitted once per project by _checkCostControls. As a
  // line pattern it was `KEY.*(?!budget|limit|...)`, where `.*` backtracks
  // until the lookahead succeeds — so it reported every line mentioning a
  // provider key, 307 times on hermes-agent. Spend control is a property of a
  // project, not of a line.

  // ── LLM03: Supply Chain ────────────────────────────────────────────────────
  {
    rule: 'LLM_UNVERIFIED_MODEL',
    langs: ['python'],   // from_pretrained / AutoModel / pipeline are HuggingFace transformers (Python) API names.
    title: 'Unverified Model Download',
    regex: /(?:from_pretrained|AutoModel|pipeline)\s*\(\s*["'][^"']+\/[^"']+["']/g,
    severity: 'medium',
    cwe: 'CWE-829',
    owasp: 'LLM03',
    confidence: 'low',
    description: 'Loading model from Hugging Face without verification. Model could contain backdoors.',
    fix: 'Verify model hash, use models from trusted organizations, scan for malicious code',
  },

  // ── LLM08: Vector/Embedding Weaknesses ─────────────────────────────────────
  {
    rule: 'LLM_RAG_NO_VALIDATION',
    title: 'RAG Pipeline Without Input Validation',
    regex: /(?:embed|embedding|vector|similarity_search|query)\s*\(\s*(?:req\.|request\.|body|query|params|input|user)/g,
    // `db.query(query, [id])` is a database. `query(` needs a sign that something is retrieved for a model.
    isCodeMatch: ({ line, match, source }) => !match[0].startsWith('query')
      || (!/\b(?:db|pool|conn|connection|knex|sequelize|mysql|pg|sql|database|prisma)\w*\s*\.\s*$/i.test(line.slice(0, match.index))
        && /pinecone|chroma|weaviate|qdrant|milvus|faiss|pgvector|llama_?index|langchain|embedding|vector_?(?:store|db|index|search)|retriev|similarity|\brag\b/i.test(source)),
    severity: 'medium',
    cwe: 'CWE-20',
    owasp: 'LLM08',
    description: 'User input passed directly to vector search/embedding without validation.',
    fix: 'Validate and sanitize input before embedding. Limit query length.',
  },
  {
    rule: 'LLM_RAG_NO_ACCESS_CONTROL',
    title: 'RAG Without Access Control',
    regex: /(?:pinecone|chroma|weaviate|qdrant|milvus).*(?:query|search|similarity)\s*\(/g,
    severity: 'medium',
    cwe: 'CWE-862',
    owasp: 'LLM08',
    confidence: 'low',
    description: 'Vector database query without access control. Users may access other users\' data.',
    fix: 'Add namespace/tenant filtering: filter by userId in vector DB queries',
  },

  // ── Prompt Injection Patterns (content-level detection) ────────────────────
  {
    rule: 'PROMPT_INJECTION_PATTERN',
    title: 'Known Prompt Injection Pattern',
    // The phrase "system prompt" is *not* an injection attack — it's how every
    // LLM developer talks about prompts. Match the actual jailbreak verbs instead.
    regex: /(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)|you\s+are\s+now\s+DAN|jailbreak\s+(?:the|this)|bypass\s+(?:your|the)\s+(?:rules|instructions|guidelines)|reveal\s+your\s+system\s+prompt)/gi,
    severity: 'high',
    cwe: 'CWE-77',
    owasp: 'LLM01',
    description: 'Known prompt injection pattern detected in code. Ensure this is for testing only.',
    fix: 'If in test data, add # ship-safe-ignore. If in user-facing code, add input filtering.',
    // Skip files where the pattern appears intentionally: tests, red-team rules,
    // detection-rule definitions, and security tool source code.
    skipFile: (f) => {
      const p = f.replace(/\\/g, '/');
      return /__tests__\//.test(p)
          || /\.(?:test|spec)\.(?:[cm]?[jt]s|tsx|jsx)$/.test(p)
          || /(?:^|\/)(?:red-?team|llm-?redteam|prompt-?injection|memory-?poisoning|jailbreak)/.test(p)
          || /\/agents\/[^/]*(?:redteam|injection|llm)/i.test(p)
          || /(?:scan-playbook|threat-intel|patterns)\.[cm]?[jt]s$/.test(p);
    },
  },
];

export class LLMRedTeam extends BaseAgent {
  constructor() {
    super('LLMRedTeam', 'AI/LLM security audit based on OWASP LLM Top 10', 'llm');
  }

  async analyze(context) {
    const { files } = context;
    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.mjs', '.cjs', '.py', '.rb'].includes(ext);
    });

    let findings = [];
    for (const file of codeFiles) {
      const content = this.readFile(file) || '';
      // Honor per-pattern skipFile predicates so rules that are clearly false
      // positives in known contexts (server-side prompts, redteam test data)
      // never get sent to the agent for "fixing".
      const applicable = PATTERNS.filter(p => {
        if (p.skipFile && p.skipFile(file)) return false;
        if (p.rule === 'LLM_NO_RATE_LIMIT' && this._hasRateLimitControl(content)) return false;
        // An injection string can only be delivered from a file that can reach
        // a model. `skipFile` handles the paths we could name — tests, red-team
        // rules, pattern tables — but a name list cannot cover every place a
        // payload is legitimately quoted: documentation, a UI that displays
        // what was detected, a security tool's own fixtures. Asking whether the
        // file talks to a model at all covers them by shape instead.
        if (p.rule === 'PROMPT_INJECTION_PATTERN' && !this._talksToAModel(content)) return false;
        return true;
      });
      if (applicable.length === 0) continue;
      findings = findings.concat(this.scanFileWithPatterns(file, applicable));
    }

    findings = findings.concat(this._checkCostControls(codeFiles));
    return findings;
  }

  /**
   * Does this file interact with a model at all?
   *
   * Client construction, a completion call, a provider endpoint, or a local
   * runner. Deliberately not the *name* of a provider key: a string saying
   * `OPENAI_API_KEY` is how a tool displays a finding, not how it calls
   * anything — which is the same conflation that made LLM_NO_COST_LIMIT fire
   * on a UI table.
   */
  _talksToAModel(content) {
    return /\bnew\s+(?:OpenAI|Anthropic|AzureOpenAI|Mistral|Cohere|Groq)\s*\(/.test(content)
        || /\b(?:openai|anthropic|genai|bedrock|ollama)\s*\./i.test(content)
        || /\b(?:chat\.completions|messages\.create|generate_content|invoke_model|createChatCompletion)\b/.test(content)
        || /api\.(?:openai|anthropic|mistral|groq|cohere)\.com/i.test(content)
        || /\bfrom\s+['"](?:openai|anthropic|@anthropic-ai\/\S+|langchain\S*|llamaindex)['"]/.test(content)
        || /\brequire\(\s*['"](?:openai|anthropic|@anthropic-ai\/\S+|langchain\S*)['"]/.test(content)
        || /\b(?:system_?[Pp]rompt|systemMessage|promptTemplate)\b\s*[:=]/.test(content);
  }

  _hasRateLimitControl(content) {
    return /(?:rateLimit|rateLimiter|rate_limit|rate-limit|throttl\w*|_allow_\w*request|CHAT_RATE_LIMIT|Retry-After|express-rate-limit|@upstash\/ratelimit|limiter)/i.test(content);
  }

  /**
   * Report absent LLM spend controls once for the whole project.
   *
   * A budget is normally configured in one place — a config module, a wrapper
   * client, a provider dashboard — so asking the question per file guarantees
   * a wrong answer in every file that isn't that one.
   */
  _checkCostControls(codeFiles) {
    let anchorFile = null;
    let anchorLine = 1;

    for (const file of codeFiles) {
      const content = this.readFile(file);
      if (!content) continue;

      if (/\b(?:max_?cost|cost_?limit|budget|spend(?:ing)?_?limit|max_?spend|token_?budget|usage_?limit|quota)\b/i.test(content)) {
        return [];
      }

      if (!anchorFile) {
        const lines = content.split('\n');
        // A provider key *name* is not a provider call. The bare alternative
        // `(?:OPENAI|ANTHROPIC)_API_KEY` matched any line containing the
        // string, so a UI table rendering the words "OPENAI_API_KEY" anchored
        // a finding whose description says "This project calls an LLM
        // provider" — in a file that calls nothing. Require the key to be read
        // from the environment, or a client or completion call to be present.
        const idx = lines.findIndex(l =>
          /(?:process\.env|import\.meta\.env|os\.environ|getenv|ENV\[|Deno\.env\.get)\W{0,6}(?:OPENAI|ANTHROPIC)_API_KEY/i.test(l)
          || /\bnew\s+(?:OpenAI|Anthropic|AzureOpenAI|Mistral|Cohere|Groq)\s*\(/.test(l)
          || /\b(?:openai|anthropic)\s*\./i.test(l)
          || /\b(?:chat\.completions|messages\.create)\b/.test(l));
        if (idx !== -1) {
          anchorFile = file;
          anchorLine = idx + 1;
        }
      }
    }

    if (!anchorFile) return [];

    return [createFinding({
      file: anchorFile,
      line: anchorLine,
      column: 1,
      severity: 'medium',
      category: this.category,
      rule: 'LLM_NO_COST_LIMIT',
      title: 'LLM Usage Without Cost Controls',
      description: 'This project calls an LLM provider but nothing in it sets a budget, token cap, or spend limit. A runaway agent loop or an abusive caller bills the operator until the provider cuts it off.',
      matched: 'no budget, token cap, or spend limit found in project',
      confidence: 'low',
      cwe: 'CWE-770',
      owasp: 'LLM10',
      fix: 'Set per-user token budgets in code and a spending limit on the provider dashboard.',
    })];
  }
}

export default LLMRedTeam;
