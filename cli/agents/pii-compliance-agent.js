/**
 * PII Compliance Agent
 * ======================
 *
 * Detects privacy violations and PII (Personally Identifiable
 * Information) exposure in source code.
 *
 * Checks:
 *   - PII logged to console/files/external services
 *   - PII in URLs and query parameters
 *   - PII in error responses sent to clients
 *   - PII sent to third-party analytics/tracking
 *   - Hardcoded PII patterns (SSN, credit cards) in source
 *   - Unencrypted PII storage patterns
 *   - Missing data deletion endpoints (GDPR right to erasure)
 *
 * Maps to: GDPR Articles 5, 25, 32; CCPA; OWASP A01
 */

import path from 'path';
import { BaseAgent, createFinding } from './base-agent.js';

// =============================================================================
// PII COMPLIANCE PATTERNS
// =============================================================================

/** Numbers payment providers publish for testing. They charge nobody. */
const TEST_CARDS = new Set(['4111111111111111', '4242424242424242', '4000056655665556', '4000000000000002', '4012888888881881', '5555555555554444', '5105105105105100', '5200828282828210', '6011111111111117', '6011000990139424']);

/** The checksum every card number carries. */
function passesLuhn(value) {
  const digits = value.replace(/\D/g, '').split('').reverse().map(Number);
  const sum = digits.reduce((total, d, i) => total + (i % 2 ? (d * 2 > 9 ? d * 2 - 9 : d * 2) : d), 0);
  return sum % 10 === 0;
}

const PATTERNS = [
  // ── PII in Logging ───────────────────────────────────────────────────────
  {
    rule: 'PII_IN_CONSOLE_LOG',
    title: 'Privacy: PII Logged to Console',
    // The term has to sit in a *value* position and be word-bounded, the way
    // PII_IN_LOGGER below already requires with `[.[(]email\b`.
    //
    // Without that this matched the word anywhere in the call, including inside
    // the message. `console.error("PAID BUT NO EMAIL", session.id)` was a
    // finding because the message says EMAIL — a log line reporting the
    // *absence* of an address, read as one being logged. And `dob` had no
    // boundary, so `console.log("adobe upload finished")` reported too.
    regex: /console\.(?:log|info|warn|error|debug)\s*\((?:[\s\S]{0,100}[.[{(,]\s*)?['"`]?(?:email|password|ssn|social_?security|credit_?card|phone_?number|date_?of_?birth|dob|passport|national_?id|driver_?license)\b/gi,
    severity: 'medium',
    cwe: 'CWE-532',
    owasp: 'A09:2021',
    description: 'PII fields logged to console. Log output may be stored in log aggregation services, exposing sensitive user data.',
    fix: 'Remove PII from log statements. Use structured logging with PII redaction: logger.info({ userId: user.id }) instead of logging full user objects.',
  },
  {
    rule: 'PII_IN_LOGGER',
    title: 'Privacy: PII in Structured Logger',
    regex: /(?:logger|winston|pino|bunyan|morgan)\.(?:info|warn|error|debug|log)\s*\([\s\S]{0,200}(?:[.[(]email\b|password|ssn|creditCard|credit_card|phoneNumber|phone_number|dateOfBirth|date_of_birth)/g,
    severity: 'medium',
    cwe: 'CWE-532',
    owasp: 'A09:2021',
    description: 'PII fields passed to structured logger. These values persist in log storage and may violate data retention policies.',
    fix: 'Mask or redact PII before logging: email → "u***@example.com", phone → "***-***-1234".',
  },
  {
    rule: 'PII_FULL_OBJECT_LOG',
    title: 'Privacy: Full User Object Logged',
    regex: /console\.(?:log|info|warn|error)\s*\(\s*(?:user|customer|patient|member|account|profile|person)\s*\)/gi,
    severity: 'medium',
    cwe: 'CWE-532',
    owasp: 'A09:2021',
    confidence: 'medium',
    description: 'Full user/customer object passed to console.log. Likely contains PII fields (email, name, phone, address).',
    fix: 'Log only necessary identifiers: console.log({ userId: user.id, action: "login" }).',
  },

  // ── PII in Error Responses ───────────────────────────────────────────────
  {
    rule: 'PII_IN_ERROR_RESPONSE',
    title: 'Privacy: PII in Error Response to Client',
    regex: /(?:res\.(?:json|send|status)|response\.(?:json|send)|jsonify)\s*\(\s*(?:\{[\s\S]{0,200}(?:email|password|ssn|creditCard|credit_card|phoneNumber|phone_number|patient|dateOfBirth|date_of_birth)[\s\S]{0,100}\}|err(?:or)?\.(?:stack|message))/g,
    severity: 'high',
    cwe: 'CWE-209',
    owasp: 'A01:2021',
    confidence: 'medium',
    description: 'PII or user data included in error responses sent to clients. Exposes sensitive information to end users or attackers.',
    fix: 'Return generic error messages to clients. Log detailed errors server-side only.',
  },
  {
    rule: 'PII_STACK_TRACE_RESPONSE',
    title: 'Privacy: Stack Trace With PII in Response',
    regex: /(?:res\.(?:json|send)|response\.(?:json|send))\s*\(\s*\{[\s\S]{0,100}(?:stack|stackTrace|stack_trace)/g,
    severity: 'high',
    cwe: 'CWE-209',
    owasp: 'A01:2021',
    description: 'Stack traces sent in API responses may contain PII from variable values in the call chain.',
    fix: 'Never send stack traces to clients in production. Use error IDs for correlation.',
  },

  // ── PII in URLs ──────────────────────────────────────────────────────────
  {
    rule: 'PII_IN_URL_PARAMS',
    title: 'Privacy: PII in URL Query Parameters',
    regex: /(?:url|href|link|redirect|location)\s*[:=][\s\S]{0,100}(?:\?|&)(?:email|phone|ssn|name|address|dob|password)=/gi,
    severity: 'medium',
    cwe: 'CWE-598',
    owasp: 'A01:2021',
    description: 'PII passed in URL query parameters. URLs are logged in server access logs, browser history, and CDN logs.',
    fix: 'Send PII in request body (POST) instead of URL parameters (GET). Use encrypted tokens for cross-page references.',
  },
  {
    rule: 'PII_IN_GET_REQUEST',
    title: 'Privacy: PII Sent via GET Request',
    regex: /(?:fetch|axios\.get|http\.get|requests\.get|got\.get)\s*\(\s*(?:`[^`]*\$\{[^}]*(?:email|phone|ssn|password|name|address)[^}]*\}`|.*\+\s*(?:email|phone|ssn|password))/g,
    severity: 'medium',
    cwe: 'CWE-598',
    owasp: 'A01:2021',
    description: 'PII interpolated into GET request URLs. GET parameters are visible in logs, referrer headers, and browser history.',
    fix: 'Use POST requests for sending PII. Never include sensitive data in URL parameters.',
  },

  // ── PII to Third Parties ─────────────────────────────────────────────────
  {
    rule: 'PII_TO_ANALYTICS',
    title: 'Privacy: PII Sent to Analytics Service',
    regex: /(?:analytics|segment|mixpanel|amplitude|posthog|gtag|dataLayer|fbq|intercom|hotjar)[\s\S]{0,50}(?:\.track|\.identify|\.page|\.push|\.event)\s*\([\s\S]{0,200}(?:email|phone|name|address|ssn|dob|userId|user_id)/gi,
    severity: 'high',
    cwe: 'CWE-359',
    owasp: 'A01:2021',
    description: 'PII sent to third-party analytics service without visible consent check. May violate GDPR Article 6 (lawful basis) and CCPA.',
    fix: 'Hash or anonymize PII before sending to analytics. Implement consent management (check opt-in before tracking).',
  },
  {
    rule: 'PII_TO_ERROR_TRACKING',
    title: 'Privacy: PII Sent to Error Tracking Service',
    regex: /(?:Sentry|Bugsnag|Rollbar|TrackJS|LogRocket|DataDog|NewRelic)[\s\S]{0,100}(?:setUser|setContext|setExtra|captureException|notify|addBreadcrumb)[\s\S]{0,200}(?:email|phone|name|address|ssn|password)/gi,
    severity: 'high',
    cwe: 'CWE-359',
    owasp: 'A01:2021',
    description: 'PII attached to error tracking events. Error tracking services store data externally, potentially in different jurisdictions.',
    fix: 'Configure PII scrubbing in your error tracking service. Only send user IDs, not PII fields.',
  },

  // ── Hardcoded PII Patterns ───────────────────────────────────────────────
  {
    rule: 'PII_SSN_IN_CODE',
    title: 'Privacy: Social Security Number in Source Code',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    // Numbers that are never given out: 999-99-9999 is how a form shows the format.
    isCodeMatch: ({ match }) => !/^(?:000|666|9\d\d)-|-00-|-0000$/.test(match[0]),
    severity: 'critical',
    cwe: 'CWE-312',
    owasp: 'A02:2021',
    confidence: 'medium',
    description: 'Pattern matching a US Social Security Number found in source code. May be test data or a real SSN.',
    fix: 'Remove SSNs from source code. Use environment variables or a secrets manager for test data.',
  },
  {
    rule: 'PII_CREDIT_CARD_IN_CODE',
    title: 'Privacy: Credit Card Number in Source Code',
    regex: /(?<![\d.\w-])(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}(?![\d.\w-])/g,
    // Sixteen digits are often a coordinate or an id. A card number passes the
    // Luhn check, and one with a decimal point next to it is a number.
    isCodeMatch: ({ match }) => passesLuhn(match[0]) && !TEST_CARDS.has(match[0].replace(/\D/g, '')),
    severity: 'critical',
    cwe: 'CWE-312',
    owasp: 'A02:2021',
    confidence: 'medium',
    description: 'Pattern matching a credit card number found in source code. Violates PCI DSS requirements.',
    fix: 'Remove credit card numbers from source code immediately. Never store raw card numbers — use tokenization.',
  },
  {
    rule: 'PII_EMAIL_HARDCODED',
    title: 'Privacy: Real Email Address Hardcoded',
    // The noreply exclusion has to cover the whole domain, not just its first
    // label. `noreply@` was already excluded, but GitHub's privacy addresses
    // are `<id>+<user>@users.noreply.github.com`, so the old anchored
    // alternative never fired on the exact addresses GitHub hands out
    // specifically so a contributor's real one stays private. 622 of the 1965
    // matches on hermes-agent's contributor map were these.
    regex: /['"][a-zA-Z0-9._%+-]+@(?!example\.com|example\.org|test\.com|test\.org|testing\.com|localhost|placeholder|fake|dummy|mailinator\.com|sample\.com|s\.whatsapp\.net['"]|g\.us['"])(?![a-zA-Z0-9.-]*(?:noreply|no-reply))[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}['"]/g,
    severity: 'medium',
    cwe: 'CWE-312',
    owasp: 'A02:2021',
    confidence: 'low',
    description: 'Real email address hardcoded in source code (not @example.com). May be PII or a credential.',
    fix: 'Use @example.com for test emails. Store real emails in environment variables or config.',
  },

  // ── Unencrypted PII Storage ──────────────────────────────────────────────
  {
    rule: 'PII_PLAINTEXT_PASSWORD_STORE',
    title: 'Privacy: Password Stored in Plaintext',
    regex: /(?:password|passwd|pwd)\s*[:=]\s*(?:req\.|request\.|body\.|input\.|data\.)(?:password|passwd)/gi,
    severity: 'critical',
    cwe: 'CWE-256',
    owasp: 'A02:2021',
    confidence: 'medium',
    description: 'Password appears to be stored directly from user input without hashing. Passwords must be hashed before storage.',
    fix: 'Hash passwords with bcrypt, scrypt, or argon2 before storing: await bcrypt.hash(password, 12)',
  },
  // ── IP Address & Geolocation Logging ─────────────────────────────────────
  {
    rule: 'PII_IP_LOGGING',
    title: 'Privacy: IP Address Logged Without Anonymization',
    regex: /(?:console\.log|logger\.\w+|log\.\w+)\s*\([\s\S]{0,100}(?:ipAddress|ip_address|remoteAddress|x-forwarded-for|client(?:Ip|_ip)|request\.ip|req\.ip)\b/gi,
    severity: 'medium',
    cwe: 'CWE-532',
    owasp: 'A09:2021',
    confidence: 'medium',
    description: 'IP addresses logged without anonymization. Under GDPR, IP addresses are personal data.',
    fix: 'Anonymize IP addresses in logs: mask the last octet (192.168.1.xxx) or hash before logging.',
  },
  {
    rule: 'PII_GEOLOCATION_STORAGE',
    title: 'Privacy: Precise Geolocation Stored',
    regex: /(?:latitude|longitude|\blat\b|\blng\b|geolocation|geoip|geo_location)[\s\S]{0,100}(?:save|store|insert|create|update|write|database|db|mongo|prisma|sequelize)/gi,
    severity: 'medium',
    cwe: 'CWE-359',
    owasp: 'A01:2021',
    confidence: 'low',
    description: 'Precise geolocation data stored in database. May require explicit consent under GDPR/CCPA.',
    fix: 'Reduce precision of stored geolocation (city-level, not street-level). Require explicit consent for precise location.',
  },

  // ── Cookie & Tracking Without Consent ────────────────────────────────────
  {
    rule: 'PII_TRACKING_NO_CONSENT',
    title: 'Privacy: Tracking Script Without Consent Check',
    regex: /(?:gtag|GoogleAnalytics|ga\s*\(|fbq\s*\(|_paq\.push|hotjar|hj\s*\(|intercom|drift|crisp)[\s\S]{0,100}(?:init|config|identify|track|page)(?![\s\S]{0,300}(?:consent|gdpr|cookie.?banner|opt.?in|permission|accept))/g,
    severity: 'medium',
    cwe: 'CWE-359',
    owasp: 'A01:2021',
    confidence: 'low',
    description: 'Analytics or tracking script initialized without visible consent check. May violate GDPR ePrivacy Directive.',
    fix: 'Load tracking scripts only after user consents. Use a consent management platform (CMP).',
  },
];

// =============================================================================
// PII COMPLIANCE AGENT
// =============================================================================

/**
 * Above this many hardcoded emails in one file, the file is an address
 * directory rather than a leak, and the honest finding is "this file is a
 * directory" reported once — not one finding per entry.
 *
 * Calibrated against hermes-agent, whose `scripts/release.py` carries a
 * contributor credit map: 1965 matches from a single file, 28% of everything
 * the scanner reported on that repo. Ten is comfortably above what an
 * accidental leak looks like (a support address, a default recipient, a
 * seeded test user) and far below any real directory.
 */
const EMAIL_DIRECTORY_THRESHOLD = 10;

/**
 * Files whose entire purpose is recording contributor identity. Emails here
 * are the point of the file, and they are already public in git history.
 */
const CREDIT_FILE = /(?:^|\/)(?:\.mailmap|AUTHORS|CONTRIBUTORS|CREDITS)(?:\.[a-z]+)?$|(?:^|\/)contributors?\//i;

const SENSITIVE_PII_FIELD = /\b(?:ssn|social_security|credit_card|card_number|bank_account|passport|national_id|driver_license)\b/i;
const PII_STORAGE_TYPE = /\b(?:varchar|text|string)\b/i;
const ENCRYPTION_ANNOTATION = /(?:\b(?:encrypted|encryption|encrypt)\s*[:=]\s*(?:true|(?:aes|gcm|kms|tde|yes|on)\b)|\b(?:ciphertext|tokeniz(?:e|ed|ation)|pgp_(?:sym|pub)_encrypt|kms|tde)\b|\bENCRYPTED\b)/i;
const QUOTED_ENCRYPTION_ANNOTATION = /\b(?:encrypted|encryption|encrypt)\s*[:=]\s*(['"])(?:aes|gcm|kms|tde|yes|on)\1\b/gi;
const STORAGE_CALL = /\b(?:addColumn|column|field|attribute)\s*\(/gi;
const STORAGE_PROPERTY = /\b(?:field|attribute|column)\b/i;
const STORAGE_OBJECT = /\b(?:field|attribute|column)\s*[:=]\s*\{/gi;

function removeComments(content) {
  let result = '';
  let quote = null;
  let escaped = false;
  let lineComment = false;
  let blockComment = false;

  for (let i = 0; i < content.length; i++) {
    const char = content[i];
    const next = content[i + 1];

    if (lineComment) {
      if (char === '\n') {
        lineComment = false;
        result += char;
      } else {
        result += ' ';
      }
      continue;
    }
    if (blockComment) {
      if (char === '*' && next === '/') {
        blockComment = false;
        result += '  ';
        i++;
      } else {
        result += char === '\n' ? '\n' : ' ';
      }
      continue;
    }
    if (quote) {
      result += char;
      if (escaped) {
        escaped = false;
      } else if (char === '\\') {
        escaped = true;
      } else if (char === quote) {
        quote = null;
      }
      continue;
    }
    if (char === "'" || char === '"' || char === '`') {
      quote = char;
      result += char;
      continue;
    }
    if ((char === '/' && next === '/') || (char === '-' && next === '-') || char === '#') {
      lineComment = true;
      result += '  ';
      if (char !== '#') i++;
      continue;
    }
    if (char === '/' && next === '*') {
      blockComment = true;
      result += '  ';
      i++;
      continue;
    }
    result += char;
  }
  return result;
}

function removeStringLiterals(content) {
  let result = '';
  let quote = null;
  let escaped = false;

  for (const char of content) {
    if (!quote) {
      if (char === "'" || char === '"' || char === '`') {
        quote = char;
        result += ' ';
      } else {
        result += char;
      }
      continue;
    }
    if (escaped) {
      escaped = false;
      result += ' ';
    } else if (char === '\\') {
      escaped = true;
      result += ' ';
    } else if (char === quote) {
      quote = null;
      result += ' ';
    } else {
      result += char === '\n' ? '\n' : ' ';
    }
  }
  return result;
}

function isOutsideString(content, end) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < end; i++) {
    const char = content[i];
    if (!quote) {
      if (char === "'" || char === '"' || char === '`') quote = char;
      continue;
    }
    if (escaped) {
      escaped = false;
    } else if (char === '\\') {
      escaped = true;
    } else if (char === quote) {
      quote = null;
    }
  }
  return quote === null;
}

function hasEncryptionAnnotation(text) {
  const withoutComments = removeComments(text);
  if (ENCRYPTION_ANNOTATION.test(removeStringLiterals(withoutComments))) return true;
  QUOTED_ENCRYPTION_ANNOTATION.lastIndex = 0;
  let match;
  while ((match = QUOTED_ENCRYPTION_ANNOTATION.exec(withoutComments)) !== null) {
    if (isOutsideString(withoutComments, match.index)) return true;
  }
  return false;
}

function findMatchingDelimiter(content, open, opening, closing) {
  let depth = 0;
  let quote = null;
  let escaped = false;

  for (let i = open; i < content.length; i++) {
    const char = content[i];
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\') {
        escaped = true;
      } else if (char === quote) {
        quote = null;
      }
      continue;
    }
    if (char === "'" || char === '"' || char === '`') {
      quote = char;
      continue;
    }
    if (char === opening) depth++;
    if (char === closing && --depth === 0) return i;
  }
  return -1;
}

function splitTopLevel(content, separator) {
  const parts = [];
  let start = 0;
  let depth = 0;
  let quote = null;
  let escaped = false;

  for (let i = 0; i < content.length; i++) {
    const char = content[i];
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\') {
        escaped = true;
      } else if (char === quote) {
        quote = null;
      }
      continue;
    }
    if (char === "'" || char === '"' || char === '`') {
      quote = char;
      continue;
    }
    if (char === '(' || char === '[' || char === '{') depth++;
    if (char === ')' || char === ']' || char === '}') depth--;
    if (char === separator && depth === 0) {
      parts.push({ text: content.slice(start, i), offset: start });
      start = i + 1;
    }
  }
  parts.push({ text: content.slice(start), offset: start });
  return parts;
}

export class PIIComplianceAgent extends BaseAgent {
  constructor() {
    super(
      'PIIComplianceAgent',
      'Detect PII exposure, privacy violations, and GDPR/CCPA compliance gaps',
      'config'
    );
  }

  async analyze(context) {
    const { files } = context;

    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.mjs', '.cjs', '.py', '.rb', '.php', '.go', '.java', '.sql'].includes(ext);
    });

    let findings = [];

    // ── 1. Scan code files with PII patterns ─────────────────────────────
    for (const file of codeFiles) {
      if (CREDIT_FILE.test(file)) continue;
      findings = findings.concat(this.scanFileWithPatterns(file, PATTERNS));
      findings = findings.concat(this._checkUnencryptedPiiStorage(file));
    }

    // ── 2. Collapse per-file email floods into one directory finding ─────
    findings = this._collapseEmailDirectories(findings);

    // ── 3. Check for missing data deletion endpoint (GDPR right to erasure)
    findings = findings.concat(this._checkDataDeletion(context));

    return findings;
  }

  /**
   * Detect sensitive storage declarations without letting an unrelated
   * encryption mention elsewhere in the file suppress the finding.
   *
   * The previous regex searched a variable-length window after the type and
   * used a negative lookahead. That made `ssn TEXT` appear safe when a later,
   * unrelated line mentioned `encrypt`. Declarations are now bounded to the
   * SQL field, ORM call, or property line that actually describes the field.
   */
  _checkUnencryptedPiiStorage(file) {
    const content = this.readFile(file);
    if (!content) return [];

    const declarations = [];
    const addDeclaration = (text, start) => {
      if (!SENSITIVE_PII_FIELD.test(text) || !PII_STORAGE_TYPE.test(text)) return;
      if (hasEncryptionAnnotation(text)) return;
      const trimmed = text.trimStart();
      declarations.push({ text: trimmed.trimEnd(), start: start + (text.length - trimmed.length) });
    };

    // SQL declarations are split at top-level commas so another column or a
    // later table option cannot influence the result for this field.
    const createTable = /\bCREATE\s+TABLE\b/gi;
    let tableMatch;
    while ((tableMatch = createTable.exec(content)) !== null) {
      const open = content.indexOf('(', tableMatch.index + tableMatch[0].length);
      if (open === -1) continue;
      const close = findMatchingDelimiter(content, open, '(', ')');
      if (close === -1) continue;
      for (const part of splitTopLevel(content.slice(open + 1, close), ',')) {
        const start = open + 1 + part.offset;
        addDeclaration(part.text, start);
      }
    }

    // ORM declarations can span lines and carry encryption options in an
    // object, so inspect the complete balanced call rather than one line.
    STORAGE_CALL.lastIndex = 0;
    let callMatch;
    while ((callMatch = STORAGE_CALL.exec(content)) !== null) {
      const open = content.indexOf('(', callMatch.index + callMatch[0].length - 1);
      if (open === -1) continue;
      const close = findMatchingDelimiter(content, open, '(', ')');
      if (close === -1) continue;
      addDeclaration(content.slice(callMatch.index, close + 1), callMatch.index);
      STORAGE_CALL.lastIndex = close + 1;
    }

    // Object-style declarations can span lines and carry metadata alongside
    // the field name and storage type, so keep the whole balanced object in
    // the same bounded scope as SQL and ORM declarations.
    STORAGE_OBJECT.lastIndex = 0;
    let objectMatch;
    while ((objectMatch = STORAGE_OBJECT.exec(content)) !== null) {
      const open = content.indexOf('{', objectMatch.index + objectMatch[0].length - 1);
      if (open === -1) continue;
      const close = findMatchingDelimiter(content, open, '{', '}');
      if (close === -1) continue;
      addDeclaration(content.slice(objectMatch.index, close + 1), objectMatch.index);
      STORAGE_OBJECT.lastIndex = close + 1;
    }

    // Preserve support for object-style declarations that fit on one line.
    let lineOffset = 0;
    for (const line of content.split('\n')) {
      if (STORAGE_PROPERTY.test(line)) addDeclaration(line, lineOffset);
      lineOffset += line.length + 1;
    }

    const sourceLines = content.split('\n');
    const seen = new Set();
    return declarations.flatMap(({ text, start }) => {
      const piiOffset = text.search(SENSITIVE_PII_FIELD);
      const absolute = start + Math.max(0, piiOffset);
      const before = content.slice(0, absolute);
      const line = before.split('\n').length;
      const column = absolute - before.lastIndexOf('\n');
      const key = `${line}:${column}`;
      if (seen.has(key)) return [];
      seen.add(key);

      const lineText = sourceLines[line - 1] || '';
      if (this.isSuppressed(lineText, 'high')) return [];

      const contextStart = Math.max(0, line - 4);
      const contextEnd = Math.min(sourceLines.length, line + 3);
      const finding = createFinding({
        file,
        line,
        column,
        severity: 'high',
        category: this.category,
        rule: 'PII_NO_ENCRYPTION_AT_REST',
        title: 'Privacy: PII Column Without Encryption',
        description: 'Database column storing sensitive PII (SSN, credit card, passport) without encryption-at-rest annotation.',
        matched: text,
        confidence: 'medium',
        cwe: 'CWE-311',
        owasp: 'A02:2021',
        fix: 'Encrypt sensitive PII columns at the application level or use database-level encryption.',
      });
      finding.codeContext = sourceLines.slice(contextStart, contextEnd).map((sourceLine, index) => ({
        line: contextStart + index + 1,
        text: sourceLine,
        highlight: contextStart + index === line - 1,
      }));
      return [finding];
    });
  }

  /**
   * Replace runs of PII_EMAIL_HARDCODED in a single file with one finding
   * describing the file as an address directory.
   *
   * Reporting a contributor map once, accurately, is more useful than
   * reporting it 1965 times: the reviewer's decision is about the file, not
   * about each address in it, and a flood at this scale buries every other
   * finding in the run.
   */
  _collapseEmailDirectories(findings) {
    const counts = new Map();
    for (const f of findings) {
      if (f.rule !== 'PII_EMAIL_HARDCODED') continue;
      counts.set(f.file, (counts.get(f.file) || 0) + 1);
    }

    const dirs = new Set(
      [...counts.entries()]
        .filter(([, n]) => n >= EMAIL_DIRECTORY_THRESHOLD)
        .map(([file]) => file)
    );
    if (dirs.size === 0) return findings;

    const kept = [];
    const emitted = new Set();

    for (const f of findings) {
      if (f.rule !== 'PII_EMAIL_HARDCODED' || !dirs.has(f.file)) {
        kept.push(f);
        continue;
      }
      if (emitted.has(f.file)) continue;
      emitted.add(f.file);

      const count = counts.get(f.file);
      kept.push(createFinding({
        file: f.file,
        line: f.line,
        severity: 'low',
        category: this.category,
        rule: 'PII_EMAIL_DIRECTORY',
        title: 'Privacy: File Contains an Email Address Directory',
        description: `${count} hardcoded email addresses in one file. This is an address directory (contributor credits, a mailing list, a seed fixture) rather than an accidental leak. Reported once instead of ${count} times.`,
        matched: `${count} email addresses`,
        confidence: 'low',
        cwe: 'CWE-312',
        owasp: 'A02:2021',
        fix: 'If this is a contributor or credits map, no action is needed — the addresses are already public in git history. If it is a real address list, move it out of source control.',
      }));
    }

    return kept;
  }

  /**
   * Check if the project has user data deletion capability (GDPR Article 17).
   */
  _checkDataDeletion(context) {
    const { files } = context;
    const findings = [];

    // Check if there are user models/routes
    const hasUserModel = files.some(f =>
      /(?:user|account|customer|member|profile)(?:\.model|\.schema|\.entity|Model|Schema)/i.test(f)
    );

    if (!hasUserModel) return findings;

    // Check if there's a delete user endpoint or function
    const hasDeleteEndpoint = files.some(f => {
      const content = this.readFile(f);
      if (!content) return false;
      return /(?:delete.*user|remove.*account|erase.*data|destroy.*profile|gdpr.*delete|data.*deletion|right.*erasure|forget.*me)/i.test(content);
    });

    if (!hasDeleteEndpoint) {
      findings.push(createFinding({
        file: 'project',
        line: 0,
        severity: 'medium',
        category: this.category,
        rule: 'PII_NO_DATA_DELETION',
        title: 'Privacy: No User Data Deletion Capability',
        description: 'Project has user models but no visible data deletion endpoint or function. GDPR Article 17 requires the ability to erase personal data on request.',
        matched: 'No delete/erase/destroy user endpoint found',
        confidence: 'low',
        cwe: 'CWE-359',
        owasp: 'A01:2021',
        fix: 'Implement a user data deletion endpoint (DELETE /api/users/:id or similar) that removes all PII from your systems.',
      }));
    }

    return findings;
  }
}

export default PIIComplianceAgent;
