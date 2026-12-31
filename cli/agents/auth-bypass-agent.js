/**
 * AuthBypassAgent
 * ================
 *
 * Detects authentication and authorization vulnerabilities:
 * JWT misconfig, missing auth middleware, CSRF, session flaws,
 * OAuth misconfig, cookie security, broken access control.
 */

import path from 'path';
import { BaseAgent, createFinding, isInsideJavaScriptNonCode } from './base-agent.js';

/** A call from its name to its closing bracket, across lines. */
function callText(source, start) {
  let depth = 0;
  for (let i = source.indexOf('(', start); i >= 0 && i < Math.min(source.length, start + 2000); i += 1) {
    if (source[i] === '(') depth += 1;
    else if (source[i] === ')' && --depth === 0) return source.slice(start, i + 1);
  }
  return source.slice(start, start + 2000);
}

const PATTERNS = [
  // ── JWT Issues ─────────────────────────────────────────────────────────────
  {
    rule: 'JWT_ALG_NONE',
    title: 'JWT Algorithm None Attack',
    regex: /algorithms?\s*:\s*\[?\s*['"]none['"]/gi,
    severity: 'critical',
    cwe: 'CWE-327',
    owasp: 'A02:2021',
    description: 'Accepting alg: "none" in JWT allows forging tokens without a signature.',
    fix: 'Explicitly set algorithms: ["RS256"] or ["ES256"]. Never accept "none".',
  },
  {
    rule: 'JWT_WEAK_SECRET',
    title: 'JWT Weak HMAC Secret',
    regex: /jwt\.sign\s*\([^)]{0,200}?,\s*['"][^'"]{1,15}['"]/g,
    severity: 'high',
    cwe: 'CWE-326',
    owasp: 'A02:2021',
    description: 'Short JWT secret (<16 chars) is vulnerable to brute-force. Use a strong random secret.',
    fix: 'Use a 256-bit (32+ char) random secret: require("crypto").randomBytes(32).toString("hex")',
  },
  {
    rule: 'JWT_NO_EXPIRY',
    title: 'JWT Without Expiration',
    regex: /\bjwt\.sign\s*\(/g,
    isCodeMatch: ({ source, sourceOffset }) => !/\bexpiresIn\b|\bexp\b/.test(callText(source, sourceOffset)),
    severity: 'medium',
    cwe: 'CWE-613',
    owasp: 'A07:2021',
    confidence: 'medium',
    description: 'JWTs without expiration never expire. Set a short expiresIn (15m-1h).',
    fix: 'Add { expiresIn: "15m" } to jwt.sign() options',
  },
  {
    rule: 'JWT_VERIFY_DISABLED',
    title: 'JWT Verification Disabled',
    langs: ['python'],
    regex: /\bjwt\.decode\s*\(/g,
    skipComments: true,
    // Reading a key id first is ordinary when the same file checks the token.
    isCodeMatch: ({ source, sourceOffset }) => {
      const off = /verify_signature["']?\s*[:=]\s*False|\bverify\s*=\s*False/;
      const own = (text) => text.slice(0, 400).split(/\n\s*\n/)[0];
      return off.test(own(source.slice(sourceOffset)))
        && !source.split(/\bjwt\.decode\s*\(/).slice(1).some((call) => !off.test(own(call)) && /algorithms\s*=/.test(own(call)));
    },
    severity: 'high',
    cwe: 'CWE-345',
    owasp: 'A07:2021',
    description: 'This reads the token without checking its signature, and nothing else in the file checks it. Anyone can write such a token.',
    fix: 'Pass the key and algorithms=["..."] to jwt.decode(), and leave verify_signature on',
  },
  {
    rule: 'JWT_VERIFY_DISABLED',
    title: 'JWT Verification Disabled',
    regex: /\bjwt\.decode\s*\(/g,
    // In JavaScript decode() never checks the signature. PyJWT's decode() does,
    // unless it is told not to.
    isCodeMatch: ({ source }) => {
      const python = /\b(?:import\s+jwt|from\s+jwt|from\s+jose|def\s+\w+\()/.test(source);
      return !python;
    },
    severity: 'high',
    cwe: 'CWE-345',
    owasp: 'A07:2021',
    confidence: 'medium',
    description: 'jwt.decode() does not verify the signature. Use jwt.verify() for authentication.',
    fix: 'Check the signature: jwt.verify(token, secret) in JavaScript, or drop the option that turns verification off in Python',
  },

  // ── Cookie Security ────────────────────────────────────────────────────────
  {
    rule: 'COOKIE_NO_HTTPONLY',
    title: 'Cookie Missing httpOnly Flag',
    // Requires an actual cookie-set operation. Matching the bare word "cookie"
    // near an option name fired on any code that merely discusses cookie
    // configuration: on Flask it flagged three keys of a config dict that sets
    // SESSION_COOKIE_HTTPONLY two lines below, and a docstring describing the
    // Domain parameter. 17 of Flask's 55 findings came from this one rule.
    // The lookahead has to be pinned to the start of the options, not left
    // floating after whichever attribute happened to match. Written the old
    // way, `{ httpOnly: true, secure: true, path: '/' }` matched on `path`
    // and then asked whether httpOnly appeared *after* `path` — it does not,
    // so a correctly configured cookie was reported as insecure. Anchoring
    // the check at the call opener asks about the whole options object.
    regex: /(?:res\.cookie|response\.cookie|setCookie|set_cookie|Set-Cookie\s*:)\s*[(:](?![^;\n]{0,200}httponly)[^;\n]{0,160}(?:secure|domain|path|maxAge|max-age)/gi,
    severity: 'medium',
    cwe: 'CWE-1004',
    owasp: 'A05:2021',
    confidence: 'medium',
    description: 'Cookies without httpOnly can be stolen via XSS. Set httpOnly: true.',
    fix: 'Add httpOnly: true to cookie options',
  },
  {
    rule: 'COOKIE_NO_SECURE',
    title: 'Cookie Missing secure Flag',
    regex: /(?:res\.cookie|setCookie)\s*\(/gi,
    isCodeMatch: ({ source, sourceOffset }) => {
      const call = callText(source, sourceOffset);
      return /httpOnly|domain/i.test(call) && !/\bsecure\b/i.test(call);
    },
    skipComments: true,
    severity: 'medium',
    cwe: 'CWE-614',
    owasp: 'A05:2021',
    confidence: 'medium',
    description: 'Cookies without secure flag are sent over HTTP. Set secure: true in production.',
    fix: 'Add secure: true to cookie options (ensures HTTPS-only transmission)',
  },
  {
    rule: 'COOKIE_SAMESITE_NONE',
    title: 'Cookie SameSite=None Without Secure',
    regex: /sameSite\s*:\s*['"]?none['"]?/gi,
    severity: 'high',
    cwe: 'CWE-1275',
    owasp: 'A05:2021',
    description: 'SameSite=None without Secure exposes cookies to CSRF. Set Secure with SameSite=None.',
    fix: 'Use sameSite: "strict" or "lax". If None is required, also set secure: true.',
  },

  // ── Session Security ───────────────────────────────────────────────────────
  {
    rule: 'SESSION_INSECURE_SECRET',
    title: 'Hardcoded Session Secret',
    regex: /session\s*\(\s*\{[^}]*secret\s*:\s*['"][^'"]{1,20}['"]/g,
    severity: 'high',
    cwe: 'CWE-798',
    owasp: 'A07:2021',
    description: 'Hardcoded short session secret is guessable. Use a strong random value from env.',
    fix: 'Use process.env.SESSION_SECRET with a 256-bit random value',
  },
  {
    rule: 'SESSION_NO_REGENERATE',
    title: 'Session Not Regenerated After Login',
    regex: /(?:login|authenticate|signIn)\s*(?:=|:)\s*(?:async\s+)?(?:function|\([^)]*\)\s*=>)/g,
    severity: 'medium',
    cwe: 'CWE-384',
    owasp: 'A07:2021',
    confidence: 'low',
    description: 'Sessions should be regenerated after login to prevent session fixation.',
    fix: 'Call req.session.regenerate() after successful authentication',
  },

  // ── CSRF ───────────────────────────────────────────────────────────────────
  {
    rule: 'CSRF_DISABLED',
    title: 'CSRF Protection Disabled',
    regex: /csrf\s*(?::\s*false|=\s*false|\.disable\(\))/gi,
    severity: 'high',
    cwe: 'CWE-352',
    owasp: 'A01:2021',
    description: 'CSRF protection is explicitly disabled. State-changing requests need CSRF tokens.',
    fix: 'Enable CSRF protection or use SameSite=Strict cookies',
  },

  // ── OAuth / OIDC ───────────────────────────────────────────────────────────
  {
    rule: 'OAUTH_NO_STATE',
    title: 'OAuth Missing State Parameter',
    // The alternation put the lookahead on the last branch only, so the first
    // two matched any mention of an authorize URL unconditionally — and the
    // lookahead itself, sitting after `.*`, could never fail anyway. Ask the
    // real question: an authorization URL being built with no state parameter
    // anywhere in its construction.
    regex: /(?:authorize_?url|authorization_endpoint|auth_uri)\s*[:=]\s*(?:f?["'`][^"'`\n]*(?:\?|&)(?!(?:[^"'`\n]*[?&])?state=)[^"'`\n]*["'`]|[^\n]{0,80}\.(?:format|join)\((?![^\n]{0,120}state))/gi,
    severity: 'high',
    cwe: 'CWE-352',
    owasp: 'A07:2021',
    confidence: 'low',
    description: 'OAuth without state parameter is vulnerable to CSRF. Include a random state value.',
    fix: 'Generate a random state parameter and verify it in the callback',
  },
  {
    rule: 'OAUTH_WILDCARD_REDIRECT',
    title: 'OAuth Permissive Redirect URI',
    regex: /redirect_uri\s*[:=]\s*['"]?\*/g,
    severity: 'critical',
    cwe: 'CWE-601',
    owasp: 'A07:2021',
    description: 'Wildcard redirect URI allows OAuth token theft via open redirect.',
    fix: 'Use exact redirect URIs. Never use wildcards in OAuth redirect configuration.',
  },

  // ── Password Security ──────────────────────────────────────────────────────
  {
    rule: 'WEAK_PASSWORD_HASH',
    title: 'Weak Password Hashing (MD5/SHA)',
    regex: /(?:createHash|hashlib\.)\s*\(\s*['"](?:md5|sha1|sha256)['"]\s*\).*(?:password|passwd)/gi,
    severity: 'critical',
    cwe: 'CWE-916',
    owasp: 'A02:2021',
    description: 'MD5/SHA are not suitable for password hashing. Use bcrypt, scrypt, or argon2.',
    fix: 'Use bcrypt.hash(password, 12) or argon2.hash(password)',
  },
  {
    rule: 'PLAINTEXT_PASSWORD_COMPARISON',
    title: 'Plaintext Password Comparison',
    regex: /(?:password|passwd)\s*(?:===?|==)\s*(?:req\.|request\.|body\.|query\.)/g,
    severity: 'critical',
    cwe: 'CWE-256',
    owasp: 'A02:2021',
    description: 'Comparing passwords in plaintext means they are stored unhashed. Hash passwords.',
    fix: 'Use bcrypt.compare(inputPassword, hashedPassword)',
  },

  // ── Missing Auth Checks ────────────────────────────────────────────────────
  {
    rule: 'BOLA_DIRECT_ID',
    title: 'Broken Object-Level Authorization (BOLA)',
    regex: /(?:findById|findOne|findUnique|findByPk)\s*\(\s*(?:req\.params|req\.query|ctx\.params)/g,
    severity: 'high',
    cwe: 'CWE-639',
    owasp: 'A01:2021',
    description: 'Fetching by user-supplied ID without ownership check enables BOLA/IDOR.',
    fix: 'Add ownership check: .findFirst({ where: { id: params.id, userId: session.user.id } })',
  },
  {
    rule: 'MASS_ASSIGNMENT',
    title: 'Mass Assignment Vulnerability',
    regex: /(?:\.create|\.update|\.insert)\s*\(\s*(?:req\.body|request\.body|ctx\.request\.body)/g,
    severity: 'high',
    cwe: 'CWE-915',
    owasp: 'A01:2021',
    description: 'Passing full request body to create/update enables mass assignment attacks.',
    fix: 'Destructure only allowed fields: const { name, email } = req.body; Model.create({ name, email })',
  },

  // ── Timing Attacks ─────────────────────────────────────────────────────────
  {
    rule: 'TIMING_ATTACK_COMPARISON',
    title: 'Timing Attack: String Comparison',
    // Comparing a secret against a sentinel is a presence check, not a
    // timing-sensitive comparison. `if token == None` and `if not secret ==
    // ""` are the two most common lines in any auth module and made up most of
    // the 79 hits on hermes-agent.
    // The whitespace has to live inside the lookahead. With `\s*` in front of
    // it the quantifier just backtracks to zero width and the lookahead then
    // inspects the space rather than the operand, which is why the first
    // version of this exclusion changed nothing.
    // A timing attack needs an attacker on one side of the comparison. Two
    // locally-held values checked for equality — `if new_token ==
    // self._anthropic_api_key`, cache and state bookkeeping — leak nothing to
    // anyone, and they were all 78 remaining hits on hermes-agent. Require one
    // side to be request-derived.
    regex: /(?:\b(?:req|request|headers?|params|query|body|input|provided|supplied|incoming|client|candidate|given)\b[\w.[\]'"-]*\s*(?:===?|!==?)\s*[\w.]*(?:apiKey|api_key|token|secret|signature|hmac)|(?:apiKey|api_key|token|secret|signature|hmac)[\w.]*\s*(?:===?|!==?)\s*[\w.[\]'"-]*\b(?:req|request|headers?|params|query|body|input|provided|supplied|incoming|client|candidate|given)\b)/gi,
    severity: 'medium',
    cwe: 'CWE-208',
    owasp: 'A02:2021',
    confidence: 'medium',
    description: 'Direct string comparison of secrets is vulnerable to timing attacks.',
    fix: 'Use crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))',
  },

  // ── Rate Limiting ──────────────────────────────────────────────────────────
  {
    rule: 'NO_RATE_LIMIT_LOGIN',
    title: 'No Rate Limiting on Authentication',
    // A link to /login is navigation, not an authentication endpoint. Require
    // a mutation route registration so presentational JSX cannot become a
    // medium-severity auth finding merely by containing an auth URL.
    regex: /\b(?:app|router|server|fastify)\s*\.\s*(?:post|put|patch|delete|all)\s*\(\s*['"]\/(?:[^'"`/\n]+\/)*(?:login|signin|auth|register|signup|reset-password)(?:\/[^'"`\n]*)?['"]\s*,/gi,
    langs: ['js'],
    skipComments: true,
    isCodeMatch: ({ source, sourceOffset }) => !isInsideJavaScriptNonCode(source, sourceOffset),
    severity: 'medium',
    cwe: 'CWE-307',
    owasp: 'A07:2021',
    confidence: 'low',
    description: 'Auth endpoints without rate limiting are vulnerable to brute-force attacks.',
    fix: 'Add rate limiting: express-rate-limit, @upstash/ratelimit, or Cloudflare rules',
  },

  // ── Weak Crypto ────────────────────────────────────────────────────────────
  {
    rule: 'WEAK_CRYPTO_MD5',
    title: 'Weak Cryptography: MD5',
    regex: /createHash\s*\(\s*['"]md5['"]\s*\)/gi,
    severity: 'medium',
    cwe: 'CWE-328',
    owasp: 'A02:2021',
    description: 'MD5 is cryptographically broken. Use SHA-256 or SHA-3 for integrity checks.',
    fix: 'Use createHash("sha256") instead of createHash("md5")',
  },
  {
    rule: 'WEAK_CRYPTO_SHA1',
    title: 'Weak Cryptography: SHA-1',
    regex: /createHash\s*\(\s*['"]sha1['"]\s*\)/gi,
    severity: 'medium',
    cwe: 'CWE-328',
    owasp: 'A02:2021',
    description: 'SHA-1 is collision-prone. Use SHA-256 or SHA-3.',
    fix: 'Use createHash("sha256") instead of createHash("sha1")',
  },
  {
    rule: 'WEAK_CRYPTO_ECB',
    title: 'Weak Cryptography: ECB Mode',
    regex: /\b(?:AES|DES)[\w.\-/ ]{0,20}ECB\b(?!_)|createCipheriv\s*\(\s*['"](?:aes-\d+-ecb|des-ecb)['"]/gi,
    severity: 'high',
    cwe: 'CWE-327',
    owasp: 'A02:2021',
    description: 'ECB mode leaks patterns in ciphertext. Use CBC or GCM mode.',
    fix: 'Use AES-256-GCM: createCipheriv("aes-256-gcm", key, iv)',
  },
  {
    rule: 'HARDCODED_CRYPTO_KEY',
    title: 'Hardcoded Encryption Key',
    regex: /createCipher(?:iv)?\s*\([^,]+,\s*['"][^'"]+['"]/g,
    severity: 'high',
    cwe: 'CWE-321',
    owasp: 'A02:2021',
    description: 'Hardcoded encryption key in source code. Load from environment variables.',
    fix: 'Use process.env.ENCRYPTION_KEY instead of hardcoded string',
  },
  {
    rule: 'WEAK_RANDOM',
    title: 'Insecure Random Number Generator',
    regex: /Math\.random\s*\(\s*\).*(?:token|secret|key|password|salt|nonce|csrf|session)/gi,
    severity: 'high',
    cwe: 'CWE-338',
    owasp: 'A02:2021',
    description: 'Math.random() is not cryptographically secure. Use crypto.randomBytes().',
    fix: 'Use crypto.randomBytes(32).toString("hex") or crypto.randomUUID()',
  },

  // ── Django/Flask Security ────────────────────────────────────────────────
  {
    rule: 'DJANGO_DEBUG_TRUE',
    title: 'Django: DEBUG = True',
    regex: /\bDEBUG\s*=\s*True\b/g,
    severity: 'high',
    cwe: 'CWE-215',
    owasp: 'A05:2021',
    description: 'Django DEBUG mode exposes stack traces, SQL queries, and settings to users.',
    fix: 'Set DEBUG = False in production. Use environment variable: DEBUG = os.getenv("DEBUG", "False") == "True"',
  },
  {
    rule: 'FLASK_SECRET_KEY_HARDCODED',
    title: 'Flask: Hardcoded Secret Key',
    regex: /app\.secret_key\s*=\s*['"][^'"]{1,30}['"]/g,
    severity: 'high',
    cwe: 'CWE-798',
    owasp: 'A07:2021',
    description: 'Flask secret key is hardcoded. Session cookies can be forged.',
    fix: 'Use os.environ.get("SECRET_KEY") with a 256-bit random value',
  },

  // ── TLS/SSL ────────────────────────────────────────────────────────────────
  {
    rule: 'TLS_REJECT_UNAUTHORIZED',
    skipComments: true,
    title: 'TLS Certificate Verification Disabled',
    regex: /NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"]?0['"]?/g,
    severity: 'critical',
    cwe: 'CWE-295',
    owasp: 'A02:2021',
    description: 'Disabling TLS verification exposes app to MITM attacks.',
    fix: 'Remove NODE_TLS_REJECT_UNAUTHORIZED=0. Use proper CA certificates.',
  },
  {
    rule: 'TLS_REJECT_UNAUTH_FALSE',
    title: 'TLS rejectUnauthorized: false',
    regex: /\brejectUnauthorized\s*:\s*false\b/g,
    severity: 'high',
    cwe: 'CWE-295',
    owasp: 'A02:2021',
    description: 'rejectUnauthorized: false disables TLS certificate checking.',
    fix: 'Remove rejectUnauthorized: false, or use a proper CA bundle',
  },
  {
    rule: 'TLS_VERIFY_FALSE_PYTHON',
    title: 'TLS verify=False (Python)',
    regex: /\brequests\.\w+\s*\([^)]*\bverify\s*=\s*False\b/g,
    severity: 'high',
    cwe: 'CWE-295',
    owasp: 'A02:2021',
    description: 'Python requests with verify=False disables SSL cert verification.',
    fix: 'Remove verify=False, or pass verify="/path/to/ca-bundle.crt"',
  },
];

export class AuthBypassAgent extends BaseAgent {
  constructor() {
    super('AuthBypassAgent', 'Detect authentication and authorization vulnerabilities', 'auth');
  }

  async analyze(context) {
    const { files } = context;
    const codeFiles = files.filter(f => {
      const ext = path.extname(f).toLowerCase();
      return ['.js', '.jsx', '.ts', '.tsx', '.mts', '.cts', '.mjs', '.cjs', '.py', '.rb', '.php', '.go'].includes(ext);
    });

    let findings = [];
    for (const file of codeFiles) {
      findings = findings.concat(this.scanFileWithPatterns(file, PATTERNS));
    }

    return findings;
  }
}

export default AuthBypassAgent;
