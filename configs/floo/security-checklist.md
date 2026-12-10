# Floo Security Checklist

**Complete this checklist before launching an app hosted on Floo.**

Floo runs production web apps with managed Postgres, sign-in for people and
agents, scheduled jobs, file storage, secrets and environment variables, and
logs, all managed through its MCP server and API. That makes the main risks
the familiar ones for agent-built apps: a leaked API key, an unauthenticated
route, a database query that forgets to scope rows to their owner, and a
secret that ends up in client code or logs.

**How to use this checklist:** work top to bottom before your first
production deploy, then re-run the Critical section whenever you add a route,
a table, a scheduled job, or a new agent integration. Items that do not apply
to your app (for example, file uploads) can be marked not applicable, but do
not skip an item silently: note why it does not apply.

---

## Critical: API Keys and MCP Access

### 1. [ ] `FLOO_KEY` is never in frontend code

Your Floo API key authenticates management access to your apps. Anyone who
has it can act on your Floo account through the API and MCP server, so treat
it like a root password for the app, not like a public client key.

```bash
# Scan your codebase
npx ship-safe scan .

# Or manually grep client code and build output
grep -r "FLOO_KEY" ./src ./public
grep -r "api.getfloo.com" ./src ./public
```

**`FLOO_KEY` should only exist in:**

- Your agent's or CI system's secret store, passed as an environment variable
- Server-side code that genuinely needs to call the Floo API
- Never in client bundles, mobile apps, or anything shipped to a browser
- Never behind a public env prefix such as `NEXT_PUBLIC_` or `VITE_`, which
  inlines the value into the client bundle at build time

### 2. [ ] MCP config references the key by environment variable, not by value

Floo's remote MCP server is at `https://api.getfloo.com/mcp` (Streamable
HTTP, OAuth or `Authorization: Bearer` with your Floo API key). A committed
MCP config should name the variable, never contain the key itself:

```json
{
  "mcpServers": {
    "floo": {
      "url": "https://api.getfloo.com/mcp",
      "headers": {
        "Authorization": "Bearer ${FLOO_KEY}"
      }
    }
  }
}
```

Why it matters: MCP config files are exactly the kind of file that gets
copied into repos, screenshots, and issue reports. A placeholder keeps the
config shareable and the key out of git history. If a real key ever lands in
a commit, rotate it; deleting the line does not remove it from history.

### 3. [ ] Agents get the least access they need, and writes are reviewed

An agent connected to Floo can deploy code, change environment variables,
and manage your app's resources. Before giving an agent that access:

- [ ] Use a separate key per environment, so a key used for a staging app
      cannot touch production
- [ ] Prefer OAuth sign-in where your MCP client supports it, so access is
      tied to a person and can be revoked per person
- [ ] Require human approval for destructive or customer-facing actions
      (deploys to production, deleting data, changing secrets) rather than
      letting the agent run them unattended
- [ ] Revoke keys and sessions for people and agents who no longer need
      access

### 4. [ ] No secrets in the repository

```bash
# .env files should be ignored, with only a placeholder template committed
grep -n "^\.env" .gitignore
git log --all --full-history -- .env
```

Commit a `.env.example` with variable names and placeholder values only.
Real values belong in Floo's secrets and environment variables for the app,
set through the MCP server or API, not in a file in the repo.

---

## Critical: Authentication and Authorization

### 5. [ ] Every non-public route checks sign-in on the server

Hiding a page in the UI is not access control. For each route that reads or
writes private data, verify the signed-in user on the server before touching
the database, and return an error (not empty data) when there is no session.

```typescript
// Server-side handler: check first, query second
const user = await getCurrentUser(request);
if (!user) {
  return new Response("Unauthorized", { status: 401 });
}
```

### 6. [ ] Database queries are scoped to the owner

Authentication says who the caller is; authorization says which rows they may
touch. Scope every query for user-owned data by the signed-in user's id, and
never trust an id sent by the client:

```sql
-- Good: the owner comes from the session, not the request body
SELECT * FROM documents WHERE id = $1 AND owner_id = $2;

-- Bad: any signed-in user can read any document by guessing its id
SELECT * FROM documents WHERE id = $1;
```

Why it matters: this is the most common serious bug in agent-built apps.
The route looks protected because it requires sign-in, but one user can
still read or modify another user's data by changing an id in the URL.

### 7. [ ] Admin and internal routes are not reachable by regular users

- [ ] Admin pages and API routes check an explicit admin role on the server
- [ ] Internal tools deployed on Floo require sign-in; they are on the
      public internet even if only your team knows the URL
- [ ] Test with a regular user account, not just while signed out

### 8. [ ] Auth endpoints are rate limited

Sign-in, sign-up, and password-reset endpoints should rate limit repeated
attempts per account and per IP address, so credential stuffing and account
enumeration are slowed down. Verify the behavior with a few failed attempts
before launch rather than assuming it is configured.

---

## High: Database Security

### 9. [ ] All queries are parameterized

```typescript
// Good: values are bound as parameters
await db.query("SELECT * FROM users WHERE email = $1", [email]);

// Bad: string interpolation is SQL injection waiting for an input
await db.query(`SELECT * FROM users WHERE email = '${email}'`);
```

This applies to agent-written code especially: search the codebase for
template literals and string concatenation inside query calls.

### 10. [ ] Database credentials stay server-side

Your app's Postgres connection details are secrets. They belong in Floo
environment variables read by server code only, never in client code, and
never in an error message returned to the browser.

### 11. [ ] Migrations and destructive changes are reviewed before deploy

- [ ] Read every migration an agent generates before it runs against
      production, looking for dropped tables or columns
- [ ] Confirm you have a way to restore data before a destructive change
- [ ] Deploy schema changes separately from unrelated feature changes, so a
      bad deploy is easy to identify and roll back

---

## High: Secrets, Environment, and Logs

### 12. [ ] Production secrets are set in Floo, not baked into the build

- [ ] Every variable in `.env.example` has a real value set for production
- [ ] No production secret is also used in local development or staging
- [ ] Rotating a secret means updating it in Floo and redeploying, and you
      have tested that flow once before you need it in an incident

### 13. [ ] Logs do not contain secrets or personal data

Review your app's logs on Floo after a test session and check that they do
not print API keys, session tokens, passwords, full request headers, or
personal data. Agent-written debug logging is a common source of all four.
Remove or redact debug output before launch.

### 14. [ ] Errors returned to users do not leak internals

Return generic error messages to clients. Stack traces, SQL errors, file
paths, and environment details belong in server logs, not in API responses,
where they help an attacker map your app.

---

## Medium: File Storage

### 15. [ ] Uploads are validated by type and size on the server

```typescript
const ALLOWED_TYPES = ["image/jpeg", "image/png", "image/webp"];
const MAX_BYTES = 5 * 1024 * 1024;

if (!ALLOWED_TYPES.includes(file.type) || file.size > MAX_BYTES) {
  return new Response("Invalid file", { status: 400 });
}
```

Client-side checks are a convenience; the server check is the control.
Never trust the file extension or the content type the client claims without
verifying the actual content where it matters.

### 16. [ ] Private files require authorization to download

Files in Floo storage that belong to a user should only be served after the
same ownership check as item 6. Do not make a bucket or file public just
because the URL is hard to guess; URLs leak through logs, referrers, and
screenshots.

---

## Medium: Scheduled Jobs

### 17. [ ] Scheduled jobs are idempotent and safe to re-run

A job that sends email, charges a card, or deletes data should tolerate
running twice (for example after a retry) without doing the work twice.
Use a processed-marker or a unique constraint on the thing being acted on.

### 18. [ ] Job triggers cannot be invoked by the public

If a job is triggered over HTTP, the endpoint must verify a secret or
signature before running, and reject unauthenticated calls. An open
"run cleanup now" endpoint is a denial-of-service and data-loss button.

---

## Medium: Deploy Checks

### 19. [ ] Pre-deploy scan is clean

```bash
npx ship-safe scan .
```

Run it before every production deploy, and in CI so a leaked key or unsafe
config fails the build instead of reaching Floo.

### 20. [ ] Security headers are set

If your app is a Next.js app, start from
[`configs/nextjs-security-headers.js`](../nextjs-security-headers.js) in
this repository. For other frameworks, set the equivalent headers
(Content-Security-Policy, X-Content-Type-Options, Referrer-Policy, and
frame protection) in your server or framework config.

### 21. [ ] Dependencies are current and audited

```bash
npm audit
```

Fix critical and high findings before launch, and re-check on a schedule:
agent-built apps often pin whatever version the agent first reached for.

---

## Quick Commands

```bash
# Scan for leaked keys and unsafe config
npx ship-safe scan .

# Find any place the Floo key or MCP endpoint leaked into client code
grep -rn "FLOO_KEY" ./src ./public
grep -rn "api.getfloo.com" ./src ./public

# Confirm .env is ignored and was never committed
git check-ignore .env
git log --all --full-history -- .env
```

---

## Testing Checklist

Before launch, test these scenarios against the deployed app:

1. [ ] Unauthenticated user cannot read private data
2. [ ] User A cannot read or modify User B's data by changing an id
3. [ ] A regular user cannot reach admin routes
4. [ ] File uploads are rejected if the type or size is wrong
5. [ ] A private file URL does not work for another user or while signed out
6. [ ] Repeated failed sign-ins are rate limited
7. [ ] A scheduled job run twice does not duplicate its effects
8. [ ] Logs from the test session contain no secrets or tokens

---

## Floo Security Resources

- [Floo MCP documentation](https://getfloo.com/docs/guides/mcp)

---

**Remember: Floo manages the hosting, database, auth, jobs, and storage, but
what your app does with them is still your responsibility.**

Run `npx ship-safe scan .` to check for leaked keys before every deploy.
