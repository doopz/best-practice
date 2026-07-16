# TypeScript & Next.js — Security & UX Baseline Checklist

> **Standards covered:** OWASP Top 10 (2021) · MITRE ATT&CK · MITRE D3FEND · ACSC Essential Eight · ASD ISM (Guidelines for Software Development) · WCAG 2.2 AA · CIS Controls v8
>
> **Context/assumptions:** TypeScript (strict) · Next.js (App Router) · pnpm · talking to a separate API backend (see [go-postgres-security.md](go-postgres-security.md)). The backend owns authN/authZ/data; this guide covers what the frontend layer must add — and the UX baseline every application owes its users.
>
> Legend: `[ ]` = not done · `[x]` = complete · 🔴 Critical · 🟠 High · 🟡 Medium · 🟢 Low

---

## Guiding principle — simplicity is a security control

The npm ecosystem makes it effortless to add attack surface. Every package is a third party with publish rights into your build. Prefer the platform (fetch, FormData, Intl, CSS) and the framework's built-ins over another dependency; prefer server-rendered simplicity over client-side state machinery. Do the minimum that achieves the effect — with every 🔴 item counted as part of "the effect".

---

## Table of Contents

1. [Phase 1 — TypeScript Strictness & Code Quality](#phase-1--typescript-strictness--code-quality)
2. [Phase 2 — XSS & Output Handling](#phase-2--xss--output-handling)
3. [Phase 3 — Server/Client Boundary & Secrets](#phase-3--serverclient-boundary--secrets)
4. [Phase 4 — Auth Tokens, Cookies & CSRF](#phase-4--auth-tokens-cookies--csrf)
5. [Phase 5 — Input Validation at Every Server Entry](#phase-5--input-validation-at-every-server-entry)
6. [Phase 6 — Security Headers & CSP](#phase-6--security-headers--csp)
7. [Phase 7 — Dependencies & Supply Chain](#phase-7--dependencies--supply-chain)
8. [Phase 8 — Error Handling & Disclosure](#phase-8--error-handling--disclosure)
9. [Phase 9 — UX Baseline: Forms & Feedback](#phase-9--ux-baseline-forms--feedback)
10. [Phase 10 — UX Baseline: Accessibility (WCAG 2.2 AA)](#phase-10--ux-baseline-accessibility-wcag-22-aa)
11. [Phase 11 — UX Baseline: States, Performance & Trust](#phase-11--ux-baseline-states-performance--trust)

---

## Phase 1 — TypeScript Strictness & Code Quality

### 1.1 🔴 strict mode on, `any` banned

**Why:** The type checker is your cheapest static analysis. Every `any` is a hole through which a wrong shape — or attacker-controlled shape — flows unchecked into your logic.

**References:** OWASP A04 Insecure Design · ISM Guidelines for Software Development

```jsonc
// tsconfig.json
{
  "compilerOptions": {
    "strict": true,
    "noUncheckedIndexedAccess": true,   // arr[i] is T | undefined — as it truly is
    "noImplicitOverride": true,
    "exactOptionalPropertyTypes": true
  }
}
```

- [ ] `strict: true` + `noUncheckedIndexedAccess` in tsconfig
- [ ] ESLint: `@typescript-eslint/no-explicit-any` error; `eslint-plugin-react-hooks` on
- [ ] `pnpm tsc --noEmit` and `pnpm lint` blocking in CI
- [ ] External data (API responses, URL params, localStorage) never cast with `as` — parsed with a schema (Phase 5)

---

### 1.2 🟠 Make invalid states unrepresentable

**Why:** Discriminated unions turn "forgot to check" bugs — including auth-state bugs — into compile errors.

```ts
// ❌ WRONG — 4 booleans, 16 states, 3 meaningful
type Auth = { loading: boolean; user?: User; error?: string }

// ✅ CORRECT — exactly the states that exist
type Auth =
  | { status: 'loading' }
  | { status: 'authenticated'; user: User }
  | { status: 'anonymous' }
  | { status: 'error'; message: string }
```

- [ ] Union types over boolean flags for lifecycle/auth state
- [ ] `switch` over unions ends with an exhaustiveness check (`satisfies never`)
- [ ] No non-null assertions (`!`) on data whose absence is possible

---

## Phase 2 — XSS & Output Handling

### 2.1 🔴 Never bypass React's escaping

**Why:** React escapes by default — XSS in a React app almost always enters through the explicit escape hatches: `dangerouslySetInnerHTML`, `href` with a `javascript:` URL, or injecting into `<script>`/`<style>`.

**References:** OWASP A03 Injection · CWE-79 · ATT&CK T1059.007

```tsx
// ❌ WRONG
<div dangerouslySetInnerHTML={{ __html: comment.body }} />
<a href={userLink}>profile</a>              // javascript:alert(1) walks in

// ✅ CORRECT — render as text; sanitise only when HTML is the feature
<div>{comment.body}</div>
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(article.html) }} />

// ✅ URL scheme allowlist before any user-supplied href
const safeHref = /^https?:\/\//i.test(userLink) ? userLink : '#'
```

- [ ] `grep -rn "dangerouslySetInnerHTML" src/` — every hit is DOMPurify-sanitised or static content
- [ ] User-supplied URLs scheme-checked (`http(s):` only) before use in `href`/`src`/redirects
- [ ] No `eval`, `new Function`, or string-built `setTimeout`
- [ ] Server-rendered JSON embedded in HTML is serialised safely (framework default) — never string-concatenated into `<script>`

---

### 2.2 🔴 Validate redirect targets

**Why:** `?next=https://evil.example` after login is a phishing kit. Open redirects also launder URLs through your trusted domain.

**References:** OWASP A01 · CWE-601

```ts
// ✅ only relative, same-site paths survive
function safeNext(next: string | null): string {
  if (!next || !next.startsWith('/') || next.startsWith('//')) return '/dashboard'
  return next
}
```

- [ ] All redirect params restricted to same-site relative paths (reject `//`, `\\`, absolute URLs)
- [ ] External-redirect needs are an explicit allowlist

---

## Phase 3 — Server/Client Boundary & Secrets

### 3.1 🔴 Secrets never reach the client bundle

**Why:** Anything in client components, `NEXT_PUBLIC_*`, or props passed to client components ships to every visitor's browser. This is the most common Next.js leak.

**References:** OWASP A02 Cryptographic Failures · ATT&CK T1552 Unsecured Credentials

```ts
// server-only code: declare it, so an accidental client import fails the build
import 'server-only'

export async function getInvoice(id: string) {
  return fetch(`${process.env.API_URL}/invoices/${id}`, {
    headers: { Authorization: `Bearer ${process.env.API_SERVICE_TOKEN}` },
  })
}
```

- [ ] `server-only` package imported in every module touching secrets
- [ ] `NEXT_PUBLIC_` reviewed: nothing sensitive; everything else read via `process.env` server-side only
- [ ] Objects passed from Server → Client Components are explicit DTOs (pick fields), never whole DB/API records
- [ ] Secret scanning (gitleaks) in pre-commit and CI; `.env*` gitignored with a valueless `.env.example`

---

### 3.2 🔴 Authorise in every server entry point — middleware is not enough

**Why:** Next.js middleware can be bypassed (and has been, e.g. the 2025 `x-middleware-subrequest` CVE). Route Handlers, Server Actions, and data-fetching functions are each directly invokable endpoints and must each check auth.

**References:** OWASP A01 Broken Access Control · CWE-862

```ts
// Every Server Action / Route Handler starts the same way:
export async function deleteProject(id: string) {
  'use server'
  const session = await requireSession()          // throws/redirects if absent
  await requireCan(session, 'project:delete', id) // object-level check
  ...
}
```

- [ ] Every Route Handler and Server Action calls the session + permission check itself — no reliance on middleware or on "the button was hidden"
- [ ] Server Actions treat arguments as untrusted input (they are a public endpoint): validated per Phase 5
- [ ] Client-side route guards are UX only; the server re-checks everything

---

## Phase 4 — Auth Tokens, Cookies & CSRF

### 4.1 🔴 Tokens in httpOnly cookies — never localStorage

**Why:** localStorage is readable by any injected script: one XSS = stolen session, permanently. httpOnly cookies make token theft impossible from JS, shrinking XSS blast radius.

**References:** OWASP A07 · ATT&CK T1539 Steal Web Session Cookie · D3FEND (Credential Hardening)

```ts
cookies().set('__Host-session', token, {
  httpOnly: true,
  secure: true,
  sameSite: 'lax',
  path: '/',
  maxAge: 60 * 60 * 2,
})
```

- [ ] No tokens/JWTs in localStorage, sessionStorage, or non-httpOnly cookies
- [ ] `__Host-` prefix; `Secure`, `HttpOnly`, `SameSite=Lax` minimum
- [ ] Logout clears the cookie **and** revokes server-side
- [ ] Session expiry handled gracefully in UX (see 9.4)

---

### 4.2 🔴 CSRF covered for every state-changing route

**Why:** Cookie auth means the browser attaches credentials to forged requests. Next.js Server Actions have built-in origin checking; hand-written Route Handlers do not.

**References:** OWASP A01 · CWE-352

- [ ] State changes go through Server Actions (built-in origin check) or Route Handlers that verify `Origin`/`Sec-Fetch-Site` against the allowed host
- [ ] `serverActions.allowedOrigins` configured when behind proxies
- [ ] No GET handler ever mutates state

---

## Phase 5 — Input Validation at Every Server Entry

### 5.1 🔴 Parse, don't trust: schema-validate all external data

**Why:** Form data, JSON bodies, URL/search params, and webhook payloads are attacker-controlled. A schema at the boundary gives runtime safety *and* the TS type — one definition, both guarantees.

**References:** OWASP A03 · CWE-20 · ISM Guidelines for Software Development

```ts
import { z } from 'zod'

const CreateOrder = z.object({
  productId: z.string().uuid(),
  quantity: z.number().int().min(1).max(100),
  notes: z.string().max(500).optional(),
}).strict()                                  // unknown fields rejected

export async function POST(req: Request) {
  const parsed = CreateOrder.safeParse(await req.json())
  if (!parsed.success) return Response.json({ error: 'invalid input' }, { status: 400 })
  // parsed.data is now typed AND runtime-checked
}
```

- [ ] Every Route Handler / Server Action validates with a `.strict()` schema before any use
- [ ] Search params and route params validated too (they're user input)
- [ ] File uploads: size cap, magic-byte content check, random stored names — then handed to the backend's rules
- [ ] Webhooks verified by HMAC signature before parsing

---

## Phase 6 — Security Headers & CSP

### 6.1 🔴 CSP and companion headers on every response

**Why:** CSP is the browser-side backstop that makes an injected script inert. The rest are one-line defences against clickjacking, MIME confusion, and referrer leakage.

**References:** OWASP A05 Security Misconfiguration · D3FEND (Application Hardening) · CIS Control 9

```ts
// next.config.ts (nonce-based CSP via middleware is the stricter upgrade)
const securityHeaders = [
  { key: 'Content-Security-Policy',
    value: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://api.example.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'" },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
]
```

- [ ] CSP deployed (report-only first, then enforced); no `unsafe-eval`; third-party sources individually justified
- [ ] `frame-ancestors 'none'`, `base-uri 'self'`, `form-action 'self'` set
- [ ] HSTS ≥ 2 years; site is HTTPS-only
- [ ] Grade A on securityheaders.com / Mozilla Observatory

---

## Phase 7 — Dependencies & Supply Chain

### 7.1 🔴 Few, pinned, audited packages

**Why:** npm supply-chain attacks (event-stream, ua-parser-js, polyfill.io) ship malware straight into builds. The strongest defence is having fewer dependencies at all.

**References:** OWASP A06 Vulnerable & Outdated Components · ATT&CK T1195 · Essential Eight (Patch Applications)

```bash
pnpm audit --audit-level=high        # blocking in CI
pnpm licenses list                   # licence sanity check
```

- [ ] Before `pnpm add`: can the platform or ~30 lines of our own code do this? (simplicity rule)
- [ ] `pnpm-lock.yaml` committed; CI installs with `--frozen-lockfile`
- [ ] `pnpm audit` blocking in CI + weekly schedule; Renovate/Dependabot on
- [ ] No install scripts from untrusted packages (`pnpm` blocks by default — keep the allowlist tiny)
- [ ] Third-party scripts (analytics, widgets) loaded with SRI hashes or self-hosted; none on auth/payment pages

---

## Phase 8 — Error Handling & Disclosure

### 8.1 🔴 Users get helpful errors; attackers get nothing

**Why:** Stack traces and framework error pages leak paths, versions, and query text. But over-terse errors are a UX failure — the user still needs to know *what to do next*.

**References:** OWASP A05 · CWE-209

```tsx
// app/error.tsx — catches render errors, shows recovery, hides internals
'use client'
export default function Error({ reset }: { error: Error; reset: () => void }) {
  return (
    <div role="alert">
      <h2>Something went wrong on our side.</h2>
      <p>Your work is safe. Try again, or contact support with code {errId}.</p>
      <button onClick={reset}>Try again</button>
    </div>
  )
}
```

- [ ] `error.tsx` + `global-error.tsx` boundaries present; no default framework error page in production
- [ ] API error bodies from the backend passed through only if they're user-safe messages; raw errors logged, not shown
- [ ] Every error message tells the user: what happened, whether their data is safe, what to do next
- [ ] An error reference ID links the user-visible message to server logs

---

## Phase 9 — UX Baseline: Forms & Feedback

The security phases protect users' data; this phase and the next two protect their time and trust. These are the minimum any application owes its users.

### 9.1 🔴 Forms: validate inline, never lose input

**Why:** Losing a user's half-completed form is the fastest way to lose the user. Late, vague, or destructive validation reads as hostility.

**References:** WCAG 3.3 (Input Assistance)

- [ ] Inline validation on blur/submit with the message next to the field, stating how to fix it (not just "invalid")
- [ ] Submitted values preserved on every error — server-rendered errors included
- [ ] Submit buttons disable + show progress during requests; double-submit is impossible
- [ ] `autocomplete` attributes set (`email`, `name`, `current-password`, `new-password`, `one-time-code`) — free UX and password-manager support
- [ ] Labels always visible (no placeholder-as-label); required fields marked; input types correct (`inputmode`, `type=email`)
- [ ] Paste never blocked — especially in password and OTP fields

---

### 9.2 🔴 Destructive actions are guarded and recoverable

**Why:** Confirmation is not enough — users click through dialogs. Recoverability (undo, soft delete, grace periods) is the real safety net.

- [ ] Destructive actions require confirmation that names the object ("Delete *invoice #1042*?")
- [ ] Irreversible bulk/critical deletions require typed confirmation or a delay + undo window
- [ ] Soft delete with a retention window wherever the domain allows
- [ ] The dangerous option is never the default focus/primary button

---

### 9.3 🟠 Every action gets a response

**Why:** Silence after a click means the user clicks again, doubts the product, or both.

- [ ] Success feedback for every mutation (toast/inline confirmation, and the UI reflects the new state)
- [ ] Optimistic updates roll back visibly on failure with a retry affordance
- [ ] Long operations (>2 s) show progress and can be safely navigated away from

---

### 9.4 🟠 Session expiry doesn't destroy work

**Why:** Security controls (short sessions, 3.x/4.x) must not translate into lost user work — or users will fight the control.

- [ ] Expired session on a form page: input preserved through re-auth (or drafts autosaved)
- [ ] Re-auth happens in place (dialog/redirect-and-return), landing the user back where they were
- [ ] A warning appears before timeout with a "stay signed in" action (WCAG 2.2.1 Timing Adjustable)

---

## Phase 10 — UX Baseline: Accessibility (WCAG 2.2 AA)

### 10.1 🔴 Keyboard and screen-reader operability

**Why:** Accessibility is a legal requirement in many markets (and for AU government buyers), and every accessibility fix improves UX for everyone. Inaccessible auth or forms lock real users out entirely.

**References:** WCAG 2.2 AA · EN 301 549 · Disability Discrimination Act 1992 (AU)

- [ ] Everything operable by keyboard alone; focus visible at all times; no focus traps
- [ ] Semantic HTML first (`button`, `nav`, `main`, `label for`) — ARIA only where HTML can't express it
- [ ] Focus managed on route change and in dialogs (trap inside, return on close, `Esc` closes)
- [ ] Form errors announced (`aria-describedby` + `role="alert"`); status changes use live regions
- [ ] Images have meaningful `alt` (or empty `alt=""` when decorative)

---

### 10.2 🟠 Visual accessibility

- [ ] Text contrast ≥ 4.5:1 (3:1 for large text/UI components); colour never the only signal
- [ ] Layout works at 200% zoom and 320 px width; touch targets ≥ 24×24 px (WCAG 2.5.8)
- [ ] `prefers-reduced-motion` respected for animations
- [ ] Automated checks (axe/Playwright) in CI + a manual keyboard/screen-reader pass per release

---

## Phase 11 — UX Baseline: States, Performance & Trust

### 11.1 🟠 Design the four states of every view

**Why:** Every data view has loading, empty, error, and populated states. Shipping only the populated one means users routinely meet an unfinished product.

- [ ] Loading: skeletons/spinners that don't shift layout (CLS ≈ 0)
- [ ] Empty: explains what belongs here and offers the first action — never a blank region
- [ ] Error: per Phase 8 — what happened, is data safe, what next
- [ ] Slow/offline: requests time out to a message, not an infinite spinner

---

### 11.2 🟠 Performance is UX (and availability)

**References:** Core Web Vitals

- [ ] Core Web Vitals budgets in CI (LCP < 2.5 s, INP < 200 ms, CLS < 0.1)
- [ ] Images via the framework's image optimisation; fonts self-hosted with `font-display: swap`
- [ ] Client JS budgeted — server components by default, client components only where interactivity demands (simplicity rule again)

---

### 11.3 🟡 Trust signals

- [ ] Times shown in the user's locale/timezone with unambiguous formats (or explicit UTC labels)
- [ ] Money, ABNs, references formatted correctly and copy-pastable
- [ ] Privacy policy, terms, and support contact reachable from every page footer
- [ ] What the system did on the user's behalf is visible (activity/audit views) — transparency is a feature

---

## Summary — Standards Reference

| Phase | Primary standards |
|---|---|
| 1 TS strictness | OWASP A04 · ISM Software Development |
| 2 XSS/output | OWASP A03 · CWE-79/601 |
| 3 Server boundary | OWASP A01/A02 · ATT&CK T1552 |
| 4 Cookies/CSRF | OWASP A07 · ATT&CK T1539 · CWE-352 |
| 5 Validation | OWASP A03 · CWE-20 |
| 6 Headers/CSP | OWASP A05 · CIS Control 9 |
| 7 Supply chain | OWASP A06 · ATT&CK T1195 · Essential Eight |
| 8 Disclosure | OWASP A05 · CWE-209 |
| 9–11 UX baseline | WCAG 2.2 AA · Core Web Vitals |

---

*Last updated: 2026-07 — Review when Next.js majors, OWASP Top 10, or WCAG revisions land.*
*Maintainer: —*
