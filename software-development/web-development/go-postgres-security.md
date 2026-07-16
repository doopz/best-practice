# Go & PostgreSQL — Security & Code Quality Checklist

> **Standards covered:** OWASP Top 10 (2021) · MITRE ATT&CK · MITRE D3FEND · ACSC Essential Eight · ASD ISM (Guidelines for Software Development, Cryptography, Database Systems, System Monitoring) · Effective Go (go.dev/doc/effective_go) · CIS Controls v8
>
> **Context/assumptions:** Go 1.23+ backend (HTTP API and/or workers) · PostgreSQL 16 · containers · a cloud KMS/secrets manager is available. Frontend is covered separately in [typescript-nextjs-security.md](typescript-nextjs-security.md).
>
> Legend: `[ ]` = not done · `[x]` = complete · 🔴 Critical · 🟠 High · 🟡 Medium · 🟢 Low

---

## Guiding principle — simplicity is a security control

Every dependency, abstraction, and feature you add is attack surface you must now secure, patch, and understand. The cheapest vulnerability to fix is the code you never wrote.

- **Stdlib first.** Go's standard library covers HTTP, TLS, crypto, templating, and JSON. Reach for a dependency only when the stdlib genuinely can't do it.
- **Boring beats clever.** Effective Go's idioms exist because they make bugs visible. Code that surprises the reader will surprise the reviewer too — and hide the flaw.
- **Do the minimum that achieves the effect** — but treat every 🔴 item in this list as part of "the effect". Simplicity never means skipping a security control; it means implementing it the plainest way that works.

---

## Table of Contents

1. [Phase 1 — Code Quality & Effective Go](#phase-1--code-quality--effective-go)
2. [Phase 2 — Input Validation & Injection Prevention](#phase-2--input-validation--injection-prevention)
3. [Phase 3 — Authentication & Session Management](#phase-3--authentication--session-management)
4. [Phase 4 — Authorisation & Multi-Tenancy](#phase-4--authorisation--multi-tenancy)
5. [Phase 5 — Cryptography & Secrets](#phase-5--cryptography--secrets)
6. [Phase 6 — HTTP Server Hardening](#phase-6--http-server-hardening)
7. [Phase 7 — Outbound Requests & SSRF](#phase-7--outbound-requests--ssrf)
8. [Phase 8 — Files, Paths & Archives](#phase-8--files-paths--archives)
9. [Phase 9 — Concurrency Safety](#phase-9--concurrency-safety)
10. [Phase 10 — Error Handling & Information Disclosure](#phase-10--error-handling--information-disclosure)
11. [Phase 11 — Dependencies & Supply Chain](#phase-11--dependencies--supply-chain)
12. [Phase 12 — PostgreSQL Hardening](#phase-12--postgresql-hardening)
13. [Phase 13 — Logging, Monitoring & Audit](#phase-13--logging-monitoring--audit)
14. [Phase 14 — Build, Containers & CI/CD](#phase-14--build-containers--cicd)
15. [Phase 15 — Essential Eight & ISM Alignment](#phase-15--essential-eight--ism-alignment)

---

## Phase 1 — Code Quality & Effective Go

Security bugs hide in unclear code. This phase is Effective Go plus the tooling that enforces it — the foundation everything else sits on.

### 1.1 🔴 gofmt-clean code, enforced in CI

**Why:** Effective Go's first rule: formatting is decided by the machine, not debated by humans. Unformatted code is the easiest way to smuggle an odd-looking (or malicious) change past review.

**References:** Effective Go §Formatting · OWASP A04 Insecure Design

```bash
# CI gate — fails if any file is not gofmt-clean
test -z "$(gofmt -l .)"
```

- [ ] `gofmt` (or `gofumpt`) runs on save in every editor
- [ ] CI fails on unformatted files
- [ ] No custom formatting conventions layered on top

---

### 1.2 🔴 go vet + golangci-lint with security linters

**Why:** Static analysis catches the classes of bug humans skim past: unchecked errors, shadowed variables, unsafe integer conversions, SQL string building.

**References:** D3FEND (Application Hardening) · ISM Guidelines for Software Development · CIS Control 16.12

```yaml
# .golangci.yml — a small, high-signal set; resist piling on linters
linters:
  enable:
    - errcheck      # unchecked errors — the #1 Go bug source
    - gosec         # security: G101 creds, G115 int overflow, G304 path traversal…
    - staticcheck
    - govet
    - sqlclosecheck
    - bodyclose     # unclosed HTTP response bodies
    - noctx         # HTTP requests without context
```

- [ ] `golangci-lint run` is a blocking CI step
- [ ] `errcheck` and `gosec` enabled; zero suppressions without a comment justifying each
- [ ] `go vet ./...` clean

---

### 1.3 🔴 Follow Effective Go idioms

**Why:** These idioms are correctness features, not style. Each one below closes a real bug class.

**References:** Effective Go (all sections cited inline)

```go
// Errors are values — handle every one, immediately (§Errors)
f, err := os.Open(name)
if err != nil {
    return fmt.Errorf("open config: %w", err) // wrap with %w, add context
}
defer f.Close() // §Defer — cleanup next to acquisition, runs on every path

// Zero values are usable (§Data) — design types so the zero value is safe,
// e.g. a zero bytes.Buffer or sync.Mutex works; a zero "authenticated=true" must be impossible.

// The comma-ok idiom makes absence explicit (§Maps, §Type assertions)
v, ok := m[key]
if !ok { /* handle missing — never assume presence */ }

// Accept interfaces, return concrete types; keep interfaces small (§Interfaces)
type Signer interface {
    Sign(ctx context.Context, digest []byte) ([]byte, error)
}

// Don't panic (§Errors) — libraries return errors; panics are for programmer
// bugs only, and servers recover them at the request boundary (see 6.5).
```

- [ ] Errors wrapped with `%w` and context; checked with `errors.Is`/`errors.As`, never string matching
- [ ] No `panic` in library code; no naked `_ = err` discards without a comment
- [ ] `defer` used for all cleanup (files, rows, locks, response bodies)
- [ ] Names follow Effective Go: `MixedCaps`, getters without `Get`, single-method interfaces ending in `-er`
- [ ] Composition/embedding over inheritance-like hierarchies; no reflection where a type switch does

---

### 1.4 🟠 Small, testable packages with enforced boundaries

**Why:** A package that does one thing can be audited in one sitting. I/O-free core packages make security-critical logic (validation, calculation, encoding) exhaustively testable.

**References:** OWASP A04 · Effective Go §Names (package names)

- [ ] Domain/core packages are pure (no network, no filesystem, no globals); I/O lives at the edges
- [ ] Table-driven tests for all validation and encoding logic; golden files for wire formats
- [ ] `go test -race ./...` green in CI (see Phase 9)
- [ ] Test coverage tracked for security-critical packages (validation, authz, crypto call-sites)

---

## Phase 2 — Input Validation & Injection Prevention

### 2.1 🔴 Parameterised queries only — never build SQL from strings

**Why:** SQL injection remains the most destructive web vulnerability. pgx placeholders (or sqlc-generated code) make it structurally impossible.

**References:** OWASP A03 Injection · ATT&CK T1190 · CWE-89 · ISM Guidelines for Database Systems

```go
// ❌ WRONG — injectable
rows, _ := db.Query(ctx, "SELECT * FROM users WHERE email = '" + email + "'")

// ✅ CORRECT — pgx placeholder
rows, err := db.Query(ctx, "SELECT id, email FROM users WHERE email = $1", email)

// ✅ BEST — sqlc: queries are compiled, typed, and reviewed as SQL files
// (identifiers like table/column names can never come from user input;
// if you must vary them, map through a hard-coded allowlist)
```

- [ ] Every query uses `$n` placeholders or is sqlc-generated
- [ ] `grep -rn "Query(.*+\|Sprintf.*SELECT\|Sprintf.*INSERT" --include='*.go'` returns nothing unaudited
- [ ] Dynamic identifiers (sort columns etc.) resolved via a code-side allowlist map
- [ ] gosec G201/G202 (SQL string building) enabled

---

### 2.2 🔴 Validate all input at the boundary with strict JSON decoding

**Why:** Unknown fields, oversized bodies, and type-coerced values reach business logic silently unless you reject them at the edge.

**References:** OWASP A03 · CWE-20 · ISM Guidelines for Software Development (data input validation)

```go
func decodeJSON[T any](w http.ResponseWriter, r *http.Request, dst *T) error {
    r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB cap — DoS guard
    dec := json.NewDecoder(r.Body)
    dec.DisallowUnknownFields() // reject fields you didn't model
    if err := dec.Decode(dst); err != nil {
        return fmt.Errorf("decode request: %w", err)
    }
    if dec.More() {
        return errors.New("body must contain a single JSON object")
    }
    return nil
}

// Then validate values explicitly — allowlists, ranges, lengths:
if !slices.Contains(validStatuses, req.Status) { ... }
```

- [ ] `http.MaxBytesReader` on every request body
- [ ] `DisallowUnknownFields()` on every decoder
- [ ] Every field validated: length caps, allowlisted enums, range checks — before any use
- [ ] Validation errors name the field, never echo raw input back unescaped

---

### 2.3 🔴 No shell-outs with user data; exec.Command without a shell

**Why:** Command injection needs a shell to interpret metacharacters. `exec.Command` with fixed argv and no `sh -c` removes the interpreter entirely.

**References:** OWASP A03 · ATT&CK T1059 · CWE-78

```go
// ❌ WRONG — shell interprets ; | $() in filename
exec.Command("sh", "-c", "convert "+filename+" out.png")

// ✅ CORRECT — fixed binary, args passed as argv, never interpreted
cmd := exec.CommandContext(ctx, "convert", filename, "out.png")
```

- [ ] No `sh -c` / `bash -c` with any variable content
- [ ] Subprocess binaries referenced by absolute path or verified PATH
- [ ] Prefer a Go library over shelling out at all (simplicity: one less binary to sandbox)

---

### 2.4 🟠 html/template for any HTML output — never text/template

**Why:** `html/template` context-escapes automatically; `text/template` writes raw bytes and is an XSS generator when misused for HTML (including HTML email).

**References:** OWASP A03 · CWE-79

```go
// ❌ WRONG — no escaping
text/template: tmpl.Execute(w, userData)

// ✅ CORRECT — contextual auto-escaping
import "html/template"
tmpl := template.Must(template.New("page").Parse(src))
// template.HTML(...) casts bypass escaping — each use needs an audit
```

- [ ] `text/template` never renders HTML/emails containing user data
- [ ] Every `template.HTML`/`template.JS` cast individually justified
- [ ] JSON APIs set `Content-Type: application/json` and `X-Content-Type-Options: nosniff`

---

### 2.5 🟡 Safe integer conversions

**Why:** Silent truncation (`int64` → `int32`, `int` → `uint`) turns size checks and money calculations into bypasses. gosec G115 flags these.

```go
// ❌ WRONG — negative n becomes huge uint
size := uint32(n)

// ✅ CORRECT — check before converting
if n < 0 || n > math.MaxUint32 { return errRange }
size := uint32(n)
```

- [ ] gosec G115 enabled and clean
- [ ] Money handled in integer cents (or a decimal type) — never float64

---

## Phase 3 — Authentication & Session Management

### 3.1 🔴 Don't hand-roll auth — use a managed IdP or a proven library

**Why:** Password storage, MFA, recovery flows, and session fixation each have decades of failure modes. A managed IdP (or a mature library) buys them all at once — and is *simpler* than maintaining your own.

**References:** OWASP A07 · ATT&CK T1078 · Essential Eight (MFA) · ISM Guidelines for Authentication Hardening

- [ ] Auth delegated to a managed IdP (OIDC) or a proven library — custom flows only with a documented reason and review
- [ ] MFA available and **enforced** for admin/privileged roles; phishing-resistant (WebAuthn/passkeys) preferred, TOTP fallback, no SMS-only
- [ ] Step-up re-authentication for sensitive actions (credential changes, destructive ops, payout details)
- [ ] Email verification required before account is usable

---

### 3.2 🔴 Password and token storage

**Why:** A database dump must not become an account-takeover kit. Slow hashes for passwords; plain SHA-256 is fine for high-entropy random tokens (they can't be brute-forced).

**References:** OWASP A02 · ATT&CK T1110 · ISM Guidelines for Cryptography

```go
import "golang.org/x/crypto/argon2"   // passwords: argon2id (or bcrypt cost ≥ 12)

// API tokens: generate 32 random bytes, store only the SHA-256
tok := make([]byte, 32)
if _, err := rand.Read(tok); err != nil { return err } // crypto/rand — always
sum := sha256.Sum256(tok)
// store sum; show base64(tok) to the user exactly once
```

- [ ] Passwords hashed with argon2id or bcrypt (cost ≥ 12); never MD5/SHA-x
- [ ] API tokens/session IDs: ≥256 bits from `crypto/rand`, stored hashed, shown once
- [ ] All tokens have expiry; all revoked on password change
- [ ] Compromised-password check (HaveIBeenPwned k-anonymity) on set/change

---

### 3.3 🔴 Cookie and session hardening

**Why:** Session theft is account theft. Cookie flags and rotation are one-line defences against whole attack classes.

**References:** OWASP A07 · ATT&CK T1539 Steal Web Session Cookie

```go
http.SetCookie(w, &http.Cookie{
    Name:     "__Host-session",       // __Host- prefix: Secure, no Domain, Path=/
    Value:    sessionID,
    Path:     "/",
    Secure:   true,
    HttpOnly: true,                    // no JS access
    SameSite: http.SameSiteLaxMode,
    MaxAge:   int((2 * time.Hour).Seconds()),
})
```

- [ ] `Secure`, `HttpOnly`, `SameSite=Lax` (or `Strict`) on every auth cookie; `__Host-` prefix used
- [ ] Session ID rotated on login and privilege change; invalidated server-side on logout
- [ ] Absolute session lifetime and idle timeout enforced server-side
- [ ] Concurrent sessions listable and revocable by the user

---

### 3.4 🔴 Rate-limit authentication endpoints

**Why:** Unthrottled login = free credential stuffing. Limit per-identifier *and* per-IP; they defeat different attacks.

**References:** OWASP A07 · ATT&CK T1110.004 Credential Stuffing · D3FEND (Account Locking)

```go
import "golang.org/x/time/rate" // simplest correct option for a single instance
// multi-instance: counters in Postgres/Redis keyed by (email) and (ip)
```

- [ ] Login/reset/MFA endpoints limited (e.g. 5/min per email, 20/min per IP)
- [ ] 429 responses include `Retry-After`; failures return a uniform "invalid credentials" (no user enumeration)
- [ ] Lockout/limit events logged with identifier + IP (feeds Phase 13 alerting)

---

## Phase 4 — Authorisation & Multi-Tenancy

### 4.1 🔴 Authorise every request server-side, at one choke point

**Why:** Broken Access Control is OWASP #1. Scattered ad-hoc role checks are unauditable; a single middleware + policy layer is simpler and provable.

**References:** OWASP A01 · ATT&CK T1078 · CWE-284 · CIS Control 6

```go
// One place decides; handlers ask, never re-derive.
func (a *Authz) Can(ctx context.Context, actor Actor, action Action, res Resource) error

// Deny by default: routes opt IN to public, never out of auth.
mux.Handle("GET /health", public(healthHandler))
mux.Handle("GET /orders/{id}", authed(requireRole(RoleUser, ordersHandler)))
```

- [ ] Deny-by-default routing: unauthenticated routes are an explicit, short allowlist
- [ ] Object-level checks on every fetch-by-ID (IDOR): ownership/tenancy verified, not just role
- [ ] Authorisation decisions unit-tested per role × action matrix
- [ ] No client-supplied role/tenant/user IDs trusted — derive from the session, always

---

### 4.2 🔴 Postgres Row-Level Security as the tenant boundary

**Why:** Application-level `WHERE tenant_id = ?` fails the day someone forgets it once. RLS makes cross-tenant reads impossible at the database layer — defence in depth that removes an entire bug class.

**References:** OWASP A01 · ISM Guidelines for Database Systems · D3FEND (Access Mediation)

```sql
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders FORCE ROW LEVEL SECURITY;   -- applies even to table owner
CREATE POLICY tenant_isolation ON orders
    USING (tenant_id = current_setting('app.tenant_id')::uuid);
```

```go
// Every tenant-scoped query runs inside a wrapper that pins the tenant:
err := db.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
    // wrapper executed: SET LOCAL app.tenant_id = $1  (SET LOCAL = tx-scoped)
    return q.GetOrder(ctx, tx, orderID)
})
```

- [ ] RLS enabled + `FORCE` on every tenant table; policy included in the same migration that creates the table
- [ ] App connects as a role **without** `BYPASSRLS`; `SET LOCAL` (not `SET`) so the setting dies with the transaction
- [ ] A cross-tenant regression test (tenant A reads tenant B → zero rows) runs in CI and is extended with every new table
- [ ] Sequential IDs never exposed in URLs/APIs for tenant resources — UUIDs (enumeration resistance)

---

## Phase 5 — Cryptography & Secrets

### 5.1 🔴 Use the stdlib crypto correctly — never invent primitives

**Why:** Go's `crypto/*` is well-reviewed. Every hand-rolled construction (custom padding, ECB, unauthenticated CBC, `math/rand` keys) is a published break waiting to be found.

**References:** OWASP A02 · ISM Guidelines for Cryptography · ATT&CK T1600

```go
// Randomness: crypto/rand, never math/rand, for anything secret
key := make([]byte, 32)
if _, err := rand.Read(key); err != nil { ... }

// Symmetric encryption: AEAD only (AES-256-GCM or chacha20poly1305)
block, _ := aes.NewCipher(key)
gcm, _ := cipher.NewGCM(block)
ct := gcm.Seal(nonce, nonce, plaintext, additionalData) // fresh nonce per message

// Comparing secrets: constant time
if subtle.ConstantTimeCompare(gotMAC, wantMAC) != 1 { ... }
```

- [ ] `math/rand` never used for tokens, keys, nonces, IDs (gosec G404)
- [ ] AEAD modes only; no ECB/CBC-without-MAC; unique nonce per encryption
- [ ] TLS everywhere: `tls.Config{MinVersion: tls.VersionTLS12}`; `InsecureSkipVerify` banned (gosec G402)
- [ ] Secret comparison via `subtle.ConstantTimeCompare`

---

### 5.2 🔴 Keys live in KMS/HSM; secrets in a manager, never in code or git

**Why:** Git history is forever; environment files leak in backups and CI logs. KMS-held keys mean a stolen server image contains nothing signable.

**References:** OWASP A02 · ATT&CK T1552 Unsecured Credentials · Essential Eight · ISM Guidelines for Cryptography (key management)

```go
// Signing behind an interface — callers can't tell KMS from software key,
// and key material never enters application memory:
type Signer interface {
    Sign(ctx context.Context, digest []byte) ([]byte, error)
}
// KMS implementations satisfy crypto.Signer — use libraries that accept it.
```

- [ ] Private keys generated/imported into KMS/HSM as non-exportable; app code sees an alias, not the key
- [ ] Secrets from a secrets manager at runtime; `.env` files gitignored; `.env.example` has no real values
- [ ] gitleaks/trufflehog in pre-commit and CI; repo history scanned once
- [ ] Every KMS operation audit-logged (feeds Phase 13); rotation schedule documented

---

## Phase 6 — HTTP Server Hardening

### 6.1 🔴 Set server timeouts — the default http.Server has none

**Why:** A default `http.Server` will hold a Slowloris connection forever. Timeouts are the single cheapest DoS defence.

**References:** OWASP A05 · ATT&CK T1499 Endpoint DoS

```go
srv := &http.Server{
    Addr:              ":8443",
    Handler:           mux,
    ReadHeaderTimeout: 5 * time.Second,   // Slowloris guard
    ReadTimeout:       10 * time.Second,
    WriteTimeout:      30 * time.Second,
    IdleTimeout:       120 * time.Second,
    MaxHeaderBytes:    64 << 10,
}
```

- [ ] All four timeouts + `MaxHeaderBytes` set on every listener
- [ ] Per-request deadlines via `context` propagated to DB and downstream calls
- [ ] Graceful shutdown (`srv.Shutdown(ctx)`) on SIGTERM so in-flight requests finish

---

### 6.2 🔴 Security headers on every response

**Why:** Free, one-middleware protection against clickjacking, MIME sniffing, and referrer leakage.

**References:** OWASP A05 · CIS Control 9

```go
func securityHeaders(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        h := w.Header()
        h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        h.Set("X-Content-Type-Options", "nosniff")
        h.Set("X-Frame-Options", "DENY")
        h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
        h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'") // API default
        next.ServeHTTP(w, r)
    })
}
```

- [ ] Headers middleware first in the chain, applied to error responses too
- [ ] HSTS ≥ 2 years once HTTPS is stable; TLS 1.2+ only at the edge
- [ ] `Server`/version headers suppressed

---

### 6.3 🔴 CSRF protection for cookie-authenticated requests

**Why:** `SameSite=Lax` blocks most CSRF but not all (top-level POST navigations from subdomains, older clients). Cookie-auth'd state changes need an explicit check.

**References:** OWASP A01 · CWE-352

```go
// Simplest robust pattern for a JSON API: require a custom header the
// browser will never add cross-origin without CORS approval, and verify
// Sec-Fetch-Site / Origin server-side:
func csrfGuard(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        switch r.Method {
        case "GET", "HEAD", "OPTIONS":
            next.ServeHTTP(w, r)
            return
        }
        if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" && s != "none" {
            http.Error(w, "cross-site request rejected", http.StatusForbidden)
            return
        }
        if o := r.Header.Get("Origin"); o != "" && o != trustedOrigin {
            http.Error(w, "origin rejected", http.StatusForbidden)
            return
        }
        next.ServeHTTP(w, r)
    })
}
```

- [ ] Every state-changing, cookie-auth'd route behind the CSRF guard (bearer-token APIs are exempt by construction)
- [ ] Webhook endpoints exempted only with HMAC signature verification instead
- [ ] CORS: explicit origin allowlist, never `Access-Control-Allow-Origin: *` with credentials

---

### 6.4 🟠 Rate limiting and request caps on all endpoints

**Why:** Beyond auth (3.4): scraping, enumeration, and resource exhaustion hit every endpoint.

**References:** OWASP A04 · ATT&CK T1498 · D3FEND (Network Traffic Filtering)

- [ ] Global per-IP/per-token limits at the edge (LB/WAF) plus app-level limits on expensive routes
- [ ] Body caps (2.2), pagination caps (`limit ≤ 100`), and query timeouts on list endpoints
- [ ] 429s logged and dashboarded

---

### 6.5 🟠 Recover panics at the request boundary — and only there

**Why:** One nil-pointer must not kill the process (DoS), but a blanket recover deep in logic hides corruption. Recover once, log with stack, return 500.

**References:** Effective Go §Recover · OWASP A05

```go
func recoverer(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        defer func() {
            if p := recover(); p != nil {
                slog.Error("panic", "panic", p, "stack", string(debug.Stack()))
                http.Error(w, "internal error", http.StatusInternalServerError)
            }
        }()
        next.ServeHTTP(w, r)
    })
}
```

- [ ] Recover middleware outermost; identical pattern in every worker/goroutine entry point
- [ ] Panic response body is generic — stack goes to logs only

---

## Phase 7 — Outbound Requests & SSRF

### 7.1 🔴 Never fetch user-supplied URLs without an allowlist

**Why:** SSRF (OWASP A10) turns your server into a proxy into your VPC — cloud metadata endpoints (`169.254.169.254`) mint credentials.

**References:** OWASP A10 SSRF · ATT&CK T1552.005 Cloud Instance Metadata API

```go
// If a feature genuinely needs user URLs (webhooks, imports):
// 1. Parse and require https + allowlisted host, or
// 2. Resolve DNS and reject private/link-local/loopback ranges — at dial time,
//    inside DialContext, so DNS rebinding can't swap the IP after the check.
dialer := &net.Dialer{Control: func(network, address string, _ syscall.RawConn) error {
    host, _, _ := net.SplitHostPort(address)
    ip := net.ParseIP(host)
    if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
        return fmt.Errorf("dial to %s blocked", address)
    }
    return nil
}}
client := &http.Client{
    Timeout:   10 * time.Second, // http.DefaultClient has NO timeout — never use it
    Transport: &http.Transport{DialContext: dialer.DialContext},
    CheckRedirect: func(req *http.Request, via []*http.Request) error {
        if len(via) >= 3 { return errors.New("too many redirects") }
        return nil // redirects re-enter the guarded dialer
    },
}
```

- [ ] `http.DefaultClient` never used — every client has an explicit `Timeout`
- [ ] User-influenced fetches go through the IP-guarding dialer or a strict host allowlist
- [ ] Egress restricted at the network layer too (security groups / egress allowlist) — defence in depth
- [ ] Response size capped with `io.LimitReader` before reading

---

## Phase 8 — Files, Paths & Archives

### 8.1 🔴 Path traversal: contain all user-influenced paths

**Why:** `../../etc/passwd` in a filename reads or overwrites anything the process can touch.

**References:** OWASP A01 · CWE-22 · gosec G304

```go
// Go 1.24+: os.Root confines all operations to a directory — use it.
root, err := os.OpenRoot("/var/app/uploads")
f, err := root.Open(userName) // cannot escape /var/app/uploads

// Pre-1.24 fallback:
if !filepath.IsLocal(userName) { return errBadPath }
p := filepath.Join(baseDir, userName)
```

- [ ] All user-influenced file access via `os.Root` (or `filepath.IsLocal` + `Join`)
- [ ] Stored files renamed to random IDs — client-supplied names are display metadata only
- [ ] Archive extraction (zip-slip): every entry name checked with `filepath.IsLocal`, sizes capped, entry count capped

---

### 8.2 🟠 Upload validation and storage

**Why:** Unrestricted upload is remote-code-execution-by-mail. Validate content, not extension; store outside any executable/web-served path.

**References:** OWASP A04 · CWE-434

- [ ] Allowlist of content types verified by sniffing magic bytes (`http.DetectContentType`), not the filename
- [ ] Size caps enforced before buffering (`http.MaxBytesReader`)
- [ ] Stored in object storage/private disk; served back via an authorising handler with `Content-Disposition: attachment` + `nosniff`
- [ ] Malware scanning where documents are shared between users

---

## Phase 9 — Concurrency Safety

### 9.1 🔴 Race-free by construction; -race in CI

**Why:** Data races corrupt state unpredictably — including auth state. Effective Go: *"Do not communicate by sharing memory; share memory by communicating."*

**References:** Effective Go §Concurrency · OWASP A04

```go
// Prefer channels / errgroup over shared state + mutexes:
g, ctx := errgroup.WithContext(ctx)
for _, item := range items {
    g.Go(func() error { return process(ctx, item) }) // Go 1.22+: loop var is per-iteration
}
if err := g.Wait(); err != nil { ... }
```

- [ ] `go test -race ./...` green in CI, always
- [ ] Every goroutine has a defined exit: context cancellation, closed channel, or WaitGroup — no fire-and-forget
- [ ] Shared mutable state either owned by one goroutine (channel access) or guarded by one documented mutex
- [ ] TOCTOU-prone flows (balance checks, sequence allocation, uniqueness) enforced in the DB transaction, not in Go memory

---

## Phase 10 — Error Handling & Information Disclosure

### 10.1 🔴 Internal detail never reaches the client

**Why:** Stack traces, SQL errors, and file paths are reconnaissance gold (and sometimes leak data outright). Log rich, respond generic.

**References:** OWASP A05 · ATT&CK T1592 · CWE-209

```go
// ✅ one JSON error shape everywhere
func writeErr(w http.ResponseWriter, r *http.Request, err error, code int, public string) {
    slog.ErrorContext(r.Context(), "request failed", "err", err, "path", r.URL.Path)
    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(code)
    json.NewEncoder(w).Encode(map[string]string{"error": public}) // no err.Error()
}
```

- [ ] `err.Error()` never written to a response body; 4xx messages are hand-written, 5xx are generic
- [ ] Uniform 404 for "doesn't exist" and "not yours" (no resource-existence oracle)
- [ ] Debug/pprof endpoints (`/debug/pprof`) not exposed publicly — separate internal listener only
- [ ] **No silent failures:** every error is logged or returned — never both swallowed

---

## Phase 11 — Dependencies & Supply Chain

### 11.1 🔴 Minimal dependencies, verified and scanned

**Why:** Each module is a third party you now trust and patch (OWASP A06). Go's sumdb gives integrity for free; govulncheck tells you which CVEs you actually *call*.

**References:** OWASP A06 · ATT&CK T1195 Supply Chain Compromise · Essential Eight (Patch Applications) · D3FEND (Software Update)

```bash
govulncheck ./...       # call-graph-aware CVE scan — blocking in CI
go mod verify           # checksums vs go.sum
go mod tidy && git diff --exit-code go.mod go.sum
```

- [ ] Before adding any dependency: could the stdlib or 30 lines of our own code do this? (simplicity rule)
- [ ] `go.sum` committed; `GOFLAGS=-mod=readonly` in CI; `GONOSUMDB`/`GOPRIVATE` scoped to your own modules only
- [ ] `govulncheck` blocking in CI + scheduled weekly (catches new CVEs without a push)
- [ ] Dependabot/Renovate on; Go toolchain itself patched promptly (stdlib CVEs are real)
- [ ] New dependencies reviewed: maintenance activity, transitive pull-in, licence

---

## Phase 12 — PostgreSQL Hardening

### 12.1 🔴 Least-privilege roles

**Why:** An injected or compromised app must not be able to drop tables or read other databases.

**References:** OWASP A01 · ISM Guidelines for Database Systems · CIS Control 6

```sql
CREATE ROLE app_rw LOGIN PASSWORD :'pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA app TO app_rw;
-- migrations run as a separate, deploy-pipeline-only role that owns the schema
REVOKE ALL ON SCHEMA public FROM PUBLIC;
```

- [ ] App role: DML only, `NOBYPASSRLS`; migration role separate and CI-only
- [ ] TLS required on connections (`sslmode=verify-full`); DB not reachable from the internet
- [ ] `statement_timeout` and `idle_in_transaction_session_timeout` set for the app role
- [ ] Credentials from the secrets manager, rotated; never in connection-string literals in code

---

### 12.2 🔴 Migrations, backups, and recovery

**Why:** Backups are the last line against ransomware and your own bad migration — Essential Eight lists Regular Backups for a reason. An untested restore is a hope, not a backup.

**References:** Essential Eight (Regular Backups) · ATT&CK T1490 Inhibit System Recovery · ISM Guidelines for Database Systems

- [ ] Versioned, reviewed migrations (goose or similar); RLS policy ships in the same migration as the table (4.2)
- [ ] PITR + daily snapshots, copied cross-region/account; restore drill run quarterly and timed vs RTO
- [ ] Backups encrypted; backup credentials cannot be deleted by the app's cloud role
- [ ] Append-only/immutable tables (audit, financial events) have no UPDATE/DELETE grants at all

---

## Phase 13 — Logging, Monitoring & Audit

### 13.1 🔴 Structured logs, no secrets in them

**Why:** ISM's system-monitoring guidance and every incident response start here: you can't investigate what you didn't record — and logs full of tokens are themselves a breach.

**References:** OWASP A09 Security Logging & Monitoring Failures · ISM Guidelines for System Monitoring · D3FEND (Platform Monitoring)

```go
logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
slog.SetDefault(logger)

// Redact by type — secrets can't leak via %v if the type won't print:
type Secret string
func (Secret) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }
func (Secret) String() string       { return "[REDACTED]" }
```

- [ ] `slog` JSON everywhere; request ID/trace ID on every line
- [ ] Secret-bearing types implement `LogValue()`/`String()` redaction; a test asserts key material never appears in captured logs
- [ ] Security events logged: login success/fail, MFA events, role changes, token issuance, exports, admin access to user data
- [ ] Logs shipped off-host (SIEM) with retention ≥ 12 months; alerting on auth anomalies, 5xx spikes, rate-limit storms
- [ ] Audit trail for sensitive data is append-only and includes actor, action, object, timestamp, origin IP

---

## Phase 14 — Build, Containers & CI/CD

### 14.1 🔴 Reproducible, minimal, non-root images

**Why:** A static Go binary needs no OS in its container. `FROM scratch`/distroless removes shells, package managers, and 90% of CVE noise — simpler *and* safer.

**References:** OWASP A05/A08 · Essential Eight (Application Control — a distroless image is application control) · D3FEND (Execution Isolation)

```dockerfile
FROM golang:1.23 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /app ./cmd/api

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /app /app
USER nonroot
ENTRYPOINT ["/app"]
```

- [ ] Distroless/scratch base, `USER` non-root, read-only root filesystem in the runtime spec
- [ ] `-trimpath` builds; version/commit injected via `-ldflags -X`
- [ ] Images scanned (trivy/grype) and signed; deploys pull by digest, not tag
- [ ] CI uses short-lived OIDC-federated cloud credentials — no long-lived deploy keys
- [ ] Branch protection: reviews required, CI (lint, race tests, govulncheck, secret scan) blocking

---

## Phase 15 — Essential Eight & ISM Alignment

### 15.1 🟠 Map your controls to Essential Eight

**Why:** Australian buyers (and any government-adjacent customer) will ask. Most controls fall out of earlier phases — this item is the mapping and the gaps.

**References:** ACSC Essential Eight Maturity Model · ASD ISM

| Essential Eight control | Where it lands in this stack |
|---|---|
| Application control | Distroless images, no shell in prod (14.1) |
| Patch applications | govulncheck + Renovate + toolchain updates (11.1) |
| Configure macro settings | N/A for SaaS backend — mark as such |
| User application hardening | Frontend guide + security headers (6.2) |
| Restrict admin privileges | Separate admin realm, JIT elevation, least-priv DB roles (3.1, 12.1) |
| Patch operating systems | Managed/serverless runtimes or patched AMIs (14.1) |
| Multi-factor authentication | Enforced MFA, phishing-resistant first (3.1) |
| Regular backups | PITR + drills (12.2) |

- [ ] Self-assessment against the Essential Eight maturity model written down (target ML2 for SaaS)
- [ ] ISM guideline areas reviewed where handling government-adjacent data: Software Development, Cryptography, Database Systems, System Monitoring
- [ ] Gaps ticketed with owners — an honest "not yet" beats an unexamined "yes"
- [ ] Incident response plan exists: contacts, severity levels, notifiable-breach assessment steps (Privacy Act NDB: assess within 30 days), and a rehearsed comms template

---

## Summary — Standards Reference

| Phase | Primary standards |
|---|---|
| 1 Code quality | Effective Go · ISM Software Development |
| 2 Injection | OWASP A03 · CWE-89/78/79 |
| 3 AuthN | OWASP A07 · Essential Eight MFA · ISM Authentication Hardening |
| 4 AuthZ / tenancy | OWASP A01 · ISM Database Systems |
| 5 Crypto & secrets | OWASP A02 · ISM Cryptography · ATT&CK T1552 |
| 6 HTTP hardening | OWASP A05 · ATT&CK T1499 |
| 7 SSRF | OWASP A10 · ATT&CK T1552.005 |
| 8 Files | OWASP A01/A04 · CWE-22/434 |
| 9 Concurrency | Effective Go §Concurrency |
| 10 Disclosure | OWASP A05 · CWE-209 |
| 11 Supply chain | OWASP A06 · ATT&CK T1195 · Essential Eight Patching |
| 12 Postgres | ISM Database Systems · Essential Eight Backups |
| 13 Logging | OWASP A09 · ISM System Monitoring |
| 14 Build/CI | OWASP A08 · Essential Eight Application Control |
| 15 Alignment | Essential Eight · ASD ISM · Privacy Act NDB |

---

*Last updated: 2026-07 — Review when Go minor versions, OWASP Top 10, or the Essential Eight maturity model change.*
*Maintainer: —*
