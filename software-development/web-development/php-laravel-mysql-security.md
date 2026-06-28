# PHP Laravel & MySQL — Exhaustive Security Checklist

> **Frameworks covered:** OWASP Top 10 (2021) · MITRE ATT&CK · MITRE D3FEND · Essential Eight (ACSC) · Defence in Depth · CIS Controls v8 · NIST CSF · PSR-12 / Laravel Coding Standards
>
> **Stack:** PHP 8.2+ · Laravel 11 · MySQL 8 · Nginx · Docker
>
> Legend: `[ ]` = not done · `[x]` = complete · 🔴 Critical · 🟠 High · 🟡 Medium · 🟢 Low

---

## Table of Contents

1. [Phase 1 — Secure Development & Code Quality](#phase-1--secure-development--code-quality)
2. [Phase 2 — Authentication & Session Management](#phase-2--authentication--session-management)
3. [Phase 3 — Authorisation & Access Control](#phase-3--authorisation--access-control)
4. [Phase 4 — Injection Prevention & Input Handling](#phase-4--injection-prevention--input-handling)
5. [Phase 5 — Output Encoding & XSS Prevention](#phase-5--output-encoding--xss-prevention)
6. [Phase 6 — Secrets & Configuration Management](#phase-6--secrets--configuration-management)
7. [Phase 7 — Transport Security & HTTP Hardening](#phase-7--transport-security--http-hardening)
8. [Phase 8 — File Upload & Storage Security](#phase-8--file-upload--storage-security)
9. [Phase 9 — Dependency & Supply Chain Security](#phase-9--dependency--supply-chain-security)
10. [Phase 10 — Infrastructure & Server Hardening](#phase-10--infrastructure--server-hardening)
11. [Phase 11 — MySQL Database Hardening](#phase-11--mysql-database-hardening)
12. [Phase 12 — Logging, Monitoring & Alerting](#phase-12--logging-monitoring--alerting)
13. [Phase 13 — CI/CD Pipeline Security](#phase-13--cicd-pipeline-security)
14. [Phase 14 — Essential Eight Controls](#phase-14--essential-eight-controls)
15. [Phase 15 — Defence in Depth](#phase-15--defence-in-depth)
16. [Phase 16 — Penetration Testing & Vulnerability Scanning](#phase-16--penetration-testing--vulnerability-scanning)
17. [Phase 17 — Incident Response & Recovery](#phase-17--incident-response--recovery)

---

## Phase 1 — Secure Development & Code Quality

### 1.1 🔴 Use PHP 8.2+ with strict types

**Why:** Strict types prevent type coercion bugs that can lead to authentication bypass and logic flaws. PHP 8.2+ removes deprecated dynamic properties that masked injection vectors.

**References:** PSR-12 · OWASP A04 Insecure Design · CIS Control 16

```php
<?php
declare(strict_types=1);

namespace App\Services;

class PaymentService
{
    public function charge(int $amount, string $currency): bool
    {
        // strict_types prevents "1abc" being silently cast to 1
        return $this->gateway->charge($amount, $currency);
    }
}
```

- [ ] `declare(strict_types=1);` is the first line in every PHP file
- [ ] PHP version pinned to 8.2+ in `composer.json` (`"php": "^8.2"`)
- [ ] `php -v` confirms production runtime matches

---

### 1.2 🔴 Enforce PSR-12 coding standards with Laravel Pint

**Why:** Consistent code style makes security-relevant deviations (missing auth checks, raw queries) visually obvious during review.

**References:** PSR-1 · PSR-12 · OWASP A05 Security Misconfiguration

```bash
# Install Pint
composer require laravel/pint --dev

# Run on entire codebase
./vendor/bin/pint

# Check only (CI mode — exits non-zero on violations)
./vendor/bin/pint --test
```

```json
// pint.json
{
    "preset": "laravel",
    "rules": {
        "strict_types_declaration": true,
        "declare_strict_types": true,
        "no_unused_imports": true
    }
}
```

- [ ] Pint runs as a blocking step in CI
- [ ] `pint.json` enforces `strict_types_declaration`
- [ ] Pre-commit hook runs `./vendor/bin/pint --test`

---

### 1.3 🔴 Static analysis with PHPStan at level 9

**Why:** PHPStan at level 9 catches null-dereferences, type mismatches, and dead code that manual review misses. Level 9 includes bleeding-edge checks.

**References:** D3FEND D3-SAST · OWASP A03 Injection · CIS Control 16.12

```bash
composer require phpstan/phpstan phpstan/extension-installer --dev
composer require nunomaduro/larastan --dev
```

```neon
# phpstan.neon
includes:
    - ./vendor/nunomaduro/larastan/extension.neon

parameters:
    paths:
        - app
    level: 9
    checkMissingIterableValueType: true
    checkGenericClassInNonGenericObjectType: true
    ignoreErrors: []
```

```bash
./vendor/bin/phpstan analyse --memory-limit=512M
```

- [ ] PHPStan runs at level 9 (or minimum level 8) in CI
- [ ] Zero ignored errors without documented justification
- [ ] Larastan extension installed for Laravel-aware analysis

---

### 1.4 🟠 Mandatory code review with security checklist

**Why:** Peer review catches logic flaws, missing authorisation checks, and hardcoded secrets before they reach production.

**References:** D3FEND D3-CLSA · OWASP A01 · CIS Control 16

```markdown
<!-- .github/pull_request_template.md -->
## Security Review Checklist
- [ ] No secrets, API keys, or passwords in code
- [ ] All user inputs validated with Form Requests
- [ ] No raw DB queries without parameterised bindings
- [ ] New routes have auth middleware applied
- [ ] File uploads validated for type, size, and content
- [ ] No `{!! !!}` on user-controlled data in Blade
- [ ] Authorisation checked in every controller method
- [ ] No `dd()`, `dump()`, `var_dump()` left in code
```

- [ ] PR template exists with security checklist
- [ ] Minimum 2 approvals required before merge
- [ ] Branch protection rules enforce review requirement
- [ ] Auto-assign security team member on files matching `Auth*`, `Payment*`, `Admin*`

---

### 1.5 🟠 Git pre-commit hooks for security gates

**Why:** Stops secrets, debug code, and dangerous functions from ever reaching the repository.

**References:** OWASP A02 Crypto Failures · T1552 Unsecured Credentials · D3FEND D3-SCM

```bash
# Install pre-commit
pip install pre-commit

# .pre-commit-config.yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.18.0
    hooks:
      - id: gitleaks

  - repo: local
    hooks:
      - id: no-debug-code
        name: Block debug functions
        language: pygrep
        entry: "(dd\(|dump\(|var_dump\(|print_r\(|die\(|exit\()"
        types: [php]
        
      - id: no-raw-queries
        name: Warn on raw DB queries
        language: pygrep
        entry: "DB::statement\(|DB::unprepared\("
        types: [php]
```

- [ ] `pre-commit` installed and `.pre-commit-config.yaml` committed
- [ ] Gitleaks blocks commits containing secrets
- [ ] Debug function detection active
- [ ] Pre-commit runs in CI as a separate verification step

---

## Phase 2 — Authentication & Session Management

### 2.1 🔴 Use Laravel Fortify for authentication scaffold

**Why:** Rolling your own auth is the leading cause of authentication vulnerabilities. Fortify implements secure defaults maintained by the Laravel team.

**References:** OWASP A07 Identification & Auth Failures · T1078 Valid Accounts · D3FEND D3-PE

```bash
composer require laravel/fortify
php artisan vendor:publish --provider="Laravel\Fortify\FortifyServiceProvider"
```

```php
// config/fortify.php
return [
    'features' => [
        Features::registration(),
        Features::resetPasswords(),
        Features::emailVerification(),
        Features::updateProfileInformation(),
        Features::updatePasswords(),
        Features::twoFactorAuthentication([
            'confirm' => true,
            'confirmPassword' => true,
        ]),
    ],
    'limiters' => [
        'login' => 'login',     // Rate limiter name
    ],
];
```

- [ ] Fortify (or Breeze with Livewire/Inertia) used as auth scaffold
- [ ] Custom auth controllers not used unless audited
- [ ] Email verification enabled and enforced on protected routes

---

### 2.2 🔴 Password hashing with bcrypt cost ≥12

**Why:** bcrypt with cost 12 makes offline dictionary attacks computationally prohibitive. Lower costs (default 10) can be cracked faster with modern GPUs.

**References:** OWASP A02 · T1110 Brute Force · D3FEND D3-PE · Essential Eight

```php
// config/hashing.php
return [
    'driver' => 'bcrypt',
    'bcrypt' => [
        'rounds' => env('BCRYPT_ROUNDS', 12),  // Never below 10; prefer 12+
    ],
    // For new apps consider Argon2id:
    // 'driver' => 'argon2id',
];
```

```php
// Creating a user — always use Hash facade, never md5/sha1
use Illuminate\Support\Facades\Hash;

$user = User::create([
    'email'    => $request->email,
    'password' => Hash::make($request->password),  // bcrypt cost 12 applied
]);

// Verifying password
if (Hash::check($request->password, $user->password)) {
    // Authenticated
}

// Detect if rehash needed (after cost increase)
if (Hash::needsRehash($user->password)) {
    $user->update(['password' => Hash::make($request->password)]);
}
```

- [ ] `BCRYPT_ROUNDS=12` set in production `.env`
- [ ] No MD5, SHA1, or SHA256 used for password storage
- [ ] Password rehash on login when cost increases
- [ ] Argon2id considered for new applications

---

### 2.3 🔴 Enforce multi-factor authentication (MFA)

**Why:** MFA is the single highest-impact control against account takeover. ACSC Essential Eight mandates MFA for all remote access.

**References:** OWASP A07 · T1078 · D3FEND D3-MFA · Essential Eight MFA Control

```php
// app/Http/Middleware/RequireTwoFactor.php
namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;

class RequireTwoFactor
{
    public function handle(Request $request, Closure $next)
    {
        $user = $request->user();

        if ($user && ! $user->hasEnabledTwoFactorAuthentication()) {
            return redirect()->route('two-factor.setup')
                ->with('warning', 'You must enable two-factor authentication.');
        }

        return $next($request);
    }
}
```

```php
// routes/web.php — enforce 2FA on admin routes
Route::middleware(['auth', 'verified', 'require.2fa'])
    ->prefix('admin')
    ->group(function () {
        Route::resource('users', AdminUserController::class);
    });
```

- [ ] TOTP-based 2FA enabled via Fortify
- [ ] 2FA enforced (not optional) for admin and privileged users
- [ ] Recovery codes stored securely (encrypted in DB)
- [ ] Backup codes shown only once, hashed in storage

---

### 2.4 🔴 Session hardening

**Why:** Session fixation and hijacking are common attack vectors when session IDs are predictable, long-lived, or transmitted insecurely.

**References:** OWASP A07 · T1539 Steal Web Session Cookie · T1550 Use Alternate Auth Material

```php
// config/session.php
return [
    'driver'          => env('SESSION_DRIVER', 'redis'),   // Never 'file' in production
    'lifetime'        => env('SESSION_LIFETIME', 120),      // 2 hours max
    'expire_on_close' => false,
    'encrypt'         => true,                              // Encrypt session payload
    'secure'          => env('SESSION_SECURE_COOKIE', true),// HTTPS only
    'http_only'       => true,                              // Not accessible via JS
    'same_site'       => 'lax',                             // CSRF protection
];
```

```php
// Regenerate session ID on login (prevents session fixation)
// Laravel Fortify does this automatically, but verify:
Auth::login($user);
$request->session()->regenerate();   // New session ID issued

// Invalidate on logout
$request->session()->invalidate();
$request->session()->regenerateToken();
```

- [ ] Session driver set to `redis` or `database` (not `file`) in production
- [ ] `SESSION_ENCRYPT=true` in environment
- [ ] Session lifetime ≤120 minutes
- [ ] `secure`, `http_only`, `same_site=lax` cookies configured
- [ ] Session ID regenerated on login and privilege escalation

---

### 2.5 🔴 Brute-force protection and account lockout

**Why:** Without rate limiting, attackers can attempt millions of password combinations. Laravel's throttle middleware provides built-in protection.

**References:** OWASP A07 · T1110.001 Password Guessing · D3FEND D3-AL

```php
// app/Http/Kernel.php — register rate limiter
protected $middlewareGroups = [
    'web' => [
        \Illuminate\Routing\Middleware\ThrottleRequests::class.':web',
    ],
];
```

```php
// app/Providers/RouteServiceProvider.php
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Support\Facades\RateLimiter;

RateLimiter::for('login', function (Request $request) {
    return [
        Limit::perMinute(5)->by($request->input('email')),        // 5 per email
        Limit::perMinute(20)->by($request->ip()),                  // 20 per IP
    ];
});

RateLimiter::for('api', function (Request $request) {
    return Limit::perMinute(60)->by($request->user()?->id ?: $request->ip());
});
```

```php
// routes/web.php
Route::post('/login', [AuthenticatedSessionController::class, 'store'])
    ->middleware('throttle:login');
```

- [ ] Login route rate-limited to ≤5 attempts per minute per email
- [ ] IP-based rate limiting as secondary layer
- [ ] Exponential backoff or CAPTCHA after repeated failures
- [ ] Lockout events logged with user email and IP

---

### 2.6 🟠 API token management with Sanctum

**Why:** Long-lived API tokens without expiry are equivalent to plaintext passwords. Token rotation limits the blast radius of a compromise.

**References:** OWASP A07 · T1528 Steal Application Access Token · Laravel Sanctum docs

```php
// app/Http/Controllers/Api/TokenController.php
public function store(Request $request): JsonResponse
{
    $request->validate(['device_name' => 'required|string|max:255']);

    $token = $request->user()->createToken(
        name: $request->device_name,
        abilities: ['read'],                        // Scoped abilities
        expiresAt: now()->addDays(30),             // Always set expiry
    );

    return response()->json(['token' => $token->plainTextToken]);
}

// Revoke all tokens on password change
public function changePassword(Request $request): void
{
    $request->user()->tokens()->delete();           // Invalidate all existing tokens
    $request->user()->update(['password' => Hash::make($request->new_password)]);
}
```

```php
// Protect routes with token abilities
Route::middleware(['auth:sanctum', 'abilities:admin'])->group(function () {
    Route::delete('/users/{user}', [UserController::class, 'destroy']);
});
```

- [ ] All Sanctum tokens have explicit `expiresAt` set
- [ ] Token abilities scoped to minimum required
- [ ] All tokens revoked on password change
- [ ] Token rotation schedule documented (max 90 days)

---

## Phase 3 — Authorisation & Access Control

### 3.1 🔴 Define all permissions using Gates and Policies

**Why:** Ad-hoc role checks scattered across controllers are impossible to audit. Centralised Gates and Policies provide a single authorisation layer.

**References:** OWASP A01 Broken Access Control · T1078 · D3FEND D3-UAC

```php
// app/Policies/PostPolicy.php
namespace App\Policies;

use App\Models\Post;
use App\Models\User;

class PostPolicy
{
    public function viewAny(User $user): bool
    {
        return true;
    }

    public function view(User $user, Post $post): bool
    {
        return $user->id === $post->user_id || $user->hasRole('admin');
    }

    public function update(User $user, Post $post): bool
    {
        return $user->id === $post->user_id;
    }

    public function delete(User $user, Post $post): bool
    {
        return $user->id === $post->user_id || $user->hasRole('admin');
    }
}
```

```php
// app/Http/Controllers/PostController.php
public function update(Request $request, Post $post): RedirectResponse
{
    $this->authorize('update', $post);  // Throws 403 if unauthorised

    $post->update($request->validated());
    return redirect()->route('posts.show', $post);
}

// In Blade templates
@can('delete', $post)
    <button>Delete</button>
@endcan
```

- [ ] Every model has a corresponding Policy
- [ ] Policies registered in `AuthServiceProvider`
- [ ] No bare `if ($user->role === 'admin')` checks in controllers
- [ ] `$this->authorize()` called in every non-read-only controller method

---

### 3.2 🔴 Role-based access control with Spatie Permission

**Why:** A proven, tested RBAC library prevents the subtle bugs that emerge from custom role systems, including privilege escalation through role assignment.

**References:** OWASP A01 · CIS Control 6 · D3FEND D3-UAC

```bash
composer require spatie/laravel-permission
php artisan vendor:publish --provider="Spatie\Permission\PermissionServiceProvider"
php artisan migrate
```

```php
// database/seeders/RoleSeeder.php
use Spatie\Permission\Models\Role;
use Spatie\Permission\Models\Permission;

Role::create(['name' => 'admin']);
Role::create(['name' => 'editor']);
Role::create(['name' => 'viewer']);

Permission::create(['name' => 'delete posts']);
Permission::create(['name' => 'publish posts']);

Role::findByName('admin')->givePermissionTo(Permission::all());
Role::findByName('editor')->givePermissionTo(['publish posts']);
```

```php
// routes/web.php
Route::middleware(['auth', 'role:admin'])->group(function () {
    Route::resource('admin/users', AdminUserController::class);
});

Route::middleware(['auth', 'permission:publish posts'])->group(function () {
    Route::post('posts/{post}/publish', [PostController::class, 'publish']);
});
```

- [ ] Spatie Laravel Permission installed and configured
- [ ] Roles seeded with minimum required permissions (least privilege)
- [ ] Role assignment itself protected (only admins can assign roles)
- [ ] Permission cache cleared on role changes

---

### 3.3 🔴 Scope all Eloquent queries to authenticated user

**Why:** Insecure Direct Object References (IDOR) occur when users can access other users' records by guessing IDs.

**References:** OWASP A01 · T1087 Account Discovery · CWE-284

```php
// ❌ WRONG — any authenticated user can access any order
public function show(Order $order): View
{
    return view('orders.show', compact('order'));
}

// ✅ CORRECT — scope to authenticated user
public function show(Order $order): View
{
    $this->authorize('view', $order);   // Policy checks ownership
    return view('orders.show', compact('order'));
}

// ✅ CORRECT — use global scope for extra safety
// app/Models/Order.php
protected static function booted(): void
{
    static::addGlobalScope('owned', function (Builder $builder) {
        if (Auth::check()) {
            $builder->where('user_id', Auth::id());
        }
    });
}
```

- [ ] All resource controllers call `$this->authorize()` before returning data
- [ ] No `Model::find($id)` without ownership check
- [ ] Global scopes applied to multi-tenant models
- [ ] Route model binding used (auto-resolves and 404s on miss)

---

### 3.4 🔴 Never expose internal IDs in URLs

**Why:** Sequential integer IDs allow enumeration attacks. UUID or Hashids prevent ID guessing and information disclosure.

**References:** OWASP A01 · T1087 · CWE-200 Information Exposure

```php
// database/migrations/create_orders_table.php
Schema::create('orders', function (Blueprint $table) {
    $table->id();
    $table->uuid('public_id')->unique()->default(DB::raw('(UUID())'));
    // ...
});
```

```php
// app/Models/Order.php
use Illuminate\Database\Eloquent\Concerns\HasUuids;

class Order extends Model
{
    use HasUuids;                           // Laravel 9+ built-in UUID trait

    protected $primaryKey = 'uuid';        // Use UUID as route key
    public $incrementing = false;
    protected $keyType = 'string';

    public function getRouteKeyName(): string
    {
        return 'uuid';                     // Route model binding uses UUID
    }
}
```

```php
// routes/web.php — UUID in URL, not integer
Route::get('/orders/{order:uuid}', [OrderController::class, 'show']);
// URL: /orders/550e8400-e29b-41d4-a716-446655440000
// Not: /orders/42
```

- [ ] UUIDs or hashed IDs used in all public-facing URLs
- [ ] Integer PKs never exposed in API responses
- [ ] Route model binding resolves by UUID
- [ ] Database indexes on UUID columns for performance

---

### 3.5 🟠 Principle of least privilege for MySQL users

**Why:** If the application DB user has SUPER or DROP privileges, an SQL injection or compromised app account can destroy the entire database.

**References:** OWASP A01 · T1078.003 Cloud Accounts · D3FEND D3-UAC · CIS Control 6

```sql
-- Create dedicated application user with minimum privileges
CREATE USER 'laravel_app'@'%' IDENTIFIED BY 'STRONG_RANDOM_PASSWORD';

-- Grant only what the app needs
GRANT SELECT, INSERT, UPDATE, DELETE ON app_production.* TO 'laravel_app'@'%';

-- For migrations (separate user, used only by artisan migrate)
CREATE USER 'laravel_migrate'@'localhost' IDENTIFIED BY 'ANOTHER_STRONG_PASSWORD';
GRANT ALL PRIVILEGES ON app_production.* TO 'laravel_migrate'@'localhost';

-- Never grant these to the app user:
-- GRANT DROP, CREATE, ALTER, GRANT OPTION ...

FLUSH PRIVILEGES;
```

```env
# .env.production
DB_USERNAME=laravel_app
DB_PASSWORD=STRONG_RANDOM_PASSWORD
# Separate migration credentials stored in secrets manager
```

- [ ] App DB user has SELECT, INSERT, UPDATE, DELETE only
- [ ] No DROP, CREATE, ALTER, SUPER privileges for app user
- [ ] Migration user separate and only accessible from deploy pipeline
- [ ] DB password is 32+ random characters
- [ ] DB user cannot connect from public internet (bind-address restricted)

---

## Phase 4 — Injection Prevention & Input Handling

### 4.1 🔴 Use Eloquent ORM exclusively — no raw query concatenation

**Why:** SQL injection is the most destructive web vulnerability. Eloquent's query builder uses PDO parameterised statements by default, preventing all injection.

**References:** OWASP A03 Injection · T1190 Exploit Public-Facing Application · CWE-89

```php
// ❌ WRONG — SQL injection vulnerability
$users = DB::select("SELECT * FROM users WHERE email = '{$email}'");

// ❌ WRONG — still injectable
$users = DB::select("SELECT * FROM users WHERE role = " . $role);

// ✅ CORRECT — Eloquent (parameterised automatically)
$users = User::where('email', $email)->get();

// ✅ CORRECT — Raw query with bindings
$users = DB::select('SELECT * FROM users WHERE email = ? AND active = ?', [
    $email,
    true,
]);

// ✅ CORRECT — Named bindings
$users = DB::select('SELECT * FROM users WHERE role = :role', [
    'role' => $role,
]);

// ✅ CORRECT — whereRaw with bindings
$orders = Order::whereRaw('total > ? AND status = ?', [100, 'pending'])->get();
```

- [ ] `grep -rn "DB::select\|DB::statement\|DB::unprepared" app/` returns zero results or each is audited
- [ ] No string interpolation in any DB query
- [ ] All `whereRaw()`, `orderByRaw()`, `selectRaw()` use binding arrays
- [ ] PHPStan rule blocks raw query concatenation

---

### 4.2 🔴 Validate all input with typed Form Requests

**Why:** Controller-level validation prevents malformed, oversized, or malicious data from ever reaching business logic or the database.

**References:** OWASP A03 · OWASP A04 · CWE-20 Improper Input Validation

```php
// app/Http/Requests/CreateUserRequest.php
namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rules\Password;

class CreateUserRequest extends FormRequest
{
    public function authorize(): bool
    {
        return $this->user()->can('create', User::class);
    }

    public function rules(): array
    {
        return [
            'name'     => ['required', 'string', 'min:2', 'max:100', 'regex:/^[\pL\s\-]+$/u'],
            'email'    => ['required', 'string', 'email:rfc,dns', 'max:254', 'unique:users'],
            'password' => ['required', 'confirmed', Password::min(12)
                ->mixedCase()
                ->numbers()
                ->symbols()
                ->uncompromised()],             // Checks HaveIBeenPwned API
            'role'     => ['required', 'string', 'in:viewer,editor'],  // Allowlist
        ];
    }

    public function messages(): array
    {
        return [
            'email.unique' => 'An account with this email already exists.',
        ];
    }
}

// app/Http/Controllers/UserController.php
public function store(CreateUserRequest $request): RedirectResponse
{
    // $request->validated() contains ONLY whitelisted, validated fields
    User::create($request->validated());
    return redirect()->route('users.index');
}
```

- [ ] Every non-trivial route has a dedicated Form Request class
- [ ] `$request->all()` never used — always `$request->validated()`
- [ ] Mass assignment uses `$fillable` (not `$guarded = []`)
- [ ] Password rules include `->uncompromised()` check

---

### 4.3 🔴 CSRF protection on all state-changing routes

**Why:** CSRF allows attackers to forge requests on behalf of authenticated users, performing actions they didn't intend.

**References:** OWASP A01 · T1185 Browser Session Hijacking · CWE-352

```php
// app/Http/Middleware/VerifyCsrfToken.php
class VerifyCsrfToken extends Middleware
{
    // Only exclude webhooks that use HMAC signature verification
    protected $except = [
        'webhooks/stripe',      // Verified by Stripe-Signature header
        'webhooks/github',      // Verified by X-Hub-Signature-256 header
    ];
}
```

```blade
{{-- All forms must include @csrf --}}
<form method="POST" action="{{ route('posts.store') }}">
    @csrf
    @method('POST')
    {{-- ... --}}
</form>
```

```php
// Webhook controllers must verify HMAC signature instead
// app/Http/Controllers/Webhooks/StripeController.php
public function handle(Request $request): Response
{
    $signature = $request->header('Stripe-Signature');

    try {
        $event = Webhook::constructEvent(
            $request->getContent(),
            $signature,
            config('services.stripe.webhook_secret')
        );
    } catch (SignatureVerificationException $e) {
        abort(400, 'Invalid signature');
    }

    // Process event...
}
```

- [ ] `VerifyCsrfToken` middleware active on all web routes
- [ ] `@csrf` token in every HTML form
- [ ] CSRF exceptions documented and verified with HMAC or IP allowlist
- [ ] SPA applications use Sanctum's cookie-based CSRF

---

### 4.4 🔴 Disable dangerous PHP functions

**Why:** Functions like `exec`, `shell_exec`, and `system` allow command injection if any user-controlled data reaches them — even indirectly.

**References:** OWASP A03 · T1059.004 Unix Shell · CWE-78 OS Command Injection

```ini
; /etc/php/8.2/fpm/conf.d/99-security.ini
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source,pcntl_exec,dl,phpinfo

; Information disclosure
expose_php = Off
display_errors = Off
display_startup_errors = Off
log_errors = On
error_log = /var/log/php/error.log

; File handling
allow_url_fopen = Off
allow_url_include = Off
enable_dl = Off

; Resource limits
max_execution_time = 30
max_input_time = 60
memory_limit = 128M
post_max_size = 10M
upload_max_filesize = 5M
max_file_uploads = 5

; Session hardening
session.use_strict_mode = 1
session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = Lax
session.use_only_cookies = 1
```

```bash
# Verify disabled functions
php -r "echo ini_get('disable_functions');"
```

- [ ] `disable_functions` set in php.ini
- [ ] `expose_php = Off` confirmed
- [ ] `display_errors = Off` in production
- [ ] `allow_url_include = Off` confirmed
- [ ] File upload limits set appropriately

---

### 4.5 🟠 Validate and sanitise redirect targets

**Why:** Open redirects allow phishing attacks where users are sent to malicious sites after authentication flows.

**References:** OWASP A01 · T1192 Spearphishing Link · CWE-601

```php
// ❌ WRONG — open redirect
return redirect($request->input('return_url'));

// ✅ CORRECT — validate redirect is internal
use Illuminate\Support\Facades\URL;

public function redirectAfterLogin(Request $request): RedirectResponse
{
    $intendedUrl = $request->input('redirect', route('dashboard'));

    // Only redirect to URLs within the application
    if (! str_starts_with($intendedUrl, config('app.url'))) {
        $intendedUrl = route('dashboard');
    }

    return redirect($intendedUrl);
}

// ✅ Better — use Laravel's intended() which only stores internal URLs
return redirect()->intended(route('dashboard'));
```

- [ ] No `redirect($request->input())` without URL validation
- [ ] `redirect()->intended()` used for post-login redirects
- [ ] Allowlist of valid redirect domains if external redirects needed

---

## Phase 5 — Output Encoding & XSS Prevention

### 5.1 🔴 Always use Blade's {{ }} syntax — never {!! !!} on user data

**Why:** `{{ }}` HTML-encodes all output, preventing XSS. `{!! !!}` outputs raw HTML and should only be used for trusted, sanitised content.

**References:** OWASP A03 · T1059.007 JavaScript · CWE-79 XSS

```blade
{{-- ❌ WRONG — raw output of user data --}}
{!! $user->bio !!}
{!! $comment->content !!}

{{-- ✅ CORRECT — escaped output --}}
{{ $user->bio }}
{{ $comment->content }}

{{-- ✅ CORRECT — if you need to render HTML from a trusted CMS,
     sanitise first with HTMLPurifier --}}
{!! clean($article->content) !!}
```

```php
// For rich text that must render HTML — use HTMLPurifier
composer require mews/purifier

// config/purifier.php
'default' => [
    'HTML.Allowed'        => 'p,b,strong,i,em,a[href|title],ul,ol,li,br,h2,h3,h4,blockquote',
    'HTML.SafeIframe'     => true,
    'URI.SafeIframeRegexp'=> '%^https://(www.youtube.com/embed/|player.vimeo.com/video/)%',
    'AutoFormat.AutoParagraph' => true,
    'AutoFormat.RemoveEmpty'   => true,
],

// In controller before saving rich text
$post->content = clean($request->input('content'));
```

- [ ] `grep -rn "{!!" resources/views/` audited — every instance justified
- [ ] HTMLPurifier used for any rich text/CMS content
- [ ] `{!! !!}` in tests or docs only, not user data
- [ ] CSP header provides defence-in-depth against XSS (see Phase 7)

---

### 5.2 🟠 Content Security Policy header

**Why:** A strong CSP prevents injected scripts from executing, even if XSS is present. It's the most powerful browser-side XSS defence.

**References:** OWASP A05 · T1059.007 · D3FEND D3-NTE

```php
// app/Http/Middleware/ContentSecurityPolicy.php
namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;

class ContentSecurityPolicy
{
    public function handle(Request $request, Closure $next)
    {
        $response = $next($request);

        $csp = implode('; ', [
            "default-src 'self'",
            "script-src 'self' 'nonce-" . $this->generateNonce() . "' https://cdn.jsdelivr.net",
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
            "font-src 'self' https://fonts.gstatic.com",
            "img-src 'self' data: https:",
            "connect-src 'self'",
            "frame-ancestors 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "upgrade-insecure-requests",
        ]);

        $response->headers->set('Content-Security-Policy', $csp);

        return $response;
    }

    private function generateNonce(): string
    {
        return base64_encode(random_bytes(16));
    }
}
```

```bash
# Test CSP headers
curl -I https://yourapp.com | grep -i "content-security"

# Use Mozilla Observatory for grading
# https://observatory.mozilla.org
```

- [ ] CSP header deployed on all responses
- [ ] `default-src 'self'` as base
- [ ] No `unsafe-eval` in script-src
- [ ] `frame-ancestors 'none'` set (also replaces X-Frame-Options)
- [ ] CSP graded A or higher on Mozilla Observatory

---

## Phase 6 — Secrets & Configuration Management

### 6.1 🔴 Never commit secrets to version control

**Why:** Git history is permanent. A secret committed and then removed is still in history and likely already harvested by bots.

**References:** OWASP A02 · T1552.001 Credentials in Files · D3FEND D3-SCM · CIS Control 3

```bash
# .gitignore — always include
.env
.env.*
!.env.example
storage/
*.key
*.pem
*.p12
config/secrets/
```

```bash
# .env.example — safe template with no real values
APP_KEY=
APP_ENV=local
APP_DEBUG=false

DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=laravel
DB_USERNAME=laravel_app
DB_PASSWORD=

STRIPE_KEY=
STRIPE_SECRET=

MAIL_USERNAME=
MAIL_PASSWORD=
```

```bash
# Scan repo history for leaked secrets
docker run --rm -v $(pwd):/repo trufflesecurity/trufflehog:latest \
    git file:///repo --since-commit HEAD~50 --only-verified

# Or with gitleaks
docker run --rm -v $(pwd):/path zricethezav/gitleaks:latest \
    detect --source /path -v
```

- [ ] `.env` in `.gitignore` and never committed
- [ ] `.env.example` contains no real credentials
- [ ] TruffleHog or Gitleaks run on repo history
- [ ] GitHub secret scanning enabled on repository
- [ ] No API keys in code comments, test files, or config files

---

### 6.2 🔴 Production secrets management

**Why:** Environment variables in `.env` files on disk are readable by any process running as the same user. Secrets managers provide audit logs, rotation, and access control.

**References:** OWASP A02 · T1552 · D3FEND D3-SCM · Essential Eight Patch Applications

```bash
# AWS SSM Parameter Store — fetch secrets at startup
composer require aws/aws-sdk-php
```

```php
// app/Services/SecretsManager.php
use Aws\Ssm\SsmClient;

class SecretsManager
{
    public function getParameter(string $name): string
    {
        $client = new SsmClient([
            'version' => 'latest',
            'region'  => config('aws.region'),
        ]);

        $result = $client->getParameter([
            'Name'           => "/app/production/{$name}",
            'WithDecryption' => true,
        ]);

        return $result['Parameter']['Value'];
    }
}
```

```dockerfile
# Docker: inject secrets at runtime, not build time
# docker-compose.yml
services:
  app:
    environment:
      - APP_KEY_FILE=/run/secrets/app_key
    secrets:
      - app_key

secrets:
  app_key:
    external: true
```

- [ ] Production secrets stored in AWS SSM, HashiCorp Vault, or equivalent
- [ ] Secrets not stored in `.env` files on production servers
- [ ] Secret access logged and auditable
- [ ] Secret rotation schedule documented (max 90 days for API keys)
- [ ] `APP_DEBUG=false` and `APP_ENV=production` in production

---

### 6.3 🔴 Rotate APP_KEY and protect encrypted data

**Why:** Laravel's `APP_KEY` is used to encrypt sessions, cookies, and encrypted model attributes. A leaked key compromises all encrypted data.

**References:** OWASP A02 · T1600 Weaken Encryption

```bash
# Generate a new key
php artisan key:generate --show   # Show without writing (save to secrets manager)

# Rotate with re-encryption of existing data
php artisan key:rotate             # Laravel 11+ — handles re-encryption automatically
```

```php
// Encrypt sensitive model attributes
// app/Models/User.php
use Illuminate\Database\Eloquent\Casts\AsEncryptedString;

protected function casts(): array
{
    return [
        'ssn'             => AsEncryptedString::class,
        'bank_account'    => AsEncryptedString::class,
        'date_of_birth'   => 'encrypted:date',
    ];
}
```

- [ ] `APP_KEY` is 32 random characters, stored in secrets manager
- [ ] Key rotation procedure documented and tested
- [ ] Sensitive model fields use `AsEncryptedString` cast
- [ ] Old keys removed from environment after rotation

---

### 6.4 🟠 Cache and route hardening in production

**Why:** Running without caches exposes more application structure. Debug mode leaks stack traces with environment variables and file paths.

**References:** OWASP A05 · T1592 Gather Victim Host Information

```bash
# Production optimisation and hardening
php artisan config:cache           # Cache config — prevents .env parsing at runtime
php artisan route:cache            # Cache routes — also prevents route listing
php artisan view:cache             # Cache compiled Blade templates
php artisan event:cache            # Cache event/listener mappings
php artisan icons:cache            # If using Blade icons

# Verify debug is off
php artisan env                    # Should show production
php -r "echo config('app.debug');" # Should output false/empty
```

```php
// app/Exceptions/Handler.php — custom error page, no stack traces
public function render($request, Throwable $e): Response
{
    if (app()->isProduction()) {
        Log::error($e->getMessage(), ['exception' => $e]);

        if ($request->expectsJson()) {
            return response()->json(['error' => 'Server error'], 500);
        }
        return response()->view('errors.500', [], 500);
    }

    return parent::render($request, $e);
}
```

- [ ] `APP_DEBUG=false` in production `.env`
- [ ] All artisan cache commands run on deploy
- [ ] Custom error pages show no stack traces or file paths
- [ ] Laravel Telescope disabled in production (`TELESCOPE_ENABLED=false`)

---

## Phase 7 — Transport Security & HTTP Hardening

### 7.1 🔴 Enforce HTTPS and HSTS

**Why:** HTTP transmits data in plaintext, exposing credentials and session tokens to network eavesdroppers. HSTS prevents SSL-stripping attacks.

**References:** OWASP A02 · T1557 Adversary-in-the-Middle · D3FEND D3-NTE

```nginx
# /etc/nginx/sites-available/app
server {
    listen 80;
    server_name yourdomain.com;
    return 301 https://$host$request_uri;   # Force HTTPS
}

server {
    listen 443 ssl http2;
    server_name yourdomain.com;

    ssl_certificate     /etc/ssl/certs/yourdomain.crt;
    ssl_certificate_key /etc/ssl/private/yourdomain.key;

    # TLS hardening
    ssl_protocols TLSv1.2 TLSv1.3;          # Disable TLS 1.0, 1.1
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_timeout 1d;
    ssl_session_cache shared:SSL:50m;
    ssl_session_tickets off;
    ssl_stapling on;
    ssl_stapling_verify on;

    # Security headers
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Frame-Options "DENY" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-XSS-Protection "1; mode=block" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;

    # Hide server version
    server_tokens off;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }
}
```

```php
// config/app.php
'url' => env('APP_URL', 'https://yourdomain.com'),  // Must be HTTPS

// app/Http/Middleware/ForceHttps.php
public function handle(Request $request, Closure $next)
{
    if (! $request->secure() && app()->isProduction()) {
        return redirect()->secure($request->getRequestUri());
    }
    return $next($request);
}
```

```bash
# Test TLS configuration
docker run --rm drwetter/testssl.sh yourdomain.com

# Check SSL Labs rating
# https://www.ssllabs.com/ssltest/
```

- [ ] HTTP redirects to HTTPS (301) at Nginx/Apache level
- [ ] HSTS header with `max-age=63072000; includeSubDomains; preload`
- [ ] Domain submitted to HSTS preload list (hstspreload.org)
- [ ] TLS 1.2+ only; TLS 1.0 and 1.1 disabled
- [ ] SSL Labs rating A or A+
- [ ] `server_tokens off` in Nginx

---

### 7.2 🟠 Complete security headers

**Why:** Security headers are free, low-effort controls that prevent entire categories of attacks (clickjacking, MIME sniffing, information disclosure).

**References:** OWASP A05 · CIS Control 9

```php
// app/Http/Middleware/SecurityHeaders.php
namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;

class SecurityHeaders
{
    public function handle(Request $request, Closure $next)
    {
        $response = $next($request);

        $headers = [
            'X-Frame-Options'           => 'DENY',
            'X-Content-Type-Options'    => 'nosniff',
            'X-XSS-Protection'          => '1; mode=block',
            'Referrer-Policy'           => 'strict-origin-when-cross-origin',
            'Permissions-Policy'        => 'camera=(), microphone=(), geolocation=()',
            'Cross-Origin-Opener-Policy'=> 'same-origin',
            'Cross-Origin-Resource-Policy' => 'same-origin',
            'X-DNS-Prefetch-Control'    => 'off',
            'X-Download-Options'        => 'noopen',
            'X-Permitted-Cross-Domain-Policies' => 'none',
        ];

        foreach ($headers as $header => $value) {
            $response->headers->set($header, $value);
        }

        return $response;
    }
}
```

```bash
# Test all security headers
curl -I https://yourdomain.com

# Use securityheaders.com for grading
# https://securityheaders.com/?q=yourdomain.com
```

- [ ] All headers above set on every response
- [ ] SecurityHeaders.com grade A or higher
- [ ] `Server` header suppressed or set to generic value
- [ ] `X-Powered-By` header removed

---

### 7.3 🟠 API rate limiting and throttling

**Why:** Without rate limiting, your API is vulnerable to brute force, credential stuffing, scraping, and DoS attacks.

**References:** OWASP A04 · T1498 Network DoS · D3FEND D3-RLM

```php
// app/Http/Kernel.php
protected $middlewareGroups = [
    'api' => [
        \Laravel\Sanctum\Http\Middleware\EnsureFrontendRequestsAreStateful::class,
        'throttle:api',
        \Illuminate\Routing\Middleware\SubstituteBindings::class,
    ],
];
```

```php
// app/Providers/RouteServiceProvider.php
protected function configureRateLimiting(): void
{
    // General API — 60 req/min per user or IP
    RateLimiter::for('api', function (Request $request) {
        return Limit::perMinute(60)
            ->by($request->user()?->id ?: $request->ip())
            ->response(function () {
                return response()->json([
                    'error'       => 'Too many requests',
                    'retry_after' => 60,
                ], 429);
            });
    });

    // Strict limit for auth endpoints
    RateLimiter::for('auth', function (Request $request) {
        return [
            Limit::perMinute(5)->by($request->input('email')),
            Limit::perHour(20)->by($request->ip()),
        ];
    });

    // Search endpoints — more lenient
    RateLimiter::for('search', function (Request $request) {
        return Limit::perMinute(30)->by($request->user()?->id ?: $request->ip());
    });
}
```

- [ ] All API routes use `throttle:api` middleware
- [ ] Auth endpoints have stricter limits (5/min)
- [ ] Rate limit responses include `Retry-After` header
- [ ] Rate limit events logged for monitoring

---

## Phase 8 — File Upload & Storage Security

### 8.1 🔴 Validate file uploads — type, size, and content

**Why:** Unrestricted file upload is one of the most critical vulnerabilities. Attackers can upload PHP webshells disguised as images to gain remote code execution.

**References:** OWASP A04 · T1566 Phishing · CWE-434 Unrestricted Upload · D3FEND D3-FA

```php
// app/Http/Requests/UploadAvatarRequest.php
public function rules(): array
{
    return [
        'avatar' => [
            'required',
            'file',
            'mimes:jpg,jpeg,png,gif,webp',  // Extension allowlist
            'mimetypes:image/jpeg,image/png,image/gif,image/webp',  // MIME type check
            'max:2048',                       // 2MB max
            'dimensions:min_width=50,min_height=50,max_width=2000,max_height=2000',
        ],
    ];
}
```

```php
// app/Services/FileUploadService.php
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Storage;
use Intervention\Image\Facades\Image;

class FileUploadService
{
    public function storeAvatar(UploadedFile $file, int $userId): string
    {
        // 1. Validate MIME by reading file magic bytes (not just extension)
        $mimeType = $file->getMimeType();
        if (! in_array($mimeType, ['image/jpeg', 'image/png', 'image/gif', 'image/webp'])) {
            throw new InvalidFileException("Invalid file type: {$mimeType}");
        }

        // 2. Re-encode image through Intervention Image to strip EXIF/metadata
        //    and neutralise any embedded malicious content
        $image = Image::make($file->getRealPath())
            ->resize(400, 400, fn ($c) => $c->aspectRatio())
            ->encode('jpg', 85);

        // 3. Generate random filename — never use user-supplied name
        $filename = sprintf('avatars/%d/%s.jpg', $userId, bin2hex(random_bytes(16)));

        // 4. Store outside web root (private disk)
        Storage::disk('private')->put($filename, $image);

        return $filename;
    }
}
```

```php
// Serve private files through a controller (not directly)
// routes/web.php
Route::get('/avatars/{user}', [AvatarController::class, 'show'])
    ->middleware(['auth', 'throttle:30,1']);

// app/Http/Controllers/AvatarController.php
public function show(User $user): StreamedResponse
{
    $this->authorize('view', $user);
    return Storage::disk('private')->response($user->avatar_path);
}
```

- [ ] File MIME type verified by reading magic bytes, not extension alone
- [ ] Allowlist of permitted MIME types (not a denylist)
- [ ] Images re-encoded through Intervention Image to strip metadata
- [ ] Random filenames generated — never use `$file->getClientOriginalName()`
- [ ] Files stored outside web root (private disk, S3 private bucket)
- [ ] File downloads served via authenticated controller, not direct URL
- [ ] Upload directory has no PHP execution (disabled in Nginx)

---

### 8.2 🟠 Prevent path traversal in file operations

**Why:** Path traversal allows attackers to read or write files outside the intended directory, potentially accessing `/etc/passwd`, config files, or overwriting `index.php`.

**References:** OWASP A01 · CWE-22 Path Traversal

```php
// ❌ WRONG — path traversal vulnerability
$file = storage_path('uploads/' . $request->input('filename'));
return file_get_contents($file);

// ✅ CORRECT — use Storage facade with basename only
public function download(Request $request): StreamedResponse
{
    $filename = basename($request->input('filename'));  // Strip directory components
    $path = 'uploads/' . $filename;

    if (! Storage::disk('private')->exists($path)) {
        abort(404);
    }

    // Check user owns this file
    $upload = Upload::where('path', $path)
        ->where('user_id', auth()->id())
        ->firstOrFail();

    return Storage::disk('private')->download($path);
}
```

- [ ] `basename()` applied to all user-supplied filenames
- [ ] `Storage` facade used instead of raw `file_get_contents` / `fopen`
- [ ] File path ownership verified before serving
- [ ] Symlink following disabled in storage directories

---

## Phase 9 — Dependency & Supply Chain Security

### 9.1 🔴 Audit Composer dependencies for known CVEs

**Why:** The 2021 Log4Shell vulnerability showed that a single dependency CVE can compromise millions of applications. Regular audits catch these before attackers do.

**References:** OWASP A06 Vulnerable & Outdated Components · T1195 Supply Chain Compromise · D3FEND D3-SCA · Essential Eight Patch Applications

```bash
# Built-in Composer security audit (Composer 2.4+)
composer audit

# More detailed with Enlightn
composer require enlightn/enlightn --dev
php artisan enlightn

# Roave Security Advisories — prevents installing known-vulnerable packages
composer require roave/security-advisories:dev-latest --dev
```

```yaml
# .github/workflows/security.yml
name: Security Audit

on: [push, pull_request, schedule: [{cron: '0 6 * * 1'}]]

jobs:
  composer-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Composer audit
        run: composer audit --format=json --no-dev
        
  npm-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: NPM audit
        run: npm audit --audit-level=moderate
```

- [ ] `composer audit` runs in CI as blocking step
- [ ] `roave/security-advisories` in dev dependencies
- [ ] Dependabot or Renovate configured for automatic PR updates
- [ ] `composer.lock` committed to version control
- [ ] NPM audit runs for frontend dependencies

---

### 9.2 🟠 Pin dependency versions and verify integrity

**Why:** Floating versions (e.g., `^2.0`) allow compromised package versions to be silently pulled in. `composer.lock` ensures reproducible builds.

**References:** OWASP A06 · T1195.002 Compromise Software Supply Chain · D3FEND D3-SCA

```bash
# Verify composer.lock integrity
composer validate --strict

# Check for outdated packages
composer outdated --direct

# Update only security patches (minor/patch)
composer update --prefer-lowest --no-dev

# Verify package checksums (Composer does this automatically with lock file)
composer install --no-dev --prefer-dist --verify
```

```json
// composer.json — use specific versions for security-critical packages
{
    "require": {
        "laravel/framework": "^11.0",
        "laravel/sanctum": "^4.0",
        "spatie/laravel-permission": "^6.0"
    },
    "config": {
        "sort-packages": true,
        "allow-plugins": {
            "phpstan/extension-installer": true
        }
    }
}
```

- [ ] `composer.lock` committed and never in `.gitignore`
- [ ] `composer install` used in CI (not `composer update`)
- [ ] Package signatures verified (`composer config --global store-auths`)
- [ ] License audit run — no GPL packages in commercial code

---

## Phase 10 — Infrastructure & Server Hardening

### 10.1 🔴 Run PHP-FPM as non-root user

**Why:** If a vulnerability is exploited, a root process can access the entire server. A restricted user limits blast radius.

**References:** OWASP A05 · T1548 Abuse Elevation Control · D3FEND D3-LP · Essential Eight Restrict Admin Privileges

```ini
; /etc/php/8.2/fpm/pool.d/www.conf
[www]
user  = www-data
group = www-data

; Never run as root
; user = root  ← NEVER

listen = /run/php/php8.2-fpm.sock
listen.owner = www-data
listen.group = www-data
listen.mode  = 0660

; Process limits
pm = dynamic
pm.max_children      = 20
pm.start_servers     = 5
pm.min_spare_servers = 5
pm.max_spare_servers = 10
pm.max_requests      = 500    ; Restart workers periodically to clear memory

; Security
security.limit_extensions = .php  ; Only execute .php files
chroot = /var/www                  ; Chroot to web root (if feasible)
```

```bash
# Verify PHP-FPM user
ps aux | grep php-fpm
# Should show www-data, NOT root
```

- [ ] PHP-FPM pool runs as `www-data` or dedicated non-root user
- [ ] `security.limit_extensions = .php` set
- [ ] `pm.max_requests` set to prevent memory leaks
- [ ] PHP-FPM socket has restricted permissions (0660)

---

### 10.2 🔴 Nginx security hardening

**Why:** Default Nginx configurations expose version information, allow dangerous HTTP methods, and don't restrict access to sensitive paths.

**References:** OWASP A05 · T1592 · CIS Nginx Benchmark

```nginx
# /etc/nginx/nginx.conf
http {
    server_tokens off;                     # Hide Nginx version
    more_clear_headers 'Server';           # Remove Server header entirely

    # Prevent clickjacking
    add_header X-Frame-Options "DENY" always;

    # Prevent MIME sniffing
    add_header X-Content-Type-Options "nosniff" always;

    # File size limits
    client_max_body_size 10M;
    client_body_timeout 12;
    client_header_timeout 12;
    send_timeout 10;

    # Log format with security info
    log_format security '$remote_addr - $remote_user [$time_local] '
                        '"$request" $status $body_bytes_sent '
                        '"$http_referer" "$http_user_agent" '
                        '$request_time $upstream_response_time';

    access_log /var/log/nginx/access.log security;
}

# /etc/nginx/sites-available/app
server {
    # Block access to sensitive files
    location ~ /\. {
        deny all;
        return 404;
    }

    location ~ \.(env|log|ini|conf|bak|sql|git)$ {
        deny all;
        return 404;
    }

    # Block access to Laravel internals
    location ~ ^/(storage|bootstrap|config|database|resources|routes|tests)/ {
        deny all;
        return 404;
    }

    # Only allow necessary HTTP methods
    if ($request_method !~ ^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$) {
        return 405;
    }

    # PHP execution only in specific directory
    location ~ \.php$ {
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
        include fastcgi_params;
    }

    # No PHP execution in upload directory
    location /storage/uploads/ {
        location ~ \.php$ {
            deny all;
        }
    }
}
```

- [ ] `server_tokens off` in nginx.conf
- [ ] `.env`, `.git`, `.log` files return 404
- [ ] Laravel internal directories blocked from web access
- [ ] PHP execution blocked in upload directories
- [ ] Request size limits configured

---

### 10.3 🟠 Docker hardening

**Why:** Default Docker containers run as root and have broad system access. Hardened containers limit the impact of container escape vulnerabilities.

**References:** OWASP A05 · T1610 Deploy Container · D3FEND D3-LP · CIS Docker Benchmark

```dockerfile
# Dockerfile
FROM php:8.2-fpm-alpine AS base

# Install only required extensions
RUN apk add --no-cache \
    nginx \
    supervisor \
    && docker-php-ext-install pdo_mysql opcache

# Security: Create non-root user
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

# Security: Remove package manager after install
RUN rm -rf /var/cache/apk/*

WORKDIR /var/www/html

COPY --chown=appuser:appgroup . .

# Install dependencies (no dev)
RUN composer install --no-dev --optimize-autoloader --no-interaction

# Drop to non-root
USER appuser

EXPOSE 9000
```

```yaml
# docker-compose.prod.yml
services:
  app:
    image: your-app:latest
    user: "1000:1000"                        # Non-root UID:GID
    read_only: true                           # Read-only filesystem
    tmpfs:
      - /tmp:noexec,nosuid,size=100m         # Writable tmp, no exec
      - /var/www/html/storage:noexec,size=1g # Laravel storage
    security_opt:
      - no-new-privileges:true               # Prevent privilege escalation
    cap_drop:
      - ALL                                  # Drop all capabilities
    cap_add:
      - NET_BIND_SERVICE                     # Only re-add what's needed
    networks:
      - internal
    deploy:
      resources:
        limits:
          cpus: '2'
          memory: 512M

  nginx:
    image: nginx:alpine
    read_only: true
    tmpfs:
      - /var/cache/nginx:noexec
      - /var/run:noexec
    ports:
      - "443:443"
    networks:
      - internal
      - public

networks:
  internal:
    internal: true   # No direct internet access
  public:
```

```bash
# Scan Docker image for vulnerabilities
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
    aquasec/trivy image your-app:latest

# CIS Docker Benchmark audit
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
    -v /etc:/etc:ro \
    docker/docker-bench-security
```

- [ ] Docker image runs as non-root user
- [ ] Read-only root filesystem with explicit tmpfs mounts
- [ ] `no-new-privileges:true` set
- [ ] All capabilities dropped; only required ones re-added
- [ ] Trivy image scanning in CI pipeline
- [ ] CIS Docker Benchmark score reviewed

---

### 10.4 🟠 Firewall and network segmentation

**Why:** Defence in depth requires network-level controls independent of application controls. Even a compromised application can't reach services it has no network path to.

**References:** OWASP A05 · T1571 Non-Standard Port · D3FEND D3-NF · Essential Eight Network Segmentation

```bash
# UFW rules — application server
ufw default deny incoming
ufw default allow outgoing
ufw allow from LOAD_BALANCER_IP to any port 443
ufw allow from DEPLOY_SERVER_IP to any port 22    # SSH from deploy only
ufw deny 22                                         # Block SSH from all others
ufw enable

# MySQL server — only accessible from app server
ufw default deny incoming
ufw allow from APP_SERVER_IP to any port 3306
ufw deny 3306                                       # Block MySQL from internet
```

```bash
# Verify ports exposed (run from outside)
nmap -sV -p 1-65535 yourdomain.com
# Only 80 and 443 should be open
```

- [ ] MySQL port (3306) NOT accessible from internet
- [ ] SSH restricted to known IPs or VPN only
- [ ] Redis port (6379) bound to localhost only
- [ ] All unused ports closed
- [ ] VPC/private network used for DB-to-app communication

---

## Phase 11 — MySQL Database Hardening

### 11.1 🔴 Secure MySQL installation

**Why:** Default MySQL installations include anonymous users, test databases, and allow root remote login — all exploitable by attackers.

**References:** OWASP A05 · T1078.003 · D3FEND D3-LP · CIS MySQL Benchmark

```sql
-- Run mysql_secure_installation equivalent manually for full control

-- 1. Remove anonymous users
DELETE FROM mysql.user WHERE User='';

-- 2. Remove remote root login
DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');

-- 3. Remove test database
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';

-- 4. Disable LOAD DATA LOCAL INFILE (data exfiltration vector)
-- my.cnf: local-infile=0

-- 5. Enforce strong password policy
INSTALL COMPONENT 'file://component_validate_password';
SET GLOBAL validate_password.policy = STRONG;
SET GLOBAL validate_password.length = 12;
SET GLOBAL validate_password.mixed_case_count = 1;
SET GLOBAL validate_password.number_count = 1;
SET GLOBAL validate_password.special_char_count = 1;

FLUSH PRIVILEGES;
```

```ini
# /etc/mysql/mysql.conf.d/mysqld.cnf
[mysqld]
# Bind to localhost only (or app server IP)
bind-address = 127.0.0.1

# Security
local-infile = 0
symbolic-links = 0
skip-show-database

# Logging
general_log = 0              # Disable general log (performance + privacy)
slow_query_log = 1
slow_query_log_file = /var/log/mysql/slow.log
long_query_time = 2

# Audit (requires plugin)
plugin-load-add = audit_log.so
audit_log_format = JSON
audit_log_policy = ALL
```

- [ ] `mysql_secure_installation` run (or equivalent SQL above)
- [ ] No anonymous MySQL users (`SELECT User, Host FROM mysql.user WHERE User=''` returns empty)
- [ ] Root cannot login from remote hosts
- [ ] Test database removed
- [ ] `local-infile = 0` in my.cnf
- [ ] MySQL bound to localhost or private network IP only
- [ ] Password validation plugin installed

---

### 11.2 🟠 MySQL encryption at rest and in transit

**Why:** Unencrypted databases expose all data if the server is physically compromised or a backup is stolen.

**References:** OWASP A02 · T1005 Data from Local System · CIS Control 3

```sql
-- Enable InnoDB encryption at rest (MySQL 8+)
-- my.cnf:
-- early-plugin-load=keyring_file.so
-- keyring_file_data=/var/lib/mysql-keyring/keyring

-- Encrypt existing tables
ALTER TABLE users ENCRYPTION='Y';
ALTER TABLE orders ENCRYPTION='Y';
ALTER TABLE payment_methods ENCRYPTION='Y';

-- Check encryption status
SELECT NAME, ENCRYPTION FROM information_schema.INNODB_TABLESPACES
WHERE ENCRYPTION='Y';
```

```php
// Laravel database config — require SSL for MySQL connection
// config/database.php
'mysql' => [
    'driver'    => 'mysql',
    'host'      => env('DB_HOST'),
    'options'   => [
        PDO::MYSQL_ATTR_SSL_CA   => env('MYSQL_SSL_CA', '/etc/ssl/certs/ca-cert.pem'),
        PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true,
    ],
],
```

- [ ] InnoDB encryption at rest enabled for sensitive tables
- [ ] SSL/TLS enforced for MySQL connections
- [ ] Database backups encrypted before storage
- [ ] Encryption keys stored separately from data (not on DB server)

---

## Phase 12 — Logging, Monitoring & Alerting

### 12.1 🔴 Comprehensive security event logging

**Why:** Without logs, breaches go undetected for months. The average time to detect a breach is 200+ days. Logs are also required for forensics and compliance.

**References:** OWASP A09 Security Logging Failures · T1078 · D3FEND D3-ALM · CIS Control 8

```php
// app/Listeners/LogAuthenticationEvents.php
namespace App\Listeners;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Support\Facades\Log;

class LogAuthenticationEvents
{
    public function handleLogin(Login $event): void
    {
        Log::channel('security')->info('User login', [
            'user_id' => $event->user->id,
            'email'   => $event->user->email,
            'ip'      => request()->ip(),
            'agent'   => request()->userAgent(),
        ]);
    }

    public function handleFailed(Failed $event): void
    {
        Log::channel('security')->warning('Failed login attempt', [
            'email'  => $event->credentials['email'] ?? 'unknown',
            'ip'     => request()->ip(),
            'agent'  => request()->userAgent(),
        ]);
    }

    public function handleLogout(Logout $event): void
    {
        Log::channel('security')->info('User logout', [
            'user_id' => $event->user?->id,
            'ip'      => request()->ip(),
        ]);
    }
}
```

```php
// config/logging.php — dedicated security channel
'channels' => [
    'security' => [
        'driver' => 'daily',
        'path'   => storage_path('logs/security.log'),
        'level'  => 'debug',
        'days'   => 90,
    ],
    'stack' => [
        'driver'   => 'stack',
        'channels' => ['daily', 'sentry'],    // Send errors to Sentry
    ],
],
```

```php
// app/Http/Middleware/LogSensitiveActions.php
public function handle(Request $request, Closure $next, string $action): mixed
{
    $response = $next($request);

    Log::channel('security')->info("Sensitive action: {$action}", [
        'user_id'    => auth()->id(),
        'ip'         => $request->ip(),
        'method'     => $request->method(),
        'url'        => $request->fullUrl(),
        'status'     => $response->getStatusCode(),
    ]);

    return $response;
}
```

**What to log — never include:**
- Passwords or password hashes
- Full credit card numbers (last 4 only)
- API keys or tokens
- Session IDs
- PII beyond what's legally required

- [ ] Auth events (login, logout, failed, password reset) logged
- [ ] Permission denial events logged (403 responses)
- [ ] Admin actions logged with user ID and timestamp
- [ ] Logs shipped to centralised SIEM (CloudWatch, Datadog, ELK)
- [ ] Log rotation configured (90+ day retention)
- [ ] Logs stored in separate, tamper-evident location

---

### 12.2 🟠 Real-time alerting on security anomalies

**Why:** Logs are useless if nobody reads them. Automated alerting on anomalous patterns enables rapid incident response.

**References:** OWASP A09 · D3FEND D3-BE · CIS Control 8

```php
// app/Services/SecurityAlertService.php
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;

class SecurityAlertService
{
    public function trackFailedLogin(string $email, string $ip): void
    {
        $key = "failed_logins:{$email}";
        $count = Cache::increment($key);
        Cache::expire($key, 3600);           // 1 hour window

        if ($count >= 10) {
            $this->alert('brute_force', [
                'email'   => $email,
                'ip'      => $ip,
                'count'   => $count,
                'message' => "10+ failed logins for {$email} from {$ip}",
            ]);
        }
    }

    public function trackMassDataAccess(int $userId, int $recordCount): void
    {
        if ($recordCount > 1000) {
            $this->alert('mass_data_access', [
                'user_id'      => $userId,
                'record_count' => $recordCount,
                'message'      => "User {$userId} queried {$recordCount} records",
            ]);
        }
    }

    private function alert(string $type, array $context): void
    {
        Log::channel('security')->critical("SECURITY ALERT: {$type}", $context);

        // Send to PagerDuty, Slack, or email
        // Notification::route('slack', config('alerts.slack_webhook'))
        //     ->notify(new SecurityAlertNotification($type, $context));
    }
}
```

- [ ] Alert on ≥10 failed logins within 60 minutes for same account
- [ ] Alert on new admin account creation
- [ ] Alert on mass data exports (>1000 records)
- [ ] Alert on after-hours access for sensitive resources
- [ ] Alert on multiple 4xx/5xx errors from same IP
- [ ] Alert destination tested (Slack/PagerDuty/email confirmed working)

---

## Phase 13 — CI/CD Pipeline Security

### 13.1 🔴 Secure CI/CD pipeline configuration

**Why:** The CI/CD pipeline is a privileged system with production access. A compromised pipeline can deploy backdoored code to production.

**References:** OWASP A06 · T1195.002 · D3FEND D3-SCM · CIS Control 4

```yaml
# .github/workflows/deploy.yml
name: Deploy to Production

on:
  push:
    branches: [main]

permissions:
  contents: read           # Minimal permissions

jobs:
  security-checks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Secret scanning
        uses: trufflesecurity/trufflehog@main
        with:
          extra_args: --only-verified

      - name: Composer audit
        run: composer audit

      - name: PHPStan analysis
        run: ./vendor/bin/phpstan analyse --level=9 --no-progress

      - name: Run tests
        run: php artisan test --parallel

      - name: NPM audit
        run: npm audit --audit-level=moderate

  deploy:
    needs: security-checks
    runs-on: ubuntu-latest
    environment: production    # Requires manual approval

    steps:
      - name: Deploy
        uses: appleboy/ssh-action@master
        with:
          host: ${{ secrets.PROD_HOST }}
          username: deploy
          key: ${{ secrets.DEPLOY_SSH_KEY }}
          script: |
            cd /var/www/app
            git pull origin main
            composer install --no-dev --optimize-autoloader
            php artisan migrate --force
            php artisan config:cache
            php artisan route:cache
            php artisan view:cache
```

- [ ] CI credentials stored in GitHub/GitLab secrets (not in code)
- [ ] Production deploy requires security checks to pass
- [ ] Production environment requires manual approval gate
- [ ] Deploy key has minimal server permissions (no sudo)
- [ ] Signed commits required on main branch
- [ ] Branch protection rules: no force push, require PR

---

## Phase 14 — Essential Eight Controls

> The Australian Cyber Security Centre (ACSC) Essential Eight are mandatory controls for Australian government and best practice for all organisations.

### 14.1 🔴 E8 #1 — Application Control (Allowlisting)

**Why:** Prevents execution of unapproved and potentially malicious programs on servers and workstations.

**References:** ACSC Essential Eight · MITRE D3FEND D3-EAL · CIS Control 2

```bash
# AppArmor profile for PHP-FPM (Ubuntu)
# /etc/apparmor.d/php-fpm
profile php-fpm /usr/sbin/php-fpm8.2 {
    #include <abstractions/base>
    
    # Allow reading app files
    /var/www/html/** r,
    /var/www/html/storage/** rw,
    /var/www/html/bootstrap/cache/** rw,
    
    # Allow PHP extensions
    /usr/lib/php/*/**.so mr,
    
    # Deny everything else
    deny /etc/** w,
    deny /root/** rwx,
    deny /home/** rwx,
    deny /** x,             # No arbitrary execution
}
```

```bash
# Enable AppArmor profile
aa-enforce /etc/apparmor.d/php-fpm
apparmor_status | grep php-fpm
```

- [ ] AppArmor or SELinux profile applied to PHP-FPM
- [ ] Application allowlist defines which processes can execute
- [ ] Profile tested in enforce mode (not just complain)
- [ ] Unrecognised executables blocked and alerted

---

### 14.2 🔴 E8 #2 — Patch Applications (Critical within 48h)

**Why:** 60%+ of breaches exploit known vulnerabilities with patches available. Timely patching is the highest ROI security control.

**References:** ACSC Essential Eight · OWASP A06 · T1190

```bash
# Automated security patching (Ubuntu)
apt install unattended-upgrades

# /etc/apt/apt.conf.d/50unattended-upgrades
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
};
Unattended-Upgrade::AutoFixInterruptedDpkg "true";
Unattended-Upgrade::MinimalSteps "true";
Unattended-Upgrade::Mail "security@yourcompany.com";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "false";

# Enable
dpkg-reconfigure --priority=low unattended-upgrades
```

```bash
# Check for outdated packages
apt list --upgradable 2>/dev/null | grep -i security

# PHP security updates
composer outdated --direct --format=json | jq '.installed[] | select(.warning != null)'
```

- [ ] OS security patches applied within 48 hours of release
- [ ] PHP patches applied within 48 hours
- [ ] Laravel/Composer packages updated within 2 weeks of security advisories
- [ ] Patch status reported weekly to team lead
- [ ] Vulnerability scanner (Trivy/Tenable) integrated in pipeline

---

### 14.3 🔴 E8 #3 — Configure Microsoft Office Macro Settings

**Why:** For completeness in mixed environments. Block macros from internet-sourced documents.

**References:** ACSC Essential Eight · T1566.001

- [ ] Office macro execution from internet-sourced files blocked via Group Policy
- [ ] Macro execution logged and alerted
- [ ] Not applicable if Office not used in environment (document this)

---

### 14.4 🔴 E8 #4 — User Application Hardening

**Why:** Browser plugins and Java are common initial access vectors. Removing them reduces attack surface dramatically.

**References:** ACSC Essential Eight · T1059.007 · CIS Control 9

```nginx
# Block Flash/Java from Nginx (belt-and-suspenders)
location ~* \.(swf|jar|jnlp)$ {
    deny all;
    return 410;
}
```

- [ ] Flash, Java browser plugins blocked/removed
- [ ] Web browsers configured with security policies
- [ ] Browser auto-update enforced
- [ ] Ads and malicious content blocked via DNS (Cloudflare Gateway, Pi-hole)

---

### 14.5 🔴 E8 #5 — Restrict Administrative Privileges

**Why:** Admin accounts are the most targeted accounts. Limiting who has them and when they can use them dramatically reduces breach impact.

**References:** ACSC Essential Eight · T1078.002 Domain Accounts · D3FEND D3-UAC

```php
// Enforce admin routes have 2FA AND admin role
Route::middleware(['auth', 'verified', 'role:admin', 'require.2fa', 'throttle:admin'])
    ->prefix('admin')
    ->name('admin.')
    ->group(function () {
        Route::resource('users', AdminUserController::class);
        Route::post('roles/assign', [RoleController::class, 'assign']);
    });

// Log all admin actions
// app/Http/Middleware/LogAdminActions.php
public function handle(Request $request, Closure $next)
{
    $response = $next($request);

    if (auth()->user()?->hasRole('admin')) {
        Log::channel('security')->info('Admin action', [
            'admin_id' => auth()->id(),
            'email'    => auth()->user()->email,
            'method'   => $request->method(),
            'url'      => $request->fullUrl(),
            'status'   => $response->getStatusCode(),
            'ip'       => $request->ip(),
        ]);
    }

    return $response;
}
```

- [ ] Admin accounts separate from regular user accounts
- [ ] Admin accounts require MFA (enforced, not optional)
- [ ] Admin accounts cannot be used for day-to-day browsing
- [ ] Admin access reviewed quarterly — remove unused accounts
- [ ] Privileged actions logged to tamper-evident audit log
- [ ] Admin SSH keys use passphrase-protected ED25519

---

### 14.6 🔴 E8 #6 — Patch Operating Systems (Critical within 48h)

**References:** ACSC Essential Eight · CIS Control 7

```bash
# Automate OS patching check
# Run weekly in cron
apt list --upgradable 2>/dev/null | grep -c "security"

# One-liner to apply security patches
apt-get update && apt-get upgrade -y --only-upgrade $(apt-get --simulate upgrade 2>/dev/null | grep "Inst.*security" | awk '{print $2}' | tr '\n' ' ')
```

- [ ] OS patches applied within 48 hours of security releases
- [ ] End-of-life OS versions replaced before EOL date
- [ ] Kernel live patching (kpatch/livepatch) deployed where available
- [ ] Patch compliance dashboard maintained

---

### 14.7 🔴 E8 #7 — Multi-Factor Authentication

> See Phase 2.3 for implementation details.

- [ ] MFA enforced for all admin and privileged user accounts
- [ ] MFA enforced for all remote access (VPN, SSH, RDP)
- [ ] MFA enforced for cloud console access (AWS, GCP, Azure)
- [ ] MFA methods reviewed — SMS-based MFA phased out in favour of TOTP/hardware keys
- [ ] FIDO2/WebAuthn keys considered for highest-privilege accounts

---

### 14.8 🔴 E8 #8 — Regular Backups

**Why:** Ransomware and accidental deletion make reliable, tested backups a survival requirement.

**References:** ACSC Essential Eight · NIST CSF RC.RP

```bash
# Daily MySQL backup script
#!/bin/bash
set -euo pipefail

DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/backups/mysql"
DB_NAME="app_production"

# Create encrypted backup
mysqldump \
    --single-transaction \
    --routines \
    --triggers \
    --events \
    --compress \
    "${DB_NAME}" | \
    openssl enc -aes-256-cbc -pbkdf2 -pass env:BACKUP_ENCRYPTION_KEY | \
    aws s3 cp - "s3://your-backup-bucket/mysql/${DATE}_${DB_NAME}.sql.gz.enc"

# Verify backup integrity
aws s3 cp "s3://your-backup-bucket/mysql/${DATE}_${DB_NAME}.sql.gz.enc" - | \
    openssl enc -d -aes-256-cbc -pbkdf2 -pass env:BACKUP_ENCRYPTION_KEY | \
    gunzip | \
    mysql --execute="SELECT 1;" "${DB_NAME}_verify"

echo "Backup ${DATE} completed and verified"
```

- [ ] Daily automated backups of database and application files
- [ ] Backups encrypted before upload to offsite storage
- [ ] Backup restoration tested monthly
- [ ] 3-2-1 rule: 3 copies, 2 different media, 1 offsite
- [ ] RTO and RPO defined and tested
- [ ] Backup access logs reviewed — no unauthorised access

---

## Phase 15 — Defence in Depth

> Defence in depth means multiple independent security controls so that failure of any single control does not compromise the system.

### 15.1 Layered Control Summary

```
┌─────────────────────────────────────────────────────┐
│  Layer 7: Monitoring, alerting, incident response   │
├─────────────────────────────────────────────────────┤
│  Layer 6: Application security (auth, authz, input) │
├─────────────────────────────────────────────────────┤
│  Layer 5: Runtime protection (AppArmor, seccomp)    │
├─────────────────────────────────────────────────────┤
│  Layer 4: Container & OS hardening                  │
├─────────────────────────────────────────────────────┤
│  Layer 3: Network controls (WAF, firewall, VPC)     │
├─────────────────────────────────────────────────────┤
│  Layer 2: Infrastructure (TLS, CDN, DDoS protection)│
├─────────────────────────────────────────────────────┤
│  Layer 1: Physical & cloud provider security        │
└─────────────────────────────────────────────────────┘
```

### 15.2 🔴 Web Application Firewall (WAF)

**Why:** A WAF provides a layer of protection independent of application code, blocking common attacks even if the application has vulnerabilities.

**References:** OWASP A04 · T1190 · D3FEND D3-WAF

```bash
# ModSecurity with OWASP Core Rule Set
docker run --rm -d \
    --name waf \
    -p 80:80 \
    -p 443:443 \
    -e PARANOIA=1 \
    -e ANOMALY_INBOUND=5 \
    -e BACKEND=http://app:9000 \
    owasp/modsecurity-crs:nginx-alpine

# Cloudflare WAF rules (if using Cloudflare)
# Enable OWASP rule set in Cloudflare dashboard
# Set Security Level: High for admin routes
```

- [ ] WAF deployed in front of application (Cloudflare, AWS WAF, ModSecurity)
- [ ] OWASP Core Rule Set enabled at paranoia level 2+
- [ ] WAF blocking mode active (not just detection)
- [ ] WAF alerts on rule trigger rate spikes
- [ ] WAF bypass testing performed

---

### 15.3 🟠 DDoS protection

**Why:** Application availability is part of security. A volumetric DDoS can take your application offline as effectively as a breach.

**References:** T1498 Network DoS · T1499 Endpoint DoS · D3FEND D3-NF

```php
// Laravel application-level DoS protection
// Combine with Cloudflare/AWS Shield at network level

// Slow down expensive endpoints
// routes/api.php
Route::middleware('throttle:search')->get('/search', [SearchController::class, 'index']);

// Cache expensive queries
public function search(Request $request): JsonResponse
{
    $results = Cache::remember(
        'search:' . md5($request->input('q')),
        300,  // 5 minutes
        fn () => $this->searchService->execute($request->input('q'))
    );

    return response()->json($results);
}
```

- [ ] Cloudflare or AWS Shield protecting against volumetric DDoS
- [ ] Rate limiting at application level (Phase 7.3)
- [ ] Expensive database queries cached
- [ ] CDN caching static assets (reduces origin load)
- [ ] Load balancer health checks configured

---

### 15.4 🟠 Security.txt file

**Why:** `security.txt` provides a standardised way for security researchers to report vulnerabilities responsibly, enabling you to fix issues before they're exploited.

**References:** RFC 9116 · OWASP A10

```
# public/.well-known/security.txt
Contact: mailto:security@yourcompany.com
Contact: https://yourcompany.com/security/report
Expires: 2026-12-31T23:59:59Z
Encryption: https://yourcompany.com/pgp-key.txt
Preferred-Languages: en
Policy: https://yourcompany.com/security/policy
Acknowledgments: https://yourcompany.com/security/hall-of-fame
```

- [ ] `/.well-known/security.txt` accessible and valid
- [ ] Security contact monitored and responds within 5 business days
- [ ] Vulnerability disclosure policy published
- [ ] Bug bounty program or researcher acknowledgment process defined

---

## Phase 16 — Penetration Testing & Vulnerability Scanning

> Run these tools from a dedicated Docker container against your staging/test instance. **Never run against production without a maintenance window and documented approval.**

### 16.1 🔴 Penetration testing Docker toolkit

```bash
# Create a dedicated pen-test container
# Run from a separate network — point at your staging URL

# docker-compose.pentest.yml
version: '3.8'
services:
  pentest:
    image: owasp/owasp-modsecurity-crs:nginx  # Or use Kali Linux
    # Use a purpose-built toolkit image:
    image: ghcr.io/zorozen/pentest-tools:latest
    volumes:
      - ./pentest-reports:/reports
    network_mode: "host"
    environment:
      - TARGET_URL=https://staging.yourapp.com
```

---

### 16.2 🔴 OWASP ZAP — automated web vulnerability scan

**Why:** ZAP is the OWASP standard tool for finding XSS, SQLi, CSRF, and dozens of other web vulnerabilities automatically.

**References:** OWASP A10 Testing · D3FEND D3-DAST

```bash
# Full active scan against staging
docker run --rm \
    -v $(pwd)/reports:/zap/wrk \
    -t ghcr.io/zaproxy/zaproxy:stable \
    zap-full-scan.py \
    -t https://staging.yourapp.com \
    -r zap-report.html \
    -J zap-report.json \
    -l WARN \
    -z "-config scanner.strength=HIGH"

# Baseline scan (passive only — safe for CI)
docker run --rm \
    -v $(pwd)/reports:/zap/wrk \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-baseline.py \
    -t https://staging.yourapp.com \
    -r zap-baseline-report.html

# API scan with OpenAPI spec
docker run --rm \
    -v $(pwd)/reports:/zap/wrk \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-api-scan.py \
    -t https://staging.yourapp.com/api/openapi.json \
    -f openapi \
    -r zap-api-report.html
```

- [ ] ZAP baseline scan passes in CI with zero high-risk findings
- [ ] ZAP full active scan run before every major release
- [ ] ZAP API scan covers all REST endpoints
- [ ] All WARN and FAIL findings triaged and documented

---

### 16.3 🔴 Nikto — web server vulnerability scanner

**Why:** Nikto checks for thousands of known vulnerabilities, outdated server software, and dangerous file exposures.

**References:** CIS Control 7 · OWASP A05

```bash
# Run Nikto against staging
docker run --rm \
    frapsoft/nikto \
    -host https://staging.yourapp.com \
    -Format htm \
    -output /tmp/nikto-report.html \
    -Tuning x 6   # Skip DoS tests

# Check for common issues
docker run --rm frapsoft/nikto \
    -host https://staging.yourapp.com \
    -Plugins "headers;outdated;shellshock" \
    -Display 1234P   # Verbose output

# Copy report out
docker run --rm \
    -v $(pwd)/reports:/reports \
    frapsoft/nikto \
    -host https://staging.yourapp.com \
    -output /reports/nikto-report.html
```

- [ ] Nikto shows no "outdated" software warnings
- [ ] No sensitive files exposed (`.env`, `.git`, `phpinfo.php`)
- [ ] No dangerous HTTP methods (TRACE, CONNECT) enabled
- [ ] All Nikto high-priority findings resolved

---

### 16.4 🔴 SQLMap — SQL injection testing

**Why:** Automated SQL injection testing finds injection points that manual testing misses, including blind and time-based injection.

**References:** OWASP A03 · T1190 · CWE-89

```bash
# Test specific endpoint for SQL injection
# ONLY run against staging/test environments you own

docker run --rm \
    -v $(pwd)/reports:/reports \
    returntocorp/semgrep \
    semgrep --config=p/php --output=/reports/semgrep-report.json app/

# SQLMap against a specific form
docker run --rm \
    cytopia/sqlmap \
    -u "https://staging.yourapp.com/api/users?id=1" \
    --cookie="laravel_session=YOUR_TEST_SESSION" \
    --level=3 \
    --risk=2 \
    --dbms=mysql \
    --batch \
    --output-dir=/tmp/sqlmap

# Test POST endpoint
docker run --rm cytopia/sqlmap \
    -u "https://staging.yourapp.com/api/search" \
    --method=POST \
    --data="query=test&category=all" \
    --headers="X-XSRF-TOKEN: YOUR_TOKEN\nAccept: application/json" \
    --batch \
    --dbms=mysql
```

- [ ] SQLMap finds zero SQL injection vulnerabilities
- [ ] All API endpoints tested (GET and POST parameters)
- [ ] SQLMap run with authenticated session (to test auth-protected endpoints)

---

### 16.5 🟠 Trivy — container and dependency vulnerability scan

**Why:** Trivy scans Docker images for OS-level CVEs, application dependencies, and misconfigured IaC in one tool.

**References:** OWASP A06 · T1195 · D3FEND D3-SCA

```bash
# Scan Docker image
docker run --rm \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v $(pwd)/reports:/reports \
    aquasec/trivy image \
    --format json \
    --output /reports/trivy-image.json \
    --severity HIGH,CRITICAL \
    your-app:latest

# Scan filesystem (Composer/NPM dependencies)
docker run --rm \
    -v $(pwd):/project \
    -v $(pwd)/reports:/reports \
    aquasec/trivy fs \
    --format json \
    --output /reports/trivy-fs.json \
    --severity HIGH,CRITICAL \
    /project

# Scan IaC (Dockerfile, docker-compose, Terraform)
docker run --rm \
    -v $(pwd):/project \
    aquasec/trivy config \
    --severity HIGH,CRITICAL \
    /project
```

- [ ] Trivy image scan: zero CRITICAL, fewer than 5 HIGH findings
- [ ] Trivy filesystem scan: zero unpatched HIGH/CRITICAL CVEs
- [ ] Trivy IaC scan: no misconfigured Dockerfiles
- [ ] Trivy runs in CI on every build

---

### 16.6 🟠 SSL/TLS testing

```bash
# testssl.sh — comprehensive TLS analysis
docker run --rm \
    -v $(pwd)/reports:/reports \
    drwetter/testssl.sh \
    --jsonfile /reports/testssl-report.json \
    --htmlfile /reports/testssl-report.html \
    --severity MEDIUM \
    https://staging.yourapp.com

# Check specific issues
docker run --rm drwetter/testssl.sh \
    --protocols \      # Check supported TLS versions
    --headers \        # Security headers check
    --cipher-per-proto \ # Cipher suites per protocol
    https://staging.yourapp.com
```

- [ ] TLS 1.0 and 1.1 are disabled
- [ ] No weak ciphers (RC4, DES, EXPORT ciphers absent)
- [ ] Certificate chain valid and not expiring within 30 days
- [ ] HSTS preloading verified

---

### 16.7 🟠 Semgrep — SAST code analysis

**Why:** Semgrep finds security bugs in source code using pattern matching, catching issues that PHPStan misses.

**References:** D3FEND D3-SAST · OWASP A03

```bash
# Run OWASP and PHP security rules
docker run --rm \
    -v $(pwd):/src \
    -v $(pwd)/reports:/reports \
    returntocorp/semgrep \
    semgrep \
    --config=p/php \
    --config=p/laravel \
    --config=p/owasp-top-ten \
    --output=/reports/semgrep-report.json \
    --json \
    /src

# Run in CI — exit 1 on errors
docker run --rm \
    -v $(pwd):/src \
    returntocorp/semgrep \
    semgrep --config=p/php --error /src
```

- [ ] Semgrep PHP rules: zero error findings
- [ ] Semgrep Laravel rules: zero error findings
- [ ] Semgrep OWASP Top Ten rules pass
- [ ] Custom rules written for application-specific patterns

---

### 16.8 🟠 Full pen test report template

```bash
#!/bin/bash
# pentest-all.sh — Run all scanners and generate consolidated report
# Usage: ./pentest-all.sh https://staging.yourapp.com

TARGET=${1:-https://staging.yourapp.com}
DATE=$(date +%Y%m%d)
REPORT_DIR="./pentest-reports/${DATE}"
mkdir -p "${REPORT_DIR}"

echo "=== PHP Laravel Security Scan Report ===" > "${REPORT_DIR}/summary.txt"
echo "Target: ${TARGET}" >> "${REPORT_DIR}/summary.txt"
echo "Date: $(date)" >> "${REPORT_DIR}/summary.txt"
echo "" >> "${REPORT_DIR}/summary.txt"

echo "[1/6] Running ZAP baseline scan..."
docker run --rm -v "${REPORT_DIR}:/zap/wrk" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-baseline.py -t "${TARGET}" -r zap-report.html 2>&1 | \
    tee -a "${REPORT_DIR}/summary.txt"

echo "[2/6] Running Nikto scan..."
docker run --rm -v "${REPORT_DIR}:/reports" \
    frapsoft/nikto \
    -host "${TARGET}" -output /reports/nikto-report.html 2>&1 | \
    tee -a "${REPORT_DIR}/summary.txt"

echo "[3/6] Running TLS test..."
docker run --rm -v "${REPORT_DIR}:/reports" \
    drwetter/testssl.sh \
    --jsonfile /reports/testssl.json \
    --htmlfile /reports/testssl.html \
    "${TARGET}" 2>&1 | tee -a "${REPORT_DIR}/summary.txt"

echo "[4/6] Running Trivy FS scan..."
docker run --rm -v "$(pwd):/project" -v "${REPORT_DIR}:/reports" \
    aquasec/trivy fs --format json \
    --output /reports/trivy-fs.json \
    --severity HIGH,CRITICAL /project 2>&1 | \
    tee -a "${REPORT_DIR}/summary.txt"

echo "[5/6] Running Semgrep..."
docker run --rm -v "$(pwd):/src" -v "${REPORT_DIR}:/reports" \
    returntocorp/semgrep \
    semgrep --config=p/php --config=p/laravel \
    --output=/reports/semgrep.json --json /src 2>&1 | \
    tee -a "${REPORT_DIR}/summary.txt"

echo "[6/6] Running secret scan..."
docker run --rm -v "$(pwd):/repo" \
    trufflesecurity/trufflehog:latest \
    git file:///repo --only-verified 2>&1 | \
    tee -a "${REPORT_DIR}/summary.txt"

echo ""
echo "=== Scan Complete. Reports saved to ${REPORT_DIR} ==="
echo "Review summary.txt and individual HTML reports."
```

- [ ] Pen test script run before every major release
- [ ] All HIGH and CRITICAL findings resolved before go-live
- [ ] Pen test reports archived and dated
- [ ] Annual professional penetration test by third party
- [ ] Pen test findings tracked in issue tracker to closure

---

## Phase 17 — Incident Response & Recovery

### 17.1 🔴 Incident response runbook

**Why:** Without a documented runbook, incident response under pressure is chaotic, slow, and incomplete. Each minute of delay during a breach increases damage.

**References:** NIST CSF RC · D3FEND D3-IR · OWASP A10

```markdown
## Incident Response Runbook — PHP Laravel Application

### Severity Levels
- P1 CRITICAL: Active data breach, ransomware, system compromise
- P2 HIGH: Suspected breach, exposed credentials, service outage
- P3 MEDIUM: Security anomaly, elevated failed logins, malware detected
- P4 LOW: Policy violation, non-critical vulnerability found

### P1 — Active Breach Response (first 30 minutes)

1. CONTAIN (0-5 min)
   - Enable maintenance mode: `php artisan down`
   - Isolate affected containers: `docker stop app`
   - Block malicious IPs at WAF/Cloudflare
   - Revoke all API tokens: `php artisan sanctum:prune-expired --hours=0`

2. ASSESS (5-15 min)
   - Check auth logs: `tail -f storage/logs/security.log`
   - Check Nginx access log for attack patterns
   - Identify affected user accounts
   - Identify data potentially exfiltrated

3. NOTIFY (15-30 min)
   - Notify security lead and management
   - If PII involved: begin 72-hour GDPR notification clock
   - Engage incident response retainer if available

4. PRESERVE EVIDENCE (parallel)
   - Snapshot all running containers before changes
   - Preserve all logs to write-once storage
   - Document all actions taken with timestamps

### Post-Incident
- Root cause analysis within 5 business days
- Patch or control deployed within 10 business days
- Post-mortem shared with team
```

- [ ] Incident response runbook documented and tested
- [ ] Contact list current: security team, legal, PR, cloud provider
- [ ] Maintenance mode tested (`php artisan down` / `up`)
- [ ] Log preservation procedure documented
- [ ] GDPR/privacy breach notification process defined
- [ ] Incident response retainer with security firm in place (recommended)
- [ ] Tabletop exercise conducted annually

---

### 17.2 🟠 Business continuity — RTO and RPO

```php
// Test recovery procedure
// php artisan db:restore --from=s3://backups/mysql/20240101_app.sql.gz.enc

// Verify data integrity after restore
php artisan tinker --execute="
    echo 'Users: ' . App\Models\User::count() . PHP_EOL;
    echo 'Orders: ' . App\Models\Order::count() . PHP_EOL;
    echo 'DB connection: OK' . PHP_EOL;
"
```

- [ ] RTO (Recovery Time Objective) defined: target ≤4 hours for P1
- [ ] RPO (Recovery Point Objective) defined: target ≤1 hour data loss
- [ ] Recovery procedure tested quarterly
- [ ] Runbook includes database restore steps
- [ ] Failover to secondary region documented and tested

---

## Summary — Standards Reference

| Control | Standard | Phase |
|---------|----------|-------|
| SQL Injection | OWASP A03, CWE-89, T1190 | Phase 4 |
| XSS | OWASP A03, CWE-79, T1059.007 | Phase 5 |
| Broken Access Control | OWASP A01, T1078 | Phase 3 |
| Cryptographic Failures | OWASP A02, T1600 | Phase 2, 6 |
| Security Misconfiguration | OWASP A05, T1592 | Phase 6, 10 |
| Vulnerable Components | OWASP A06, T1195 | Phase 9 |
| Auth Failures | OWASP A07, T1110 | Phase 2 |
| Logging Failures | OWASP A09 | Phase 12 |
| Application Patching | ACSC E8 #2 | Phase 14 |
| Restrict Admin Privileges | ACSC E8 #5 | Phase 14 |
| Multi-Factor Auth | ACSC E8 #7 | Phase 2, 14 |
| Backups | ACSC E8 #8 | Phase 14 |
| Least Privilege | CIS Control 6, D3-UAC | Phase 3, 11 |
| Audit Logging | CIS Control 8, D3-ALM | Phase 12 |
| Supply Chain | D3-SCA, T1195 | Phase 9, 13 |
| Network Filtering | D3-NF, T1571 | Phase 10 |
| DAST Testing | D3-DAST | Phase 16 |
| SAST Analysis | D3-SAST | Phase 1, 13 |

---

*Last updated: 2024 — Review annually or after any significant architecture change.*
*Maintainer: Security Team — security@yourcompany.com*
