# AuditMAL — Security-First Email & Password Authentication Blueprint

> **Goal**: Production-grade, defense-in-depth email + password authentication for `auditmal_server.py` (FastAPI + SQLite `auditmal_users.db` + React) with strict per-user Portfolio Vault isolation.

---

## 1. Password Storage (Argon2id + Server-Side Pepper)
- **Algorithm**: **Argon2id** via `argon2-cffi` (OWASP-recommended; resists both GPU and ASIC cracking).
- **Parameters**: `time_cost=3`, `memory_cost=65536` (64 MiB), `parallelism=4`, `hash_len=32`, `salt_len=16`.
- **Per-User Salt + `.env` Pepper**:
  - Argon2id generates a unique random salt per user automatically.
  - Before hashing or verifying, compute `HMAC-SHA256(key=AUTH_PEPPER, msg=normalized_password)` where `AUTH_PEPPER` is a 256-bit secret stored **only** in `.env` (never in SQLite or Git).
- **Password Policy**:
  - Length: **12 to 128 characters** (the 128-char upper bound prevents hashing DoS).
  - Normalize with Unicode `NFKC`; never strip or silently truncate spaces.

---

## 2. Session Management (Opaque Server-Side Tokens in `HttpOnly` Cookies)
- **Never store auth tokens in `localStorage` or `sessionStorage`** (vulnerable to XSS exfiltration).
- **Token Generation**: `secrets.token_urlsafe(32)` (256 bits of CSPRNG entropy).
- **Hashed DB Storage**: Store only `SHA-256(raw_token)` in `sessions.token_hash` so a leaked `auditmal_users.db` cannot hijack active sessions.
- **Cookie Flags**:
  - `httponly=True` — inaccessible to `document.cookie` / JavaScript.
  - `samesite="lax"` (or `"strict"`) — mitigates CSRF.
  - `secure=True` — enforced in production behind HTTPS (auto-disabled only on `localhost` dev).
- **Lifecycle**:
  - Sliding idle timeout (24 hours) + absolute lifetime (7 days).
  - Rotate session ID immediately upon login and password change.
  - Instant server-side revocation via `/api/auth/logout` and `/api/auth/logout-all`.

---

## 3. FastAPI Hardening (`auditmal_server.py`)
1. **CORS Lockdown**:
   - Replace `CORSMiddleware(allow_origins=["*"])` with explicit origins (`ALLOWED_ORIGINS` from `.env`, e.g. `http://localhost:8000` in dev, `https://yourdomain.com` in prod) and `allow_credentials=True`.
2. **CSRF Protection**:
   - Double-submit cookie (`csrf_token`, readable by JS) paired with required `X-CSRF-Token` header on all `POST`, `PUT`, `PATCH`, and `DELETE` requests, verified with `hmac.compare_digest`.
   - Enforce `Origin` / `Referer` allowlist checks on state-changing routes.
3. **Security Headers Middleware**:
   - `X-Frame-Options: DENY`
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: strict-origin-when-cross-origin`
   - `Content-Security-Policy` (strict script/style/connect sources)
   - `Strict-Transport-Security: max-age=31536000; includeSubDomains` (when `HTTPS=true`)

---

## 4. Anti-Enumeration, Timing & Brute-Force Defenses
- **No Account Enumeration**: Login always returns HTTP `401` with `"Invalid email or password"` whether the email exists or not.
- **Constant-Time Verification**: If an email is not found in `users`, run a dummy Argon2id verify against a precomputed hash so response times do not leak account existence.
- **Rate Limiting & Lockout**:
  - Track failed login attempts per IP and per email (`failed_login_count`, `locked_until` in SQLite).
  - Lock out for 15 minutes after 5 consecutive failures with exponential backoff.
- **Parameterized SQL Everywhere**: Use `?` placeholders in every SQLite query; validate all request bodies with strict Pydantic models.

---

## 5. SQLite Schema (`auditmal_users.db`)

```sql
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    is_verified INTEGER NOT NULL DEFAULT 0,
    totp_secret TEXT,
    failed_login_count INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    last_seen_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS portfolio_holdings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    ticker TEXT NOT NULL,
    shares REAL NOT NULL,
    avg_cost REAL NOT NULL,
    dividends_received REAL NOT NULL DEFAULT 0.0,
    updated_at REAL NOT NULL,
    UNIQUE(user_id, ticker),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
```

---

## 6. Auth API Surface
- `POST /api/auth/signup` — Validate email & password (12–128 chars), Argon2id + pepper hash, create user, set `HttpOnly` session + CSRF cookies.
- `POST /api/auth/login` — Rate-limit & lockout check, constant-time Argon2id verify, rotate session, set cookies.
- `POST /api/auth/logout` — Delete current session hash from `sessions` and clear cookies.
- `POST /api/auth/logout-all` — Delete all session hashes for `current_user.id` and clear cookies.
- `GET /api/auth/me` — Return `{ "id": ..., "email": ... }` (never `password_hash` or `totp_secret`).
- **Protected Routes**: All `/api/portfolio*` endpoints require `current_user = Depends(get_current_user)` and filter strictly by `WHERE user_id = ?`.

---

## 7. Production Deployment Checklist
- Serve exclusively behind HTTPS (Caddy, Nginx, or Cloudflare Tunnel) with `COOKIE_SECURE=true`.
- Set a high-entropy `AUTH_PEPPER` in `.env` and ensure `.env` and `*.db` are in `.gitignore`.
- Optional next phase: TOTP 2FA (`pyotp` + QR code) and email verification / password reset tokens (hashed in SQLite, 15-minute expiry, single-use).
