# AccessShield AI – System Architecture

## 1. High-level design

```mermaid
flowchart LR
    U[Employee / Admin browser<br/>React + Vite + Tailwind] -- HTTPS + JWT --> F
    subgraph Backend [Spring Boot 3 · Java 21]
      F[Security filter chain] --> C[REST controllers]
      C --> S[Services]
      S --> D[Detection engine<br/>SecurityMonitor + RuleService]
      D --> A[Alert service]
      S --> L[Audit service<br/>hash chain]
      D --> L
    end
    S --> DB[(MySQL 8)]
    L --> DB
    A --> DB
    S -. k-anonymity prefix only .-> H[Have I Been Pwned<br/>Pwned Passwords API]
    SIM[Attack Simulation Lab] -- localhost HTTP --> F
```

Layers are separated: **frontend**, **API**, **security filters**, **detection engine**, **database**.

## 2. Request pipeline (every API call)

| Order | Filter | What it does |
|---|---|---|
| 1 | `RequestMetadataFilter` | Finds client IP, user agent, device fingerprint (SHA-256). Marks Simulation Lab traffic. |
| 2 | `RateLimitFilter` | Sliding window per IP: general API limit (rule `REQUEST_FLOOD`, default 120/min) and 20/min on login/register. Returns 429. |
| 3 | `JwtAuthFilter` | Verifies JWT signature, issuer, expiry and type; checks the session (`jti`) is not revoked; loads role **from the database**; blocks locked/suspended users and forces password change when required. |
| 4 | `InputInspectionFilter` | Scans query params and JSON strings (never passwords) for SQL injection / XSS signatures. Returns 400 and logs. |
| 5 | Spring Security authorization | URL rules: `/api/admin/**`, `/api/simulation/**`, `/api/resources/admin/**` → ADMIN only. Denials are logged as privilege escalation. |
| 6 | Controller → Service → JPA | Validation (`@Valid`), parameterized queries only. |

## 3. Detection engine

Every security event goes through `SecurityMonitor.record()`:
1. `AuditService.persist()` writes the event in its own transaction with `hash = SHA-256(previousHash | fields)`.
2. The event is evaluated against configurable rules (`detection_rules` table, editable in **Security Settings**).
3. Matching rules raise alerts (`AlertService.raise()`), which are de-duplicated (same rule + user/IP → occurrence count increases).
4. Risk scores of affected users are increased (shown as *high-risk accounts*).

| Rule key | Triggers when | Default |
|---|---|---|
| ACCOUNT_LOCKOUT | N failed logins in a row → lock for W min | 5, 15 min, HIGH |
| BRUTE_FORCE | N failed logins on one account within W min | 5 / 10 min, HIGH |
| CREDENTIAL_STUFFING | one IP fails on N different accounts within W min | 3 / 10 min, CRITICAL |
| NEW_DEVICE | login from an unseen device fingerprint | MEDIUM |
| UNUSUAL_TIME | login between 00:00 and N:00 (business time zone) | 5, LOW |
| ACCOUNT_COMPROMISE | successful login after ≥ N recent failures | 3 / 30 min, CRITICAL |
| TOKEN_ABUSE | N invalid / expired / revoked tokens from one IP; any reuse of a revoked session | 5 / 10 min, HIGH |
| PRIVILEGE_ESCALATION | non-admin calls an admin resource (CRITICAL at N attempts) | 3 / 15 min, HIGH |
| REQUEST_FLOOD | more than N API requests per IP per W min | 120 / 1 min, MEDIUM |
| INJECTION | SQLi / XSS signature in input | HIGH |
| PHISHING | analysed URL/email scored ≥ N | 70, MEDIUM |
| CREDENTIAL_EXPOSURE | user's password found in breach data | HIGH |

**Machine-learning ready:** `SecurityMonitor.analyze()` receives the full event stream. A future ML
analyzer (e.g. Isolation Forest per user behaviour) can be added there and return an anomaly score that
raises alerts through the same `AlertService`.

## 4. Authentication design

- Passwords: BCrypt cost 12; policy (10+ chars, upper, lower, number, symbol, no name/email, not common, not breached).
- Login timing is equalised for unknown emails (dummy BCrypt check) and the error message is generic.
- JWT (HS256) lifetime 30 min; `jti` = server-side session id → logout and admin revocation work immediately.
- MFA: RFC 6238 TOTP (authenticator apps); secret encrypted with AES-256-GCM; MFA step uses a separate 5-minute token type.
- Recovery: admin unlock, admin MFA reset, admin password reset → one-time temporary password + forced change.

## 5. Data model

See `database/schema.sql`. Main tables: `organizations`, `users`, `user_sessions`, `known_devices`,
`security_events` (hash chain), `alerts`, `detection_rules`, `simulation_runs`, `contact_messages`.

## 6. REST API summary

| Area | Endpoints |
|---|---|
| Public | `GET /api/public/health`, `GET /api/public/plans`, `POST /api/public/contact` |
| Auth | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/mfa/verify`, `POST /api/auth/logout` |
| My account | `GET /api/me`, `GET /api/me/overview`, `GET /api/me/sessions`, `DELETE /api/me/sessions/{id}`, `GET /api/me/activity`, `POST /api/me/password`, `POST /api/me/mfa/setup|enable|disable` |
| Protection | `POST /api/phishing/analyze-url`, `POST /api/phishing/analyze-email`, `GET /api/breach/range/{prefix}`, `POST /api/breach/report` |
| Resources (RBAC demo) | `GET /api/resources/employee/handbook`, `GET /api/resources/admin/finance-report` (ADMIN), `GET /api/resources/search?q=` |
| Admin – monitoring | `GET /api/admin/dashboard`, `GET /api/admin/events`, `GET /api/admin/events/export`, `GET /api/admin/audit/verify`, `GET /api/admin/reports?period=` |
| Admin – alerts | `GET /api/admin/alerts`, `GET /api/admin/alerts/recent`, `GET /api/admin/alerts/{id}`, `POST …/acknowledge`, `…/resolve`, `…/suspend-user`, `…/revoke-sessions` |
| Admin – users/access | `GET /api/admin/users`, `PATCH /api/admin/users/{id}/role`, `POST …/lock`, `…/unlock`, `…/suspend`, `…/activate`, `…/reset-password`, `…/reset-mfa`, `…/reset-risk`, `…/revoke-sessions`, `GET /api/admin/sessions`, `DELETE /api/admin/sessions/{id}`, `GET /api/admin/access/matrix` |
| Admin – settings | `GET /api/admin/rules`, `PUT /api/admin/rules/{key}`, `GET /api/admin/contact-messages` |
| Simulation lab | `GET /api/simulation/scenarios`, `POST /api/simulation/run`, `GET /api/simulation/history` |

## 7. Five-year evolution plan

| Phase | Capability | Where it plugs in |
|---|---|---|
| 1 (now) | Rule engine, MFA, RBAC, audit chain, simulation lab | current code |
| 2 | ML anomaly scoring, per-user behaviour baselines | `SecurityMonitor.analyze()` |
| 2 | Redis rate limiting + session cache for horizontal scaling | `RateLimitFilter`, `SessionService` |
| 3 | Zero Trust: device posture + continuous re-verification per request | `JwtAuthFilter` |
| 3 | SIEM export (Syslog/CEF, Splunk, Sentinel), webhook alerts | `AlertService`, `AuditService` |
| 4 | Threat-intel IP reputation feeds, geolocation | `RequestMetadataFilter` |
| 4 | Multi-tenant isolation (organization_id filter on every query) | repositories |
| 5 | SSO/OIDC/SAML and IAM integrations, automated response playbooks | `AuthService`, `AlertService` |
