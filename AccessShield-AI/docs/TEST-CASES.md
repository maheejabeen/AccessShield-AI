# AccessShield AI – Test Cases

Fill the **Actual result** column when you run the tests on your machine (Postman runner shows pass/fail for each).
"Verified so far" at the bottom lists what was already checked while building.

## 1. Functional and security test cases (API)

Postman collection: `postman/AccessShield-API-Tests.postman_collection.json` (same IDs).

| ID | Test | Input / steps | Expected result | Actual result |
|---|---|---|---|---|
| TC01 | Health check | `GET /api/public/health` | 200, status UP | |
| TC02 | Administrator login | admin email + correct password | 200, JWT returned, role ADMIN | |
| TC03 | Normal employee login | employee email + correct password | 200, JWT returned, role EMPLOYEE | |
| TC04 | Profile does not leak secrets | `GET /api/me` | 200, no `passwordHash` / MFA secret in body | |
| TC05 | Weak password rejected | register with `password` | 400 `WEAK_PASSWORD` | |
| TC06 | Registration | new email + strong password | 201, role EMPLOYEE (cannot self-register as admin) | |
| TC07 | Repeated failed logins | wrong password ×4 | 401 each, LOGIN_FAILURE events | |
| TC08 | Lockout | 5th wrong password | 423 `ACCOUNT_LOCKED`, ACCOUNT_LOCKED event, BRUTE_FORCE alert | |
| TC08b | Locked account | correct password while locked | 423 (correct password does not bypass lock) | |
| TC09 | Unauthorized admin API access | employee JWT → `GET /api/admin/users` | 403, PRIVILEGE_ESCALATION_ATTEMPT event + alert | |
| TC10 | Sensitive resource | employee → `/api/resources/admin/finance-report` | 403 | |
| TC11 | Allowed resource | employee → `/api/resources/employee/handbook` | 200 | |
| TC12 | Invalid JWT | `Authorization: Bearer this.is.notvalid` | 401 `TOKEN_INVALID`, INVALID_TOKEN event | |
| TC13 | Tampered JWT | real token with changed signature | 401 | |
| TC14 | No token | `GET /api/admin/dashboard` without token | 401 | |
| TC15 | SQL injection (login) | email = `admin@accessshield.local' OR '1'='1` | 400 `MALICIOUS_INPUT`, SQL_INJECTION_ATTEMPT event | |
| TC16 | SQL injection (query) | `q=' UNION SELECT email, password_hash FROM users --` | 400 `MALICIOUS_INPUT` | |
| TC17 | No false positive | `q=security policy` | 200 with results | |
| TC18 | XSS input | contact message with `<script>alert('xss')</script>` | 400 `MALICIOUS_INPUT`, XSS_ATTEMPT event | |
| TC19 | Normal form | plain contact message | 201 | |
| TC20 | Phishing URL | `http://paypa1-secure-login.xyz/verify` | 200, verdict LIKELY_PHISHING, PHISHING_DETECTED event | |
| TC21 | Dashboard | admin `GET /api/admin/dashboard` | 200, failed logins > 0 | |
| TC22 | Alerts generated | `GET /api/admin/alerts?status=OPEN` | ≥ 1 open alert | |
| TC23 | Event search | filter type PRIVILEGE_ESCALATION_ATTEMPT | ≥ 1 event | |
| TC24 | Audit integrity | `GET /api/admin/audit/verify` | `valid: true` | |
| TC25 | Expired JWT | Simulation `EXPIRED_JWT` | 401 for expired token and for revoked-session token; `passed: true` | |
| TC26 | Suspicious API patterns + all attacks | Simulation `FULL_SUITE` | `passed: true`, events and alerts created | |
| TC27 | Logout | `POST /api/auth/logout` | 200 | |
| TC28 | Stolen token after logout | reuse employee token | 401 `SESSION_REVOKED`, REVOKED_SESSION_USE event + alert | |
| TC29 | Admin sees locked user | `GET /api/admin/users?q=<test email>` | status LOCKED | |

## 2. UI test cases (manual)

| ID | Test | Expected | Actual |
|---|---|---|---|
| UI01 | Employee opens an `/app/admin` URL directly | Redirected to *My Security* with "administrators only" message; API also returns 403 | |
| UI02 | MFA setup | QR code shown; correct code enables MFA; next login asks for code | |
| UI03 | MFA wrong code ×5 | Account locks (MFA failures count as failed attempts) | |
| UI04 | Admin resets a password | Temporary password shown once; user is forced to change it at login | |
| UI05 | Admin revokes a session in Access Control | That user's next request returns 401 and they are sent to login | |
| UI06 | Notification bell | New alert appears within ~15 s with severity badge | |
| UI07 | Security Settings – change lockout threshold to 3 | 3rd failed login now locks the account | |
| UI08 | Reports – CSV export | File downloads; values starting with `=` are escaped (no Excel formula injection) | |
| UI09 | Responsive layout | Sidebar becomes a menu on mobile width | |
| UI10 | Breach check with `Password123!` | Reported as exposed (requires internet); only a 5-char hash prefix is sent | |

## 3. Attack Simulation Lab scenarios

| Scenario | Requests | Expected |
|---|---|---|
| BRUTE_FORCE | 6 wrong passwords on lab account | attempts 1–4 → 401, 5–6 → 423; BRUTE_FORCE alert |
| CREDENTIAL_STUFFING | 4 accounts from one IP | 401 each; CREDENTIAL_STUFFING alert (CRITICAL) |
| PRIVILEGE_ESCALATION | employee token → 4 admin APIs + 1 allowed | 403 ×4, 200 ×1; alert escalates to CRITICAL |
| INVALID_JWT | wrong-key, `alg:none`, tampered, garbage, MFA token as access token | 401 ×5; TOKEN_ABUSE alert (5 bad tokens from one IP) |
| EXPIRED_JWT | expired token, valid token, token after logout | 401, 200, 401 |
| API_FLOOD | threshold + 15 requests | first block exactly at request threshold + 1 (429); REQUEST_FLOOD alert |
| SQL_INJECTION | 5 payloads + 1 normal search | 400 ×5, 200 ×1 |
| XSS | 5 payloads + 1 normal message | 400 ×5, 201 ×1 |

## 4. External tool testing (authorized, local only)

Only test your **own** local deployment. Never scan systems you do not own or have written permission to test.

**OWASP ZAP**
1. Start backend (8080) and frontend (5173).
2. ZAP → *Automated Scan* → URL `http://localhost:5173` → use *traditional spider* + *AJAX spider*.
3. For API: *Import → OpenAPI* is not provided; instead use *Manual Explore* with the ZAP browser, sign in as employee,
   browse all pages, then *Active Scan* the `localhost:8080` node.
4. Expected: injection probes return 400 `MALICIOUS_INPUT`; many requests will be rate-limited (429) – that is the protection working.
   For a deeper scan, temporarily raise the REQUEST_FLOOD threshold in Security Settings.
5. Record alerts by risk level; check security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) on API responses.

**Burp Suite Community** – proxy the browser, capture `POST /api/auth/login`, send to *Repeater*:
change the email to an injection payload (expect 400), remove/alter the `Authorization` header (expect 401),
replay an employee token against `/api/admin/users` (expect 403).

**Nmap** – `nmap -sV -p 1-10000 localhost` → only the expected ports (3306 MySQL, 5173 Vite, 8080 API) should be open.
In production only 443 should be public; MySQL must not be exposed.

## 5. Verified so far (during development)

| Item | Result |
|---|---|
| Frontend production build (`npm run build`) | ✅ Built successfully (Vite 6) |
| All 70 Java source files – syntax check (`javac` parser) | ✅ No syntax errors |
| Payload inspector: 11 attack payloads detected, 10 normal inputs allowed | ✅ Passed (standalone run) |
| Password policy, TOTP (RFC 6238 test vector), phishing URL/email verdicts | ✅ Passed (standalone run) |
| Full backend build and API test run (TC01–TC29) | ⏳ Run on your machine: `mvn test`, then the Postman collection |
