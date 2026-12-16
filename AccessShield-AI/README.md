# AccessShield AI

**Intelligent Unauthorized Access Detection and Prevention System**

*Protect Every Access. Detect Every Threat. Secure Every Connection.*

AccessShield AI is a full-stack cybersecurity SaaS product. It watches every sign-in, session and API call,
detects suspicious behaviour (brute force, credential stuffing, stolen tokens, privilege escalation, injection
attacks, phishing), blocks it, and shows administrators clear alerts with recommended actions.

---

## 1. Folder structure

```
AccessShield-AI/
├── backend/                     Spring Boot 3 + Java 21 REST API
│   ├── pom.xml
│   └── src/main/java/com/accessshield/
│       ├── AccessShieldApplication.java
│       ├── config/              SecurityConfig, DataSeeder, secrets bootstrap
│       ├── security/            JWT, filters (rate limit, input inspection, JWT), TOTP MFA, AES crypto, password policy
│       ├── detection/           SecurityMonitor (rule engine), RuleService, PayloadInspector (SQLi/XSS)
│       ├── service/             Auth, sessions, alerts, audit chain, analytics/reports, phishing, breach check, simulation lab
│       ├── controller/          REST endpoints
│       ├── model/               JPA entities
│       ├── repository/          Spring Data JPA repositories
│       ├── dto/                 Request/response records
│       └── exception/           Global JSON error handling
├── frontend/                    React 18 + Vite + Tailwind CSS + Chart.js
│   └── src/
│       ├── api/                 fetch wrapper (adds JWT)
│       ├── context/             AuthContext
│       ├── components/          Layouts, sidebar, notification bell, UI kit
│       └── pages/public|app/    14+ pages
├── database/schema.sql          MySQL schema (reference – tables are auto-created)
├── postman/                     Postman collection with 30 automated API security tests
└── docs/                        Architecture, test cases, deployment, business presentation
```

---

## 2. What you need (Windows)

| Tool | Version | Check with |
|---|---|---|
| JDK | 21 | `java -version` |
| Node.js | 20 LTS or newer | `node -v` |
| MySQL Server | 8.x | MySQL Workbench or `mysql --version` |
| VS Code | latest | – |
| Maven | 3.9+ (optional, see below) | `mvn -v` |

VS Code extensions (VS Code will suggest them when you open the folder):
**Extension Pack for Java**, **Spring Boot Extension Pack**, **Tailwind CSS IntelliSense**.

---

## 3. Run the backend

### Option A – with MySQL (normal)

1. Start MySQL. The database `accessshield_db` is created automatically.
2. Open a terminal in VS Code (**Terminal → New Terminal**, PowerShell):

```powershell
cd backend
$env:DB_USERNAME="root"
$env:DB_PASSWORD="your_mysql_password"
mvn spring-boot:run
```

No Maven installed? Open `backend/src/main/java/com/accessshield/AccessShieldApplication.java`
in VS Code and click **Run** above `main` (VS Code's Java extension downloads the dependencies).
Set the DB password first in `backend/src/main/resources/application.yml` → `password: ${DB_PASSWORD:root}`
(replace `root` with your MySQL password) if you use this option.

### Option B – quick demo without MySQL (in-memory H2)

```powershell
cd backend
mvn spring-boot:run "-Dspring-boot.run.profiles=h2"
```

(Data is lost when you stop the server.)

When you see `Started AccessShieldApplication`, the API runs at **http://localhost:8080**.
Check: open http://localhost:8080/api/public/health

> On first start the app creates `backend/config/local-secrets.properties` with random JWT and
> encryption keys. This file is in `.gitignore` – never commit it.

---

## 4. Run the frontend

Open a **second** terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open **http://localhost:5173**. (Vite forwards `/api` calls to port 8080, so no CORS setup is needed.)

---

## 5. Demo accounts

Created automatically on first start (turn off with `SEED_DEMO_USERS=false`):

| Role | Email | Password |
|---|---|---|
| Administrator | `admin@accessshield.local` | `Shield#Ops2026!` |
| Employee | `employee@accessshield.local` | `Secure#Desk2026!` |

Change these passwords (or set `ADMIN_PASSWORD` / `EMPLOYEE_PASSWORD` env vars) before any real use.

---

## 6. Five-minute demo script

1. **Landing page** → show tagline, modules, "basic auth vs AccessShield" table, Pricing, About, Contact.
2. **Sign in as employee.** On *My Security*: security score, devices, sessions.
   - Click **Confidential Finance Report** → blocked (403) and logged.
   - Set up **MFA** with Google/Microsoft Authenticator (scan QR, enter code).
   - Go to **Phishing & Credentials** → analyze the sample email and URL; run a breach check.
3. **Sign out. Try 5 wrong passwords** for the employee → account locks (HTTP 423).
4. **Sign in as admin** → *Admin Dashboard*: failed logins, blocked attempts, alerts, charts. The bell shows new alerts.
5. *Threat Monitoring* → open the brute-force alert → see recommended action → **Revoke sessions** / **Suspend** / **Resolve**.
6. *User Management* → **Unlock** the employee, or **Reset password** (temporary password, forced change at next login).
7. *Attack Simulation* → **Run all scenarios** → every check shows expected vs actual status. New alerts appear (tagged SIMULATION).
8. *Security Reports* → weekly report, recommendations, **CSV export**, **Print / PDF**.
9. *Threat Monitoring → Audit integrity* → **Verify audit chain** (tamper-evident log).
10. *Security Settings* → change a rule (e.g. lockout threshold 5 → 3) and show it takes effect immediately.

---

## 7. Testing

- **Unit tests:** `cd backend` → `mvn test` (payload detection, password policy, TOTP, phishing analyzer).
- **API security tests (Postman):** import `postman/AccessShield-API-Tests.postman_collection.json` →
  *Run collection* (keep the order). 30 requests with automatic pass/fail checks.
- **Built-in Attack Simulation Lab:** Admin → Attack Simulation → *Run all scenarios*.
- **OWASP ZAP / Burp Suite / Nmap:** see `docs/TEST-CASES.md` (section 4). Only scan **your own local** deployment.

Full test case list with expected results: `docs/TEST-CASES.md`.

---

## 8. Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `DB_URL` | local MySQL `accessshield_db` | JDBC URL |
| `DB_USERNAME` / `DB_PASSWORD` | `root` / `root` | MySQL login |
| `JWT_SECRET` | auto-generated file | Base64, ≥ 32 bytes |
| `APP_ENCRYPTION_KEY` | auto-generated file | Base64, exactly 32 bytes (AES-256) |
| `JWT_EXPIRATION_MINUTES` | 30 | Session / token lifetime |
| `CORS_ORIGINS` | `http://localhost:5173` | Allowed frontend origins |
| `BREACH_CHECK_ENABLED` | true | HIBP k-anonymity password check |
| `APP_TIMEZONE` | Asia/Kolkata | For the "unusual login time" rule |
| `SEED_DEMO_USERS` | true | Create demo accounts |

Frontend production build: set `VITE_API_BASE_URL` (see `frontend/.env.example`) then `npm run build`.

---

## 9. Troubleshooting

| Problem | Fix |
|---|---|
| `Access denied for user 'root'` | Set `$env:DB_PASSWORD` to your real MySQL password. |
| `Communications link failure` | MySQL service is not running (Services → MySQL80 → Start). |
| Port 8080 in use | `$env:PORT="8081"` and change the target in `frontend/vite.config.js`. |
| Frontend says "Cannot reach the AccessShield server" | Start the backend first. |
| MFA code always wrong | Your phone/PC clock must be correct (automatic time). |
| Breach check says "Could not reach the breach database" | The server needs internet access to `api.pwnedpasswords.com`. Registration still works (check is skipped). |
| `mvn` not recognized | Install Maven and add its `bin` folder to PATH, or use the VS Code **Run** button. |

---

## 10. Honest scope (what is and is not in this MVP)

**Working in this MVP:** registration, login, BCrypt, JWT with server-side session revocation, TOTP MFA,
password policy + breach check, lockout and admin recovery, RBAC, rate limiting, SQLi/XSS input inspection,
12 configurable detection rules, alerts with response actions, tamper-evident audit log, dashboard,
reports + CSV, phishing URL/email analysis, attack simulation lab (8 scenarios), all 14 pages.

**Not included yet (roadmap):** machine-learning anomaly detection (the engine has a clear hook for it),
IP geolocation, email/SMS alert delivery, WebSocket push (the UI polls every 15–20 s), SIEM connectors,
strict data isolation between multiple customer organizations (the data model has organizations, but
queries are not yet tenant-filtered), and a distributed rate limiter (in-memory now; use Redis when running
more than one backend instance).
