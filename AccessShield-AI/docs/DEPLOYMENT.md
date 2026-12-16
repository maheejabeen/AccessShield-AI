# AccessShield AI – Deployment Guide

## 1. Build

```powershell
# Backend → backend/target/accessshield-backend-1.0.0.jar
cd backend
mvn clean package

# Frontend → frontend/dist (static files)
cd ../frontend
$env:VITE_API_BASE_URL="https://api.yourcompany.com"
npm ci
npm run build
```

## 2. Production checklist

| # | Item |
|---|---|
| 1 | Set `SEED_DEMO_USERS=false` **or** change the demo passwords immediately after first start. |
| 2 | Set strong secrets as environment variables (not files in the repo): `JWT_SECRET` (base64, 64 bytes) and `APP_ENCRYPTION_KEY` (base64, 32 bytes). Generate with PowerShell: `[Convert]::ToBase64String((1..64 \| % {Get-Random -Max 256}))` or `openssl rand -base64 64`. Keep `APP_ENCRYPTION_KEY` safe – losing it means users must re-enrol MFA. |
| 3 | Use a dedicated MySQL user with least privilege (see `database/schema.sql`), never `root`. |
| 4 | After first start, set `spring.jpa.hibernate.ddl-auto=validate`. |
| 5 | Serve everything over **HTTPS** (TLS 1.2+). Put Nginx / a cloud load balancer in front. |
| 6 | If behind a proxy, set `app.security.trust-forwarded-headers=true` so the real client IP is used (only when the proxy is trusted and overwrites `X-Forwarded-For`). |
| 7 | Set `CORS_ORIGINS` to your exact frontend domain. |
| 8 | Do not expose MySQL (3306) or the backend port publicly – only 443 via the proxy. |
| 9 | Back up the database daily; the audit log is evidence for auditors. |
| 10 | Running more than one backend instance? Move rate limiting to Redis first (in-memory limiter is per instance). |

## 3. Run the backend as a service

```bash
export DB_URL="jdbc:mysql://db-host:3306/accessshield_db?useSSL=true&serverTimezone=UTC"
export DB_USERNAME=accessshield_app
export DB_PASSWORD='***'
export JWT_SECRET='***'
export APP_ENCRYPTION_KEY='***'
export CORS_ORIGINS=https://app.yourcompany.com
export SEED_DEMO_USERS=false
java -jar accessshield-backend-1.0.0.jar
```

On Windows Server you can wrap the same command with NSSM or a scheduled task; on Linux use a `systemd` unit.

## 4. Nginx example (frontend + API on one domain)

```nginx
server {
    listen 443 ssl http2;
    server_name app.yourcompany.com;
    ssl_certificate     /etc/letsencrypt/live/app.yourcompany.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.yourcompany.com/privkey.pem;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options nosniff always;
    add_header Content-Security-Policy "default-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'" always;

    root /var/www/accessshield;            # contents of frontend/dist
    location / { try_files $uri /index.html; }

    location /api/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, do not append
        proxy_set_header Host $host;
    }
}
server { listen 80; server_name app.yourcompany.com; return 301 https://$host$request_uri; }
```

With this setup build the frontend with an **empty** `VITE_API_BASE_URL` (same origin), and set
`trust-forwarded-headers: true`.

## 5. Cloud options

| Need | Option |
|---|---|
| Simple VM | AWS EC2 / Azure VM + Nginx + MySQL (managed: RDS / Azure Database for MySQL) |
| Containers | Build a JAR image (`eclipse-temurin:21-jre`) + static Nginx image; deploy on Azure Container Apps / AWS ECS |
| Frontend only | Any static host (S3 + CloudFront, Azure Static Web Apps, Netlify) |
