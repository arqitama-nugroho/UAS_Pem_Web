# Surpin local stack

Docker Compose runs exactly two services:

- `frontend`: serves the HTML/CSS/JS and the Node.js authentication API in one container.
- `postgres`: stores application and authentication data. Its port is not published to the host.

The browser only connects to the frontend. PostgreSQL is reachable only over the private database network.

## Run locally

1. Copy `.env.example` to `.env`.
2. Replace `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD`, and `APP_SECRET` with separate random values. Generate an app secret with `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`.
3. Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, and `SMTP_FROM`. Email verification and account creation remain disabled until a mail provider is configured.
4. Optionally set `ADMIN_EMAIL` and a unique, strong `ADMIN_PASSWORD` for the first admin account.
5. Run `docker compose up --build` and open `http://localhost:8080`.

On an empty PostgreSQL volume, `db/surpin.sql` initializes the application tables and sample content. Sample profiles are deliberately not login accounts; create accounts through the verified registration flow. PostgreSQL initialization scripts run only once per data volume.

The frontend port binds to loopback for local development. `COOKIE_SECURE=false` is only for local HTTP. In production, set `COOKIE_SECURE=true`, set `APP_ORIGIN` to the HTTPS origin, and terminate TLS in a reverse proxy.

## Authentication protections

- Passwords are bcrypt-hashed. Registration verifies email with a random, short-lived OTP; only a keyed digest of the code is stored.
- Login, registration, and OTP verification use POST forms, an exact Origin check, a double-submit CSRF token, and per-IP/per-identity rate limits.
- Sessions use random opaque tokens; PostgreSQL stores only token hashes. Cookies are HttpOnly, SameSite, and Secure when `COOKIE_SECURE=true`.
- The frontend server checks the session before serving user pages and requires the admin role for admin pages.
- The database app role is a non-superuser; PostgreSQL has no published host port.
- Identity-document intake is disabled. The UI does not collect NIK or identity-document uploads until secure storage and review are implemented.

The rate limiter is process-local for this single-instance setup. Use a shared rate-limit store before scaling the frontend service horizontally.
