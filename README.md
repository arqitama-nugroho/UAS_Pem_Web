# Surpin local stack

Docker Compose runs exactly two services:

- `frontend`: serves the HTML/CSS/JS and the Node.js authentication API in one container.
- `postgres`: stores application and authentication data. Its port is not published to the host.

The browser only connects to the frontend. PostgreSQL is reachable only over the private database network.

## Run locally

1. Copy the repository's `.env.example` template to `.env` (`Copy-Item .env.example .env` in PowerShell). `.env.example` is not ignored; only the local secrets file `.env` is ignored.
2. Replace `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD`, and `APP_SECRET` with separate random values. Generate an app secret with `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`.
3. Optionally set `ADMIN_EMAIL` and a unique, strong `ADMIN_PASSWORD` for the first admin account.
4. Run `docker compose up --build` and open `http://localhost:8080`.

On an empty PostgreSQL volume, `db/surpin.sql` initializes the application tables and sample content. Sample profiles are deliberately not login accounts; create accounts through the registration form. PostgreSQL initialization scripts run only once per data volume.

The frontend port binds to loopback for local development; use `http://localhost:8080` or `http://127.0.0.1:8080`. `COOKIE_SECURE=false` is only for local HTTP. In production, set `COOKIE_SECURE=true`, set `APP_ORIGIN` to the exact HTTPS origin, and terminate TLS in a reverse proxy.

## Authentication protections

- Passwords are bcrypt-hashed. Registration is immediate and does not verify email ownership.
- Login and registration use POST forms, an exact Origin check, a double-submit CSRF token, and per-IP/per-identity rate limits.
- Sessions use random opaque tokens; PostgreSQL stores only token hashes. Cookies are HttpOnly, SameSite, and Secure when `COOKIE_SECURE=true`.
- The frontend server checks the session before serving user pages and requires the admin role for admin pages.
- The database app role is a non-superuser; PostgreSQL has no published host port.
- Identity-document intake is disabled. The UI does not collect NIK or identity-document uploads until secure storage and review are implemented.

The rate limiter is process-local for this single-instance setup. Use a shared rate-limit store before scaling the frontend service horizontally.

## Troubleshooting PostgreSQL authentication

If frontend logs show PostgreSQL error `28P01`, the frontend's `POSTGRES_APP_PASSWORD` may not match the password stored for the database role. PostgreSQL initialization scripts run only when the data volume is first created, so changing `.env` later does not update an existing role.

Keep the desired `POSTGRES_APP_PASSWORD` in `.env`, then refresh the database container's environment, synchronize the role, and recreate the frontend:

```powershell
docker compose up -d --force-recreate postgres
docker compose exec -T postgres sh /docker-entrypoint-initdb.d/00-create-app-user.sh
docker compose up -d --force-recreate frontend
```

The database may briefly report unhealthy until the role is synchronized. These commands preserve the database volume. Do not use `docker compose down -v` to resolve a password mismatch.
