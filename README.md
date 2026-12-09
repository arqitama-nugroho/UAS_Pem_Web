# Surpin local stack

Docker Compose runs exactly two services:

- `frontend`: serves the HTML/CSS/JS and the Node.js authentication API in one container.
- `postgres`: stores application and authentication data. Its port is not published to the host.

The browser only connects to the frontend. PostgreSQL is reachable only over the private database network.

`frontend/index.php` redirects to the homepage when used with a PHP-enabled web server. The Docker Compose setup uses the Node.js server, which continues to use `index.html` and does not expose PHP source files.

## Run locally

With Docker running, execute `bash setup.sh` from the repository. In Windows PowerShell, run `bash .\setup.sh` using WSL or Git Bash with Docker Desktop available. Shell scripts are kept with LF line endings so Bash can run them on Windows. The script creates `.env` with fresh secrets if needed, synchronizes the database app role, builds and starts the services, then waits for both healthchecks. Open the ready URL it prints (by default, `http://localhost:8080`).

The script preserves an existing `.env` and database volume. You can optionally set `ADMIN_EMAIL` and a unique, strong `ADMIN_PASSWORD` in `.env` before running it. `.env.example` is a public template; `.env` contains local secrets and should be kept private.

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
docker compose exec -T postgres sh -c 'psql --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --file /docker-entrypoint-initdb.d/00-create-app-user.sql'
docker compose up -d --force-recreate frontend
```

The database may briefly report unhealthy until the role is synchronized. These commands preserve the database volume. Do not use `docker compose down -v` to resolve a password mismatch.

If frontend logs show PostgreSQL error `42P01` (a missing table), update the project files and run `bash setup.sh`. The setup script reapplies the idempotent schema and grants to repair an incomplete initialization without deleting the database volume.
