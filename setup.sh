#!/usr/bin/env bash
set -eu

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$ROOT_DIR/.env"
TEMP_ENV_FILE=""

cleanup() {
  if [[ -n "$TEMP_ENV_FILE" && -f "$TEMP_ENV_FILE" ]]; then
    rm -f "$TEMP_ENV_FILE"
  fi
}
trap cleanup EXIT

fail() {
  printf 'Setup failed: %s\n' "$*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || fail 'Docker is required. Install Docker Desktop or Docker Engine.'
command -v openssl >/dev/null 2>&1 || fail 'OpenSSL is required to generate local secrets.'
docker compose version >/dev/null 2>&1 || fail 'Docker Compose v2 is required.'
docker info >/dev/null 2>&1 || fail 'Docker is not running. Start Docker and try again.'

[[ -f "$ROOT_DIR/.env.example" ]] || fail '.env.example is missing.'

if [[ ! -f "$ENV_FILE" ]]; then
  cp "$ROOT_DIR/.env.example" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  printf 'Created .env from .env.example.\n'
fi

set_secret_if_missing() {
  local key="$1"
  local value="$2"
  local prefix="${key}="

  TEMP_ENV_FILE="$(mktemp "${ENV_FILE}.XXXXXX")"
  awk -v prefix="$prefix" -v value="$value" '
    BEGIN { found = 0 }
    index($0, prefix) == 1 {
      current = substr($0, length(prefix) + 1)
      if (!found && (current == "" || current ~ /^replace-with/)) {
        print prefix value
      } else {
        print
      }
      found = 1
      next
    }
    { print }
    END {
      if (!found) print prefix value
    }
  ' "$ENV_FILE" > "$TEMP_ENV_FILE" || fail "Could not update $key in .env."
  chmod 600 "$TEMP_ENV_FILE"
  mv "$TEMP_ENV_FILE" "$ENV_FILE"
  TEMP_ENV_FILE=""
}

set_secret_if_missing POSTGRES_PASSWORD "$(openssl rand -hex 32)"
set_secret_if_missing POSTGRES_APP_PASSWORD "$(openssl rand -hex 32)"
set_secret_if_missing APP_SECRET "$(openssl rand -hex 32)"
chmod 600 "$ENV_FILE"

if grep -Eq '^(POSTGRES_PASSWORD|POSTGRES_APP_PASSWORD|APP_SECRET)=replace-with' "$ENV_FILE"; then
  fail 'Replace the placeholder secrets in .env, then run setup.sh again.'
fi

cd "$ROOT_DIR"

printf 'Starting PostgreSQL...\n'
docker compose up -d postgres

postgres_ready=false
for ((attempt = 0; attempt < 60; attempt++)); do
  if docker compose exec -T postgres sh -lc \
    'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB" >/dev/null 2>&1'; then
    postgres_ready=true
    break
  fi
  sleep 2
done

if [[ "$postgres_ready" != true ]]; then
  docker compose logs --no-color --tail=80 postgres >&2
  fail 'PostgreSQL did not become ready.'
fi

printf 'Synchronizing the application database role...\n'
MSYS_NO_PATHCONV=1 docker compose exec -T postgres sh -c \
  'psql --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --file /docker-entrypoint-initdb.d/00-create-app-user.sql'

printf 'Applying the database schema and grants...\n'
MSYS_NO_PATHCONV=1 docker compose exec -T postgres sh -c \
  'psql --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --file /docker-entrypoint-initdb.d/01-surpin.sql'
MSYS_NO_PATHCONV=1 docker compose exec -T postgres sh -c \
  'psql --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --file /docker-entrypoint-initdb.d/02-grant-app-access.sql'

printf 'Building and starting the frontend...\n'
docker compose up --build -d frontend

services_healthy=false
for ((attempt = 0; attempt < 60; attempt++)); do
  frontend_id="$(docker compose ps -q frontend)"
  postgres_id="$(docker compose ps -q postgres)"
  if [[ -n "$frontend_id" && -n "$postgres_id" ]]; then
    frontend_health="$(docker inspect --format='{{.State.Health.Status}}' "$frontend_id" 2>/dev/null || true)"
    postgres_health="$(docker inspect --format='{{.State.Health.Status}}' "$postgres_id" 2>/dev/null || true)"
    if [[ "$frontend_health" == healthy && "$postgres_health" == healthy ]]; then
      services_healthy=true
      break
    fi
    if [[ "$frontend_health" == unhealthy || "$postgres_health" == unhealthy ]]; then
      break
    fi
  fi
  sleep 2
done

if [[ "$services_healthy" != true ]]; then
  docker compose ps >&2
  docker compose logs --no-color --tail=80 >&2
  fail 'The services did not become healthy. See the logs above.'
fi

published_port="$(docker compose port frontend 8080)"
published_port="${published_port##*:}"
printf '\nSurpin is ready: http://localhost:%s\n' "$published_port"
printf 'The database volume is persistent. Keep .env safe; it contains your generated secrets.\n'
