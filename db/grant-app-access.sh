#!/bin/sh
set -eu

: "${POSTGRES_APP_USER:?POSTGRES_APP_USER is required}"

psql \
  --set=ON_ERROR_STOP=1 \
  --set=app_user="$POSTGRES_APP_USER" \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --file /tmp/grant-app-access.sql
