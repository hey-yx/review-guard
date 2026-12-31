#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
HOST="${HOST:-huadong-aliyun}"
REMOTE_DIR="/opt/review-guard"
REMOTE_NGINX="/opt/1panel/www/sites/hey-yx.com/proxy/85-review-guard.conf"
XDB="${XDB:-$ROOT/../account-oauth-hub/core/data/ip2region_v4.xdb}"

ssh "$HOST" "mkdir -p '$REMOTE_DIR/data'"

rsync -az --delete \
  --exclude '.git' \
  --exclude '.env' \
  --exclude 'data' \
  --exclude 'review-guard' \
  --exclude 'link-gate' \
  "$ROOT/" "$HOST:$REMOTE_DIR/"

if [ -f "$XDB" ]; then
  rsync -az "$XDB" "$HOST:$REMOTE_DIR/data/ip2region_v4.xdb"
fi

scp "$ROOT/deploy/nginx.conf" "$HOST:$REMOTE_NGINX.tmp"

ssh "$HOST" "set -e
cd '$REMOTE_DIR'
mkdir -p data
chmod 700 data
chown 10001:10001 data data/*
if [ ! -f .env ]; then
  umask 077
  cat > .env <<EOF
REVIEW_GUARD_LISTEN=0.0.0.0:8090
REVIEW_GUARD_DATA_FILE=/app/data/state.json
REVIEW_GUARD_XDB_PATH=/app/data/ip2region_v4.xdb
REVIEW_GUARD_ADMIN_TOKEN=\$(openssl rand -hex 32)
REVIEW_GUARD_COOKIE_SECRET=\$(openssl rand -hex 32)
REVIEW_GUARD_SECURE_COOKIES=true
REVIEW_GUARD_TRUST_PROXY_HEADERS=true
REVIEW_GUARD_ALLOWED_ORIGINS=https://hey-yx.com,https://www.hey-yx.com
REVIEW_GUARD_COOKIE_NAME=_ga
EOF
fi
if ! grep -qE '^(REVIEW_GUARD|LINK_GATE)_COOKIE_NAME=' .env; then
  printf '\nREVIEW_GUARD_COOKIE_NAME=_ga\n' >> .env
fi
docker compose up -d --build
mv '$REMOTE_NGINX.tmp' '$REMOTE_NGINX'
OPENRESTY=\$(docker ps --format '{{.Names}}' | awk '/^1Panel-openresty-/{print; exit}')
test -n \"\$OPENRESTY\"
docker exec \"\$OPENRESTY\" nginx -t
docker exec \"\$OPENRESTY\" nginx -s reload
"
