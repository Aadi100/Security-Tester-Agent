#!/usr/bin/env bash
# Redeploy secagent on the server: fetch, install, restart, health check.
#   ./deploy.sh            deploy the latest main
#   ./deploy.sh <commit>   deploy (or roll back to) a specific commit or tag
set -euo pipefail

APP_DIR="${APP_DIR:-$HOME/security-tester/app}"
SERVICE="${SERVICE:-secagent-tester}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8088/}"
REF="${1:-main}"

cd "$APP_DIR"
PREV="$(git rev-parse --short HEAD)"
echo "== current commit: $PREV"

git fetch --quiet origin
git checkout --quiet "$REF"
if git symbolic-ref -q HEAD >/dev/null; then git pull --ff-only --quiet origin "$REF"; fi
echo "== deploying: $(git log --oneline -1)"

.venv/bin/pip install --quiet -e ".[web,dns]"
sudo systemctl restart "$SERVICE"

for _ in $(seq 1 20); do
  code="$(curl -s -o /dev/null -w '%{http_code}' "$HEALTH_URL" || true)"
  if [ "$code" = "200" ]; then
    echo "== healthy (HTTP 200). Previous commit was $PREV; roll back with: ./deploy.sh $PREV"
    exit 0
  fi
  sleep 1
done

echo "== FAILED: no HTTP 200 from $HEALTH_URL" >&2
journalctl -u "$SERVICE" -n 30 --no-pager >&2
echo "== roll back with: ./deploy.sh $PREV" >&2
exit 1
