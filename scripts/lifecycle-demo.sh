#!/usr/bin/env bash
# Unattended zero-touch lifecycle demo: replays the bundled HRIS feed one event at a time.
# Usage: scripts/lifecycle-demo.sh [stepDelayMs]   (default 1200)
set -euo pipefail

BASE_URL="${ZT_IAM_URL:-http://localhost:8080}"
ADMIN_USER="${ZT_IAM_ADMIN_USERNAME:-admin}"
ADMIN_PASSWORD="${ZT_IAM_ADMIN_PASSWORD:-admin123}"
DELAY="${1:-1200}"

echo "Replaying joiner -> mover -> leaver against ${BASE_URL} (stepDelayMs=${DELAY})"
curl -fsS -u "${ADMIN_USER}:${ADMIN_PASSWORD}" -X POST \
  "${BASE_URL}/api/admin/lifecycle/demo?stepDelayMs=${DELAY}"
echo
echo "Audit chain:"
curl -fsS -u "${ADMIN_USER}:${ADMIN_PASSWORD}" "${BASE_URL}/api/audit/verify"
echo
