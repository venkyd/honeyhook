#!/bin/sh
# Runs the five-minute demo: plants a decoy, starts the hook, plays the agent
# session, and cleans up. Needs Docker with Compose.
set -eu
cd "$(dirname "$0")"
if docker compose version >/dev/null 2>&1; then
    compose="docker compose"
else
    compose="docker-compose"
fi
trap '$compose down -v -t 1 >/dev/null 2>&1' EXIT
echo "Building honeyhook in Docker (a few minutes the first time)..."
$compose build >/dev/null 2>&1 || { $compose build; exit 1; }
$compose up -d hook 2>/dev/null   # runs `plant` first, then starts the hook
$compose logs --no-log-prefix plant 2>/dev/null
# --no-deps: `plant` must not run again, or the hook would hold a stale token.
$compose run --rm --no-deps agent 2>/dev/null
echo
echo "The hook's log and its alerts, one OCSF event per deny (neither holds the token):"
$compose logs --no-log-prefix hook 2>/dev/null
