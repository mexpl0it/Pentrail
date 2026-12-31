#!/bin/sh
# Build the studio (studio/) into studio/dist/, which pentrail serves and git keeps.
# Needs Node 20.9+ with corepack; corepack fetches the pnpm that studio/package.json pins (version
# and checksum) into your user cache.
set -eu
cd "$(dirname "$0")/../studio"
export COREPACK_ENABLE_DOWNLOAD_PROMPT=0 NEXT_TELEMETRY_DISABLED=1
corepack pnpm install --frozen-lockfile
corepack pnpm typecheck
corepack pnpm build
echo "Built: studio/dist ($(du -sh dist | cut -f1))"
