#!/usr/bin/env bash
# Restore the cached rig dump into the Postgres service container. A dump carries no planner
# statistics, so the rig is analyzed before any plan is judged.
set -euo pipefail
container=$1
name=$2
start=$SECONDS
docker exec "$container" createdb -U traust "$name"
docker exec -i "$container" pg_restore -U traust --no-owner -d "$name" < .perf/seed.dump
docker exec "$container" vacuumdb -U traust --analyze-only -q -d "$name"
echo "perf: restored $name in $((SECONDS - start))s"
