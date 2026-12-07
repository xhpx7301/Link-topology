#!/bin/sh
# Start one probe round when the cloud interval is due. The local timer supplies the tick size.
set -eu

TICK=$1
shift
CACHE_DIR=${LINK_PROBE_CACHE_DIR:-/var/cache}
mkdir -p "$CACHE_DIR"
export LINK_PROBE_INTERVAL_FILE="$CACHE_DIR/link-probe-interval"
LAST_SLOT_FILE=$CACHE_DIR/link-probe-last-slot

if command -v flock >/dev/null 2>&1; then
  # Hold the lock until the agent exits, including when a round runs past the next tick.
  exec 9>"$CACHE_DIR/link-probe.lock"
  flock -n 9 || exit 0
fi

INTERVAL=$(cat "$LINK_PROBE_INTERVAL_FILE" 2>/dev/null || true)
case "$INTERVAL" in
  15|30|45|60|75|90|105|120) ;;
  *) INTERVAL=30 ;;
esac
INTERVAL=$(((INTERVAL + TICK - 1) / TICK * TICK))

# Calendar timers and cron run on tick boundaries. Ignore minor scheduler jitter.
NOW=$(date +%s)
SLOT=$((NOW / TICK * TICK))
LAST_SLOT=$(cat "$LAST_SLOT_FILE" 2>/dev/null || true)
case "$LAST_SLOT" in
  ''|*[!0-9]*) LAST_SLOT=0 ;;
esac
if [ "$SLOT" -ge "$LAST_SLOT" ] && [ "$((SLOT - LAST_SLOT))" -lt "$INTERVAL" ]; then
  exit 0
fi

# Count an attempted round so an unavailable controller does not cause extra retries.
printf '%s\n' "$SLOT" > "$LAST_SLOT_FILE"
exec "$@"
