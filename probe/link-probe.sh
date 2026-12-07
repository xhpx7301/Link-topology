#!/bin/sh
# Link-Topology Cloud-Synced Pure POSIX sh Probe (for zero-Python Alpine / NAT LXC containers)
set -efu
export LC_ALL=C

. /etc/link-probe.env

CACHE_FILE="/var/cache/link-probe-targets.tsv"
mkdir -p /var/cache

TSV_DATA=""
if TSV_DATA="$(curl -fsS --max-time 6 -A "link-probe-sh/2.1" \
  -H "Authorization: Bearer ${PUSH_TOKEN}" \
  "${SERVER_URL%/}/api/probe/config?node=${NODE_ID}&format=tsv&schedule=1" 2>/dev/null)"; then
  printf '%s\n' "$TSV_DATA" > "$CACHE_FILE"
  if [ -n "${LINK_PROBE_INTERVAL_FILE:-}" ]; then
    INTERVAL="$(printf '%s\n' "$TSV_DATA" | awk -F '\t' '$1 == "#interval_seconds" {print $2; exit}')"
    case "$INTERVAL" in
      ''|*[!0-9]*) ;;
      *) printf '%s\n' "$INTERVAL" > "$LINK_PROBE_INTERVAL_FILE" || true ;;
    esac
  fi
elif [ -f "$CACHE_FILE" ]; then
  TSV_DATA="$(cat "$CACHE_FILE")"
else
  exit 0
fi

SAMPLES=""
TS="$(date +%s)"

probe_ping() {
  PING_OUT="$(ping "$FAMILY" -c "$1" -W 2 "$HOST" 2>/dev/null || true)"
  case "$PING_OUT" in
    *'packets transmitted'*) ;;
    *)
      PING_BIN=ping
      [ "$FAMILY" != "-6" ] || PING_BIN=ping6
      PING_OUT="$("$PING_BIN" -c "$1" -W 2 "$HOST" 2>/dev/null || true)"
      ;;
  esac
  case "$FAMILY/$HOST" in
    -6/*:*) ;;
    -6/*)
      if ! printf '%s\n' "$PING_OUT" | grep -q 'packets transmitted'; then
        ADDR="$(getent hosts "$HOST" 2>/dev/null | awk '$1 ~ /:/ {print $1; exit}')"
        if [ -n "$ADDR" ]; then
          PING_OUT="$(ping -6 -c "$1" -W 2 "$ADDR" 2>/dev/null || true)"
        fi
      fi
      ;;
  esac
  SENT="$(printf '%s\n' "$PING_OUT" | awk '/packets transmitted/{print $1; exit}')"
  RECV="$(printf '%s\n' "$PING_OUT" | awk '/packets transmitted/{print $4; exit}')"
  SENT="${SENT:-0}"
  RECV="${RECV:-0}"
  LOST=$((SENT - RECV))
  [ "$LOST" -ge 0 ] || LOST=0
}

OLD_IFS="$IFS"
IFS='
'
for LINE in $TSV_DATA; do
  [ -n "$LINE" ] || continue
  case "$LINE" in \#*) continue ;; esac
  LID="$(printf '%s' "$LINE" | awk -F '\t' '{print $1}')"
  HOST="$(printf '%s' "$LINE" | awk -F '\t' '{print $2}')"
  PORT="$(printf '%s' "$LINE" | awk -F '\t' '{print $3}')"
  MODE="$(printf '%s' "$LINE" | awk -F '\t' '{print $4}')"
  IPV6="$(printf '%s' "$LINE" | awk -F '\t' '{print $5}')"
  DO_ICMP="$(printf '%s' "$LINE" | awk -F '\t' '{print $6}')"
  [ -n "$LID" ] && [ -n "$HOST" ] || continue
  case "$HOST" in
    \[*\]) HOST="${HOST#\[}"; HOST="${HOST%\]}" ;;
    -*) continue ;;
  esac

  FAMILY=-4
  URL_HOST="$HOST"
  case "$HOST" in
    *:*)
      IPV6=1
      URL_HOST="[$(printf '%s' "$HOST" | sed 's/%/%25/')]"
      ;;
  esac
  if [ "$IPV6" = "1" ]; then
    FAMILY=-6
  fi

  SENT=0
  LOST=0
  if [ "$MODE" = "icmp" ]; then
    probe_ping 4
    AVG_MS="$(printf '%s\n' "$PING_OUT" | awk '/min\/avg\/max/ {split($0, fields, "="); split(fields[2], rtt, "/"); if (rtt[2] != "") printf "%.2f", rtt[2]; exit}')"
    if [ -n "$AVG_MS" ] && [ "$RECV" -gt 0 ]; then
      OK="true"
      RTT_MS="$AVG_MS"
    else
      OK="false"
      RTT_MS="null"
    fi
  else
    [ -n "$PORT" ] || continue
    TC="$(curl -sk "$FAMILY" --noproxy '*' --globoff --connect-timeout 3 --max-time 4 \
      -o /dev/null -w '%{time_connect}' "https://${URL_HOST}:${PORT}" 2>/dev/null || true)"
    RTT_MS="$(awk -v t="$TC" 'BEGIN { if (t+0 > 0) printf "%.2f", (t+0)*1000; else print "null" }')"
    if [ "$RTT_MS" != "null" ]; then OK="true"; else OK="false"; fi

    if [ "$DO_ICMP" != "0" ]; then
      probe_ping 3
    fi
  fi

  ITEM="{\"ts\":${TS},\"link_id\":\"${LID}\",\"ok\":${OK},\"rtt_ms\":${RTT_MS},\"icmp_sent\":${SENT},\"icmp_lost\":${LOST}}"
  SAMPLES="${SAMPLES}${SAMPLES:+,}${ITEM}"
done
IFS="$OLD_IFS"

[ -n "$SAMPLES" ] || exit 0

curl -fsS --max-time 8 -X POST \
  -A "link-probe-sh/2.1" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ${PUSH_TOKEN}" \
  -d "{\"samples\":[${SAMPLES}]}" \
  "${SERVER_URL%/}/api/push" >/dev/null
