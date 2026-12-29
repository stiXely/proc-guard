#!/usr/bin/env bash
# Local, authorized self-test for proc-guard.
# Guard spawns the target as its own child (works with Yama ptrace_scope=1).
# Only processes started by this script are touched.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/build"
LOG="$BIN/selftest.log"
HB="$BIN/heartbeat.ts"
TLOG="$BIN/target.log"

mkdir -p "$BIN"
rm -f "$LOG" "$HB" "$TLOG"

"$BIN/guard" \
    --target-log "$TLOG" \
    --interval-ms 400 --jitter-ms 80 \
    --heartbeat-timeout-ms 1200 --heartbeat-file "$HB" --test-mode \
    --spawn "$BIN/target" > "$LOG" 2>"$BIN/guard.stderr" &
GUARD_PID=$!
trap 'kill -CONT "$GUARD_PID" 2>/dev/null || true; kill -TERM "$GUARD_PID" 2>/dev/null || true; wait 2>/dev/null || true' EXIT

for _ in $(seq 1 30); do
    [[ -s "$TLOG" ]] && break
    sleep 0.1
done
sleep 0.6

TARGET_PID="$(grep '^target: pid=' "$TLOG" | head -1 | sed 's/.*pid=//')"
TARGET_ADDR="$(grep 'pg_patch_site_addr=' "$TLOG" | head -1 | sed 's/.*=//')"
if [[ -z "$TARGET_PID" || -z "$TARGET_ADDR" ]]; then
    echo "FAIL: target did not print pid/address"
    cat "$TLOG"
    cat "$LOG"
    exit 1
fi
echo "target pid=$TARGET_PID patch_addr=$TARGET_ADDR"

echo "== Scenario A: in-process mprotect + memcpy self-patch =="
kill -USR1 "$TARGET_PID"
sleep 1.4
kill -USR1 "$TARGET_PID"   # restore
sleep 1.0

echo "== Map changes: anonymous RWX mmap / munmap (SIGUSR2) =="
kill -USR2 "$TARGET_PID"
sleep 1.0
kill -USR2 "$TARGET_PID"
sleep 1.0

echo "== Scenario B: passive process_vm_readv (should NOT change hash) =="
"$BIN/redteam_patch" B --target-pid "$TARGET_PID" --addr "$TARGET_ADDR"
sleep 1.0

echo "== Scenario C: SIGSTOP guard (heartbeat freeze) =="
kill -STOP "$GUARD_PID"
sleep 1.6
kill -CONT "$GUARD_PID"
sleep 0.8

echo
echo "== guard events (filtered, no HEARTBEAT spam) =="
grep -v '"event":"HEARTBEAT"' "$LOG" || true
echo
echo "== checks =="
grep -q '"event":"HASH_CHANGED"' "$LOG" && echo "PASS: HASH_CHANGED detected (Scenario A)" || echo "FAIL: HASH_CHANGED missing"
echo "HEARTBEAT count: $(grep -c '"event":"HEARTBEAT"' "$LOG" || true)"
echo "Heartbeat gap around SIGSTOP:"
python3 - "$LOG" << 'PY'
import json, sys
ts = []
for line in open(sys.argv[1]):
    try:
        d = json.loads(line)
    except Exception:
        continue
    if d.get("event") == "HEARTBEAT":
        ts.append(d["ts_ms"])
gaps = [(b-a) for a, b in zip(ts, ts[1:]) if b-a > 1000]
print("  max gap:", max((b-a) for a,b in zip(ts,ts[1:])) if len(ts)>1 else 0, "ms")
print("  gaps >1000ms:", gaps)
PY
