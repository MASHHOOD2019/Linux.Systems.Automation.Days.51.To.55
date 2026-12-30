#!/usr/bin/env bash
# Test-suite for guardian.sh. Everything happens in a temp dir.
set -u
cd "$(dirname "$0")"
PASS=0
FAIL=0
check() { # name, condition-result
  if [[ "$2" -eq 0 ]]; then PASS=$((PASS+1)); echo "ok - $1";
  else FAIL=$((FAIL+1)); echo "FAIL - $1"; fi
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
LOGS="$WORK/logs"
mkdir -p "$LOGS"
LOCK="$WORK/guardian.lock"

# Five rotated logs, ages 30..26 days, plus an active log and a symlink.
for i in 1 2 3 4 5; do
  head -c 1000 /dev/zero > "$LOGS/app.log.$i"
  touch -d "$((31 - i)) days ago" "$LOGS/app.log.$i"
done
echo "live" > "$LOGS/app.log"
touch -d "90 days ago" "$LOGS/app.log"
ln -s "$LOGS/app.log.5" "$LOGS/link.log.9"

# 1. Dry-run deletes nothing but reports the plan (keep newest 2).
out="$(./guardian.sh --dir "$LOGS" --max-age-days 14 --keep-min 2 --lock-file "$LOCK")"
[[ -f "$LOGS/app.log.1" && "$out" == *"would_delete"* ]]
check "dry-run deletes nothing, reports would_delete" $?

# 2. Apply prunes old rotated logs beyond keep-min only.
out="$(./guardian.sh --dir "$LOGS" --max-age-days 14 --keep-min 2 --apply --lock-file "$LOCK")"
[[ ! -e "$LOGS/app.log.1" && ! -e "$LOGS/app.log.2" && ! -e "$LOGS/app.log.3" \
   && -f "$LOGS/app.log.4" && -f "$LOGS/app.log.5" ]]
check "apply prunes oldest, keeps newest keep-min" $?

# 3. Active log is never a candidate, however old.
[[ -f "$LOGS/app.log" ]]
check "active log untouched" $?

# 4. Symlink candidate is never followed or deleted.
[[ -L "$LOGS/link.log.9" ]]
check "symlinked file skipped" $?

# 5. Report carries byte and inode accounting.
[[ "$out" == *"total_pruned=3"* && "$out" == *"total_bytes_freed=3000"* ]]
check "report totals bytes and files" $?

# 6. Files younger than max-age survive even beyond keep-min.
head -c 10 /dev/zero > "$LOGS/app.log.6"
touch -d "1 day ago" "$LOGS/app.log.6"
./guardian.sh --dir "$LOGS" --max-age-days 14 --keep-min 0 --apply --lock-file "$LOCK" >/dev/null
[[ -f "$LOGS/app.log.6" && ! -e "$LOGS/app.log.4" ]]
check "too-new files kept, old pruned at keep-min 0" $?

# 7. Below-threshold filesystem: skip entirely.
out="$(GUARDIAN_DF_PCT_OVERRIDE=50 ./guardian.sh --dir "$LOGS" \
  --threshold-pct 85 --apply --lock-file "$LOCK")"
[[ "$out" == *"skip_below_threshold"* && -f "$LOGS/app.log.6" ]]
check "below threshold skips pruning" $?

# 8. At/above threshold: pruning proceeds.
head -c 10 /dev/zero > "$LOGS/app.log.7"
touch -d "30 days ago" "$LOGS/app.log.7"
out="$(GUARDIAN_DF_PCT_OVERRIDE=97 ./guardian.sh --dir "$LOGS" \
  --threshold-pct 85 --max-age-days 14 --keep-min 0 --apply --lock-file "$LOCK")"
[[ ! -e "$LOGS/app.log.7" && "$out" == *"status=ok"* ]]
check "above threshold prunes" $?

# 9. Unsafe targets refused with exit 3.
./guardian.sh --dir / --apply --lock-file "$LOCK" >/dev/null 2>&1
[[ $? -eq 3 ]]; check "root directory refused" $?
./guardian.sh --dir relative/path --apply --lock-file "$LOCK" >/dev/null 2>&1
[[ $? -eq 3 ]]; check "relative directory refused" $?
ln -s "$LOGS" "$WORK/linkdir"
./guardian.sh --dir "$WORK/linkdir" --apply --lock-file "$LOCK" >/dev/null 2>&1
[[ $? -eq 3 ]]; check "symlinked directory refused" $?

# 10. Concurrent run is turned away by the lock (exit 4).
( flock -x "$LOCK" sleep 2 ) &
sleep 0.3
./guardian.sh --dir "$LOGS" --lock-file "$LOCK" >/dev/null 2>&1
[[ $? -eq 4 ]]; check "lock held by another run exits 4" $?
wait

# 11. Usage errors exit 2.
./guardian.sh --max-age-days nope --dir "$LOGS" >/dev/null 2>&1
[[ $? -eq 2 ]]; check "non-integer option exits 2" $?
./guardian.sh >/dev/null 2>&1
[[ $? -eq 2 ]]; check "missing --dir exits 2" $?

echo "guardian tests: $PASS passed, $FAIL failed"
[[ "$FAIL" -eq 0 ]]
