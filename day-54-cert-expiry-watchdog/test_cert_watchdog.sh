#!/usr/bin/env bash
# Tests for cert_watchdog.sh. Generates real certificates with openssl.
# EXPIRED and NOT_YET_VALID use the script's --now-epoch injection:
# OpenSSL 3.0 `openssl x509` cannot backdate a certificate (the
# -notBefore/-notAfter options arrived in a later release), and time
# injection tests the exact classification code path deterministically.

set -u
set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WATCHDOG="$SCRIPT_DIR/cert_watchdog.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0

assert_eq() {  # assert_eq <name> <expected> <actual>
    if [ "$2" = "$3" ]; then
        PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1"
    else
        FAIL=$((FAIL + 1)); printf 'FAIL - %s (expected [%s], got [%s])\n' "$1" "$2" "$3"
    fi
}

assert_contains() {  # assert_contains <name> <needle> <haystack>
    case "$3" in
        *"$2"*) PASS=$((PASS + 1)); printf 'ok   - %s\n' "$1" ;;
        *) FAIL=$((FAIL + 1)); printf 'FAIL - %s (missing [%s])\n' "$1" "$2" ;;
    esac
}

make_cert() {  # make_cert <file> <cn> <days>
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/key-$2.pem" \
        -out "$1" -days "$3" -subj "/CN=$2" \
        -addext "subjectAltName=DNS:$2,DNS:www.$2" >/dev/null 2>&1
}

mkdir -p "$WORK/certs" "$WORK/empty"
make_cert "$WORK/certs/long.pem"     "long.example"     365
make_cert "$WORK/certs/soon.pem"     "soon.example"     10
make_cert "$WORK/certs/critical.pem" "critical.example" 3
printf 'this is not a certificate\n' > "$WORK/certs/broken.pem"

# 1. --help exits 0 and documents usage.
out="$("$WATCHDOG" --help 2>&1)"; rc=$?
assert_eq "help exit code" "0" "$rc"
assert_contains "help shows usage" "Usage:" "$out"

# 2. Single healthy cert: exit 0, status OK, CN and SAN extracted.
out="$("$WATCHDOG" --lock-file "$WORK/lock" "$WORK/certs/long.pem" 2>&1)"; rc=$?
assert_eq "healthy cert exit code" "0" "$rc"
assert_contains "healthy cert status OK" "OK" "$out"
assert_contains "CN extracted" "long.example" "$out"

out="$("$WATCHDOG" --lock-file "$WORK/lock" --format tsv "$WORK/certs/long.pem" 2>/dev/null)"; rc=$?
assert_contains "SAN extracted in TSV" "DNS:long.example" "$out"
assert_contains "TSV header present" "days_left" "$out"

# 3. WARN band (10 days left, defaults warn<=30 critical<=7): exit 1.
out="$("$WATCHDOG" --lock-file "$WORK/lock" "$WORK/certs/soon.pem" 2>&1)"; rc=$?
assert_eq "warn exit code" "1" "$rc"
assert_contains "warn status" "WARN" "$out"

# 4. CRITICAL band (3 days left): exit 2.
out="$("$WATCHDOG" --lock-file "$WORK/lock" "$WORK/certs/critical.pem" 2>&1)"; rc=$?
assert_eq "critical exit code" "2" "$rc"
assert_contains "critical status" "CRITICAL" "$out"

# 5. EXPIRED via time injection (evaluate 400 days from now): exit 2,
#    negative days_left.
future=$(( $(date +%s) + 400 * 86400 ))
out="$("$WATCHDOG" --lock-file "$WORK/lock" --now-epoch "$future" "$WORK/certs/long.pem" 2>&1)"; rc=$?
assert_eq "expired exit code" "2" "$rc"
assert_contains "expired status" "EXPIRED" "$out"

# 6. NOT_YET_VALID via time injection (evaluate yesterday): exit 2.
past=$(( $(date +%s) - 86400 ))
out="$("$WATCHDOG" --lock-file "$WORK/lock" --now-epoch "$past" "$WORK/certs/long.pem" 2>&1)"; rc=$?
assert_eq "not-yet-valid exit code" "2" "$rc"
assert_contains "not-yet-valid status" "NOT_YET_VALID" "$out"

# 7. Unreadable cert: exit 3, and the scan still reports the good cert
#    next to it (one bad file must not abort the scan).
out="$("$WATCHDOG" --lock-file "$WORK/lock" "$WORK/certs/broken.pem" "$WORK/certs/long.pem" 2>&1)"; rc=$?
assert_eq "unreadable exit code" "3" "$rc"
assert_contains "unreadable status" "UNREADABLE" "$out"
assert_contains "scan continues past bad cert" "long.example" "$out"

# 8. Missing explicit file is UNREADABLE, exit 3.
out="$("$WATCHDOG" --lock-file "$WORK/lock" "$WORK/certs/nope.pem" 2>&1)"; rc=$?
assert_eq "missing file exit code" "3" "$rc"

# 9. Directory scan finds all certs; worst status wins (unreadable -> 3).
out="$("$WATCHDOG" --lock-file "$WORK/lock" --dir "$WORK/certs" 2>&1)"; rc=$?
assert_eq "directory scan exit code" "3" "$rc"
assert_contains "directory scan counts all" "total=4" "$out"
assert_contains "directory scan summary counts" "unreadable=1" "$out"

# 10. Empty directory is an error, not a silent pass.
out="$("$WATCHDOG" --lock-file "$WORK/lock" --dir "$WORK/empty" 2>&1)"; rc=$?
assert_eq "empty dir exit code" "3" "$rc"

# 11. Invalid thresholds rejected (warn must exceed critical).
out="$("$WATCHDOG" --lock-file "$WORK/lock" --warn-days 7 --critical-days 7 "$WORK/certs/long.pem" 2>&1)"; rc=$?
assert_eq "invalid thresholds exit code" "3" "$rc"

# 12. Custom thresholds reclassify: 10-day cert is OK if warn=5.
out="$("$WATCHDOG" --lock-file "$WORK/lock" --warn-days 5 --critical-days 2 "$WORK/certs/soon.pem" 2>&1)"; rc=$?
assert_eq "custom thresholds exit code" "0" "$rc"

# 13. JSON format is machine-readable with counts and per-cert status.
out="$("$WATCHDOG" --lock-file "$WORK/lock" --format json "$WORK/certs/soon.pem" 2>/dev/null)"; rc=$?
assert_eq "json exit code follows warn" "1" "$rc"
assert_contains "json status field" '"status":"WARN"' "$out"
assert_contains "json counts field" '"warn":1' "$out"

# 14. State file written atomically: exists, has the cert row, and no
#     temp file is left behind in the state directory.
mkdir -p "$WORK/state"
"$WATCHDOG" --lock-file "$WORK/lock" --state-file "$WORK/state/state.tsv" \
    "$WORK/certs/long.pem" >/dev/null 2>&1; rc=$?
assert_eq "state run exit code" "0" "$rc"
state_content="$(cat "$WORK/state/state.tsv")"
assert_contains "state file has cert row" "long.example" "$state_content"
leftovers="$(find "$WORK/state" -name '.cert-watchdog-state.*' | wc -l)"
assert_eq "no temp state file left behind" "0" "$leftovers"

# 15. Single-instance guard: while the lock is held, a second run
#     fails fast with exit 3 instead of running concurrently.
( flock -x "$WORK/held.lock" sleep 3 ) &
sleep 1
out="$("$WATCHDOG" --lock-file "$WORK/held.lock" "$WORK/certs/long.pem" 2>&1)"; rc=$?
assert_eq "lock-held exit code" "3" "$rc"
assert_contains "lock-held message" "already running" "$out"
wait

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
