#!/usr/bin/env bash
# cert_watchdog.sh - TLS certificate expiry watchdog for internal services.
#
# Plant dashboards, historian web UIs, MQTT-over-TLS brokers and other
# internal services usually die silently when a certificate expires: the
# service keeps running, clients just stop connecting. This script scans
# PEM certificate files with openssl, classifies each one by days left,
# and returns a monitoring-friendly exit code so cron, systemd timers or
# a Nagios/Zabbix-style check can alert before the outage, not after it.
#
# Exit codes (precedence 3 > 2 > 1 > 0):
#   0  every certificate OK
#   1  at least one WARN, nothing worse
#   2  at least one CRITICAL, EXPIRED or NOT_YET_VALID
#   3  error: bad usage, no certificates found, lock held, or at least
#      one UNREADABLE certificate (a file we cannot parse is an error,
#      never silently OK)
#
# Deliberately no `set -e`: one corrupt certificate must not abort the
# scan of the remaining ones. Every fallible step is checked explicitly.

set -u
set -o pipefail

PROG="$(basename "$0")"
WARN_DAYS=30
CRITICAL_DAYS=7
FORMAT="human"
STATE_FILE=""
LOCK_FILE="${TMPDIR:-/tmp}/cert-watchdog.lock"
NOW_EPOCH=""
declare -a DIRS=()
declare -a FILES=()

usage() {
    cat <<EOF
Usage: $PROG [options] [CERT_FILE ...]

Scan PEM certificates and report days to expiry.

Options:
  --dir DIR           Scan DIR recursively for *.pem, *.crt, *.cer files
                      (may be repeated). Positional files are added too.
  --warn-days N       WARN when days left <= N (default: 30)
  --critical-days N   CRITICAL when days left <= N (default: 7)
  --format FMT        human (default), tsv or json
  --state-file PATH   Atomically write a TSV state snapshot to PATH
                      (written to a temp file in the same directory,
                      then renamed, so readers never see a partial file)
  --lock-file PATH    Single-instance lock file
                      (default: \${TMPDIR:-/tmp}/cert-watchdog.lock)
  --now-epoch EPOCH   Evaluate expiry as of EPOCH seconds instead of now.
                      Intended for tests and for "what breaks by the
                      shutdown date?" what-if checks.
  -h, --help          Show this help and exit 0

Statuses: OK, WARN, CRITICAL, EXPIRED, NOT_YET_VALID, UNREADABLE.
Exit codes: 0 ok, 1 warn, 2 critical/expired/not-yet-valid, 3 error.
EOF
}

die() {
    printf '%s: error: %s\n' "$PROG" "$1" >&2
    exit 3
}

is_nonneg_int() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

# --- argument parsing -------------------------------------------------------
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --dir)
            [ $# -ge 2 ] || die "--dir needs an argument"
            DIRS+=("$2"); shift 2 ;;
        --warn-days)
            [ $# -ge 2 ] || die "--warn-days needs an argument"
            WARN_DAYS="$2"; shift 2 ;;
        --critical-days)
            [ $# -ge 2 ] || die "--critical-days needs an argument"
            CRITICAL_DAYS="$2"; shift 2 ;;
        --format)
            [ $# -ge 2 ] || die "--format needs an argument"
            FORMAT="$2"; shift 2 ;;
        --state-file)
            [ $# -ge 2 ] || die "--state-file needs an argument"
            STATE_FILE="$2"; shift 2 ;;
        --lock-file)
            [ $# -ge 2 ] || die "--lock-file needs an argument"
            LOCK_FILE="$2"; shift 2 ;;
        --now-epoch)
            [ $# -ge 2 ] || die "--now-epoch needs an argument"
            NOW_EPOCH="$2"; shift 2 ;;
        --)
            shift
            while [ $# -gt 0 ]; do FILES+=("$1"); shift; done ;;
        -*)
            die "unknown option: $1 (try --help)" ;;
        *)
            FILES+=("$1"); shift ;;
    esac
done

# --- validation -------------------------------------------------------------
is_nonneg_int "$WARN_DAYS"     || die "--warn-days must be a non-negative integer, got: $WARN_DAYS"
is_nonneg_int "$CRITICAL_DAYS" || die "--critical-days must be a non-negative integer, got: $CRITICAL_DAYS"
# Strip leading zeros so arithmetic never treats values as octal.
WARN_DAYS=$((10#$WARN_DAYS))
CRITICAL_DAYS=$((10#$CRITICAL_DAYS))
[ "$WARN_DAYS" -gt "$CRITICAL_DAYS" ] \
    || die "--warn-days ($WARN_DAYS) must be greater than --critical-days ($CRITICAL_DAYS)"
case "$FORMAT" in
    human|tsv|json) ;;
    *) die "--format must be human, tsv or json, got: $FORMAT" ;;
esac
if [ -n "$NOW_EPOCH" ]; then
    is_nonneg_int "$NOW_EPOCH" || die "--now-epoch must be a non-negative integer, got: $NOW_EPOCH"
    NOW_EPOCH=$((10#$NOW_EPOCH))
else
    NOW_EPOCH="$(date +%s)" || die "could not read current time"
fi
command -v openssl >/dev/null 2>&1 || die "openssl not found in PATH"
command -v flock   >/dev/null 2>&1 || die "flock not found in PATH (util-linux)"

for d in "${DIRS[@]:-}"; do
    [ -n "$d" ] || continue
    [ -d "$d" ] || die "not a directory: $d"
done
if [ "${#DIRS[@]}" -eq 0 ] && [ "${#FILES[@]}" -eq 0 ]; then
    usage >&2
    die "nothing to scan: pass --dir DIR and/or certificate files"
fi

# --- single-instance guard --------------------------------------------------
# Overlapping cron runs would interleave state-file writes and double-page
# whoever is on call. Fail fast instead of queueing: a skipped run is
# visible in the exit code, a queued stale run is not.
exec 9>"$LOCK_FILE" || die "cannot open lock file: $LOCK_FILE"
if ! flock -n 9; then
    die "another instance is already running (lock: $LOCK_FILE)"
fi

# --- collect certificate files ----------------------------------------------
declare -a CERTS=()
for d in "${DIRS[@]:-}"; do
    [ -n "$d" ] || continue
    while IFS= read -r -d '' f; do
        CERTS+=("$f")
    done < <(find "$d" -type f \( -name '*.pem' -o -name '*.crt' -o -name '*.cer' \) -print0 | sort -z)
done
for f in "${FILES[@]:-}"; do
    [ -n "$f" ] || continue
    CERTS+=("$f")
done
[ "${#CERTS[@]}" -gt 0 ] || die "no certificate files found"

# --- helpers ----------------------------------------------------------------
json_escape() {
    # Minimal JSON string escaping: backslash, quote, tab, CR, LF.
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\t'/\\t}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\n'/\\n}"
    printf '%s' "$s"
}

# Floor division for possibly-negative numerators (bash / truncates to 0,
# which would report an expired-by-1-hour cert as 0 days instead of -1).
floor_div_86400() {
    local n="$1"
    if [ "$n" -ge 0 ]; then
        printf '%s' $(( n / 86400 ))
    else
        printf '%s' $(( -(( -n + 86399 ) / 86400) ))
    fi
}

# --- scan -------------------------------------------------------------------
declare -a R_PATH=() R_STATUS=() R_DAYS=() R_CN=() R_SAN=() R_NOTAFTER=()
n_ok=0; n_warn=0; n_crit=0; n_exp=0; n_nyv=0; n_unread=0

for cert in "${CERTS[@]}"; do
    status=""; days=""; cn="-"; san="-"; not_after="-"

    if [ ! -f "$cert" ] || [ ! -r "$cert" ]; then
        status="UNREADABLE"
    else
        dates_out="$(openssl x509 -noout -dates -in "$cert" 2>/dev/null)"
        if [ $? -ne 0 ] || [ -z "$dates_out" ]; then
            status="UNREADABLE"
        else
            not_before_raw="$(printf '%s\n' "$dates_out" | sed -n 's/^notBefore=//p')"
            not_after_raw="$(printf '%s\n'  "$dates_out" | sed -n 's/^notAfter=//p')"
            not_before_epoch="$(date -u -d "$not_before_raw" +%s 2>/dev/null)"
            not_after_epoch="$(date -u -d "$not_after_raw" +%s 2>/dev/null)"
            if [ -z "$not_before_epoch" ] || [ -z "$not_after_epoch" ]; then
                status="UNREADABLE"
            else
                not_after="$(date -u -d "@$not_after_epoch" '+%Y-%m-%dT%H:%M:%SZ')"
                days="$(floor_div_86400 $(( not_after_epoch - NOW_EPOCH )))"
                if [ "$NOW_EPOCH" -lt "$not_before_epoch" ]; then
                    status="NOT_YET_VALID"
                elif [ "$NOW_EPOCH" -ge "$not_after_epoch" ]; then
                    status="EXPIRED"
                elif [ "$days" -le "$CRITICAL_DAYS" ]; then
                    status="CRITICAL"
                elif [ "$days" -le "$WARN_DAYS" ]; then
                    status="WARN"
                else
                    status="OK"
                fi
                # Identity fields are best-effort: a cert with no CN or
                # no SAN extension is still a valid expiry result.
                subject="$(openssl x509 -noout -subject -nameopt RFC2253 -in "$cert" 2>/dev/null)"
                cn_parsed="$(printf '%s' "$subject" | sed -n 's/.*CN=\([^,]*\).*/\1/p')"
                [ -n "$cn_parsed" ] && cn="$cn_parsed"
                san_out="$(openssl x509 -noout -ext subjectAltName -in "$cert" 2>/dev/null \
                            | tail -n +2 | tr -d ' \n')"
                [ -n "$san_out" ] && san="$san_out"
            fi
        fi
    fi

    case "$status" in
        OK)            n_ok=$((n_ok + 1)) ;;
        WARN)          n_warn=$((n_warn + 1)) ;;
        CRITICAL)      n_crit=$((n_crit + 1)) ;;
        EXPIRED)       n_exp=$((n_exp + 1)) ;;
        NOT_YET_VALID) n_nyv=$((n_nyv + 1)) ;;
        UNREADABLE)    n_unread=$((n_unread + 1)) ;;
    esac

    R_PATH+=("$cert"); R_STATUS+=("$status"); R_DAYS+=("${days:--}")
    R_CN+=("$cn"); R_SAN+=("$san"); R_NOTAFTER+=("$not_after")
done

total="${#CERTS[@]}"
summary="total=$total ok=$n_ok warn=$n_warn critical=$n_crit expired=$n_exp not_yet_valid=$n_nyv unreadable=$n_unread warn_days=$WARN_DAYS critical_days=$CRITICAL_DAYS"

# --- atomic state file ------------------------------------------------------
if [ -n "$STATE_FILE" ]; then
    state_dir="$(dirname "$STATE_FILE")"
    [ -d "$state_dir" ] || die "state file directory does not exist: $state_dir"
    tmp_state="$(mktemp "$state_dir/.cert-watchdog-state.XXXXXX")" \
        || die "cannot create temp state file in $state_dir"
    # Guarantee the temp file never leaks, even on signal.
    trap 'rm -f "$tmp_state"' EXIT
    {
        printf '# cert-watchdog state epoch=%s %s\n' "$NOW_EPOCH" "$summary"
        printf 'path\tstatus\tdays_left\tcn\tsan\tnot_after\n'
        i=0
        while [ "$i" -lt "$total" ]; do
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
                "${R_PATH[$i]}" "${R_STATUS[$i]}" "${R_DAYS[$i]}" \
                "${R_CN[$i]}" "${R_SAN[$i]}" "${R_NOTAFTER[$i]}"
            i=$((i + 1))
        done
    } > "$tmp_state" || die "failed writing temp state file"
    mv -f "$tmp_state" "$STATE_FILE" || die "failed renaming state file into place"
    trap - EXIT
fi

# --- report -----------------------------------------------------------------
case "$FORMAT" in
    human)
        printf '%-14s %9s  %-28s %-24s %s\n' "STATUS" "DAYS_LEFT" "CN" "NOT_AFTER" "PATH"
        i=0
        while [ "$i" -lt "$total" ]; do
            printf '%-14s %9s  %-28s %-24s %s\n' \
                "${R_STATUS[$i]}" "${R_DAYS[$i]}" "${R_CN[$i]}" \
                "${R_NOTAFTER[$i]}" "${R_PATH[$i]}"
            i=$((i + 1))
        done
        printf 'Summary: %s\n' "$summary"
        ;;
    tsv)
        printf 'path\tstatus\tdays_left\tcn\tsan\tnot_after\n'
        i=0
        while [ "$i" -lt "$total" ]; do
            printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
                "${R_PATH[$i]}" "${R_STATUS[$i]}" "${R_DAYS[$i]}" \
                "${R_CN[$i]}" "${R_SAN[$i]}" "${R_NOTAFTER[$i]}"
            i=$((i + 1))
        done
        printf 'Summary: %s\n' "$summary" >&2
        ;;
    json)
        printf '{"epoch":%s,"warn_days":%s,"critical_days":%s,"counts":{"total":%s,"ok":%s,"warn":%s,"critical":%s,"expired":%s,"not_yet_valid":%s,"unreadable":%s},"certificates":[' \
            "$NOW_EPOCH" "$WARN_DAYS" "$CRITICAL_DAYS" \
            "$total" "$n_ok" "$n_warn" "$n_crit" "$n_exp" "$n_nyv" "$n_unread"
        i=0
        while [ "$i" -lt "$total" ]; do
            [ "$i" -gt 0 ] && printf ','
            days_json="${R_DAYS[$i]}"
            [ "$days_json" = "-" ] && days_json="null"
            printf '{"path":"%s","status":"%s","days_left":%s,"cn":"%s","san":"%s","not_after":"%s"}' \
                "$(json_escape "${R_PATH[$i]}")" "${R_STATUS[$i]}" "$days_json" \
                "$(json_escape "${R_CN[$i]}")" "$(json_escape "${R_SAN[$i]}")" \
                "${R_NOTAFTER[$i]}"
            i=$((i + 1))
        done
        printf ']}\n'
        printf 'Summary: %s\n' "$summary" >&2
        ;;
esac

# --- exit code --------------------------------------------------------------
if [ "$n_unread" -gt 0 ]; then
    exit 3
elif [ "$n_crit" -gt 0 ] || [ "$n_exp" -gt 0 ] || [ "$n_nyv" -gt 0 ]; then
    exit 2
elif [ "$n_warn" -gt 0 ]; then
    exit 1
else
    exit 0
fi
