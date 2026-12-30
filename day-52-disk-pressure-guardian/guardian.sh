#!/usr/bin/env bash
# Disk pressure guardian: prune rotated logs before a full disk or
# exhausted inodes take a plant server down.
#
# Safety rules, in order:
#   - dry-run unless --apply is given explicitly;
#   - only rotated log files (default pattern '*.log.*') are candidates,
#     the active log a daemon holds open is never touched;
#   - directories must be absolute, real (not symlinks), and never "/";
#   - symlinked files are skipped, never followed;
#   - the newest --keep-min candidates per directory always survive,
#     whatever their age, so recent evidence is never deleted;
#   - a flock prevents two cron runs pruning at the same time;
#   - optional --threshold-pct: do nothing while the filesystem is
#     below that usage, so retention stays generous in normal times.
#
# Exit codes: 0 ok (including threshold skip), 2 usage error,
# 3 unsafe target refused, 4 another run holds the lock.
set -euo pipefail

APPLY=0
MAX_AGE_DAYS=14
KEEP_MIN=3
THRESHOLD_PCT=0
PATTERN='*.log.*'
LOCK_FILE="${TMPDIR:-/tmp}/disk-pressure-guardian.lock"
DIRS=()

usage() {
  echo "usage: guardian.sh --dir DIR [--dir DIR...] [--apply]" >&2
  echo "  [--max-age-days N] [--keep-min N] [--threshold-pct N]" >&2
  echo "  [--pattern GLOB] [--lock-file FILE]" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) [[ $# -ge 2 ]] || usage; DIRS+=("$2"); shift 2 ;;
    --apply) APPLY=1; shift ;;
    --max-age-days) [[ $# -ge 2 ]] || usage; MAX_AGE_DAYS="$2"; shift 2 ;;
    --keep-min) [[ $# -ge 2 ]] || usage; KEEP_MIN="$2"; shift 2 ;;
    --threshold-pct) [[ $# -ge 2 ]] || usage; THRESHOLD_PCT="$2"; shift 2 ;;
    --pattern) [[ $# -ge 2 ]] || usage; PATTERN="$2"; shift 2 ;;
    --lock-file) [[ $# -ge 2 ]] || usage; LOCK_FILE="$2"; shift 2 ;;
    *) usage ;;
  esac
done

[[ ${#DIRS[@]} -gt 0 ]] || usage
for n in "$MAX_AGE_DAYS" "$KEEP_MIN" "$THRESHOLD_PCT"; do
  [[ "$n" =~ ^[0-9]+$ ]] || { echo "error: not a non-negative integer: $n" >&2; exit 2; }
done
[[ "$THRESHOLD_PCT" -le 100 ]] || { echo "error: threshold-pct > 100" >&2; exit 2; }

# One run at a time.
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  echo "status=locked lock_file=$LOCK_FILE"
  exit 4
fi

fs_usage_pct() {
  # Test hook: lets the test-suite drive threshold logic without a
  # real full filesystem. Unset in production.
  if [[ -n "${GUARDIAN_DF_PCT_OVERRIDE:-}" ]]; then
    echo "$GUARDIAN_DF_PCT_OVERRIDE"
    return
  fi
  df -P "$1" | awk 'NR==2 { gsub(/%/,"",$5); print $5 }'
}

TOTAL_DELETED=0
TOTAL_BYTES=0

for dir in "${DIRS[@]}"; do
  if [[ "$dir" != /* || "$dir" == "/" ]]; then
    echo "status=refused reason=unsafe_dir dir=$dir" >&2
    exit 3
  fi
  if [[ -L "$dir" || ! -d "$dir" ]]; then
    echo "status=refused reason=not_a_real_directory dir=$dir" >&2
    exit 3
  fi

  usage_pct="$(fs_usage_pct "$dir")"
  if [[ "$THRESHOLD_PCT" -gt 0 && "$usage_pct" -lt "$THRESHOLD_PCT" ]]; then
    echo "dir=$dir usage_pct=$usage_pct action=skip_below_threshold"
    continue
  fi

  # Candidates: regular files only (find -type f excludes symlinks),
  # top level of the named directory only, oldest first.
  mapfile -t candidates < <(
    find "$dir" -maxdepth 1 -type f -name "$PATTERN" \
      -printf '%T@ %s %p\n' | sort -n
  )
  total=${#candidates[@]}
  # Keep the newest KEEP_MIN; prune the rest only if old enough.
  prunable=$(( total - KEEP_MIN ))
  [[ $prunable -lt 0 ]] && prunable=0
  cutoff=$(( $(date +%s) - MAX_AGE_DAYS * 86400 ))
  deleted=0
  bytes=0
  for (( i = 0; i < prunable; i++ )); do
    read -r mtime size path <<< "${candidates[$i]}"
    mtime_int="${mtime%.*}"
    if [[ "$mtime_int" -ge "$cutoff" ]]; then
      echo "candidate=$path action=keep_too_new"
      continue
    fi
    if [[ "$APPLY" -eq 1 ]]; then
      rm -f -- "$path"
      echo "candidate=$path action=deleted bytes=$size"
    else
      echo "candidate=$path action=would_delete bytes=$size"
    fi
    deleted=$(( deleted + 1 ))
    bytes=$(( bytes + size ))
  done
  echo "dir=$dir usage_pct=$usage_pct candidates=$total pruned=$deleted bytes_freed=$bytes inodes_freed=$deleted apply=$APPLY"
  TOTAL_DELETED=$(( TOTAL_DELETED + deleted ))
  TOTAL_BYTES=$(( TOTAL_BYTES + bytes ))
done

echo "status=ok total_pruned=$TOTAL_DELETED total_bytes_freed=$TOTAL_BYTES apply=$APPLY"
