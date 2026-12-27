#!/bin/bash
# Check if a shorter input makes an execution faster
#
# Runs afl-fuzz -Jb with the seed and with the first 50%, 25% and 10% of it, and
# compares cost_fork_us.
#
# usage: prefix-share.sh <afl-fuzz> <seed-file> <core> -- <target...>
#        (@@ in the target arguments is replaced with the input file)

set -u

AFL="$1"; SEED="$2"; CORE="$3"; shift 3
[ "${1:-}" = "--" ] && shift

if [ ! -x "$AFL" ] || [ ! -f "$SEED" ] || [ $# -eq 0 ]; then

  echo "usage: $0 <afl-fuzz> <seed-file> <core> -- <target...>" >&2
  exit 1

fi

SZ=$(stat -c %s "$SEED")
BASE=""

printf '| fraction | bytes | cost_fork_us | share of full |\n'
printf '|---|---|---|---|\n'

for frac in 100 50 25 10; do

  N=$((SZ * frac / 100))
  [ "$N" -lt 1 ] && continue

  IN=$(mktemp -d); OUT=$(mktemp -d); rm -rf "$OUT"
  head -c "$N" "$SEED" > "$IN/s"

  AFL_NO_UI=1 AFL_NO_AFFINITY=1 taskset -c "$CORE" \
    timeout 600 "$AFL" -Jb -V 5 -m none -t 2000 -i "$IN" -o "$OUT" -- "$@" \
    >/dev/null 2>&1

  US=$(awk '/^cost_fork_us/{print $3}' "$OUT/default/fuzzer_stats" 2>/dev/null)
  rm -rf "$IN" "$OUT"

  if [ -z "${US:-}" ]; then

    printf '| %s%% | %s | (no reading) | |\n' "$frac" "$N"
    continue

  fi

  [ -z "$BASE" ] && BASE="$US"
  printf '| %s%% | %s | %s | %s |\n' "$frac" "$N" "$US" \
    "$(awk -v a="$US" -v b="$BASE" 'BEGIN{if(b>0)printf "%.1f%%", a*100/b}')"

done

cat <<'EOF'

If the share stays close to 100% for the shorter inputs then the time does not
depend on the input and a snapshot of a prefix will not help.
EOF
