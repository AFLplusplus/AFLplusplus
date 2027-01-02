#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# test/test-spin-sync.sh — AFL_SPIN_SYNC: spinning before the futex sleep in
# the persistent-mode synchronization must not lose a wake-up (which shows as
# a timeout on a target that never hangs), must survive children that hang,
# crash, exit and are replaced often, and must stay off where it cannot help.
# KEEP_TMP=1 keeps the work directory.
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AFL_DIR="$SCRIPT_DIR/.."
CC="$AFL_DIR/afl-clang-fast"
FUZZ="$AFL_DIR/afl-fuzz"
SHOWMAP="$AFL_DIR/afl-showmap"

if [ "$(uname -s)" != Linux ]; then
  echo "[-] AFL_SPIN_SYNC is Linux only; skipping"
  exit 0
fi

if [ ! -x "$CC" ] || [ ! -x "$FUZZ" ] || [ ! -x "$SHOWMAP" ]; then
  echo "[-] afl-clang-fast, afl-fuzz or afl-showmap not built; skipping"
  exit 0
fi

TMP=$(mktemp -d)
if [ -z "${KEEP_TMP:-}" ]; then
  trap 'rm -rf "$TMP"' EXIT
else
  echo "[*] work directory: $TMP"
fi

unset AFL_HANG_TMOUT AFL_KEEP_TIMEOUTS AFL_IGNORE_TIMEOUTS AFL_MAP_SIZE
unset AFL_CRASH_EXITCODE AFL_SPIN_SYNC AFL_OLD_CHILD_SYNC AFL_CHILD_SYNC_SPIN
export AFL_NO_UI=1 AFL_ALLOW_TMP=1 AFL_QUIET=1 AFL_IGNORE_SEED_PROBLEMS=1
export AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1

SECS=${SPIN_TEST_SECS:-8}
CODE=0

fail() {

  echo "[-] FAIL: $*"
  CODE=1

}

pass() {

  echo "[+] PASS: $*"

}

build() {

  # build <name> <flags...>
  local name=$1
  shift
  "$CC" "$@" -o "$TMP/t_$name" "$SCRIPT_DIR/test-spin-sync-target.c" \
    2>"$TMP/t_$name.build.log"

}

if ! build fast -DMODE=0 || ! build hang -DMODE=1 || ! build crash -DMODE=2 ||
   ! build exit -DMODE=3 || ! build short -DMODE=0 -DLOOPS=5; then
  echo "[-] could not build the test targets; skipping"
  cat "$TMP"/*.build.log
  exit 0
fi

mkdir -p "$TMP/in"
printf 'seed' > "$TMP/in/1"

stat_of() {

  # stat_of <out> <key>
  grep -m1 "^$2 " "$TMP/$1/default/fuzzer_stats" 2>/dev/null | awk '{print $3}'

}

run() {

  # run <out> <target> <timeout ms> [ENV=VAL ...] -- runs afl-fuzz for $SECS
  local out=$1 target=$2 tmo=$3
  shift 3
  env "$@" timeout -s KILL $((SECS + 60)) "$FUZZ" -V "$SECS" -t "$tmo" \
    -s 1 -i "$TMP/in" -o "$TMP/$out" -- "$TMP/t_$target" >"$TMP/$out.log" 2>&1

}

cores=$(nproc 2>/dev/null || echo 1)

if [ "$cores" -lt 2 ]; then
  echo "[-] one core only, spinning cannot be tested; skipping"
  exit 0
fi

# 1. It spins, and no wake-up is lost: a target that never hangs has no
#    timeouts. 1 microsecond makes both sides give up and sleep all the time,
#    which is where a wake-up can get lost.
for us in 1 100 1000; do

  if ! run "fast$us" fast 1000 AFL_SPIN_SYNC=$us; then
    fail "afl-fuzz failed with AFL_SPIN_SYNC=$us"
    continue
  fi

  if grep -q "does not spin\|not spinning" "$TMP/fast$us.log"; then
    fail "AFL_SPIN_SYNC=$us was refused"
  fi

  execs=$(stat_of "fast$us" execs_done)
  tmo=$(stat_of "fast$us" total_tmout)

  if [ "${execs:-0}" -gt 10000 ] && [ "${tmo:-1}" = 0 ]; then
    pass "AFL_SPIN_SYNC=$us: $execs executions, no timeout"
  else
    fail "AFL_SPIN_SYNC=$us: ${execs:-0} executions, ${tmo:-?} timeouts"
  fi

done

# 2. The coverage is what it is without spinning.
run plain fast 1000
AFL_SPIN_SYNC=100 "$SHOWMAP" -q -C -i "$TMP/plain/default/queue" \
  -o "$TMP/map.spin" -- "$TMP/t_fast" >/dev/null 2>&1
"$SHOWMAP" -q -C -i "$TMP/plain/default/queue" \
  -o "$TMP/map.plain" -- "$TMP/t_fast" >/dev/null 2>&1

if [ -s "$TMP/map.plain" ] && cmp -s "$TMP/map.plain" "$TMP/map.spin"; then
  pass "afl-showmap gives the same map with AFL_SPIN_SYNC"
else
  fail "afl-showmap map differs with AFL_SPIN_SYNC"
fi

# 3. Children that hang, crash, exit, and are replaced every five runs.
run hang hang 50 AFL_SPIN_SYNC=100
if [ "$(stat_of hang saved_hangs)" -ge 1 ] 2>/dev/null; then
  pass "a hanging child is timed out and replaced"
else
  fail "no hang found with AFL_SPIN_SYNC ($(stat_of hang execs_done) execs)"
fi

run crash crash 1000 AFL_SPIN_SYNC=100
if [ "$(stat_of crash saved_crashes)" -ge 1 ] 2>/dev/null &&
   [ "$(stat_of crash total_tmout)" = 0 ]; then
  pass "a crashing child is reported and replaced"
else
  fail "crash target: $(stat_of crash saved_crashes) crashes," \
       "$(stat_of crash total_tmout) timeouts"
fi

for t in exit short; do

  run "$t" "$t" 1000 AFL_SPIN_SYNC=100
  execs=$(stat_of "$t" execs_done)
  tmo=$(stat_of "$t" total_tmout)

  if [ "${execs:-0}" -gt 5000 ] && [ "${tmo:-1}" = 0 ]; then
    pass "children that end ($t): $execs executions, no timeout"
  else
    fail "children that end ($t): ${execs:-0} executions, ${tmo:-?} timeouts"
  fi

done

# 4. Bound to one core it says so and does not spin.
if command -v taskset >/dev/null 2>&1; then

  cpu=$(taskset -cp $$ 2>/dev/null | sed 's/.*: *//; s/[,-].*//')
  env AFL_SPIN_SYNC=100 taskset -c "${cpu:-0}" timeout -s KILL $((SECS + 60)) \
    "$FUZZ" -V "$SECS" -t 1000 -s 1 -i "$TMP/in" -o "$TMP/one" -- \
    "$TMP/t_fast" >"$TMP/one.log" 2>&1

  execs=$(stat_of one execs_done)

  if grep -q "not spinning" "$TMP/one.log" && [ "${execs:-0}" -gt 10000 ]; then
    pass "no spinning on a single core"
  else
    fail "single core: ${execs:-0} executions, warning missing or run failed"
  fi

fi

# 5. Without the futex synchronization there is nothing to spin on.
run old fast 1000 AFL_SPIN_SYNC=100 AFL_OLD_CHILD_SYNC=1
execs=$(stat_of old execs_done)
tmo=$(stat_of old total_tmout)

if [ "${execs:-0}" -gt 10000 ] && [ "${tmo:-1}" = 0 ]; then
  pass "AFL_OLD_CHILD_SYNC with AFL_SPIN_SYNC runs"
else
  fail "AFL_OLD_CHILD_SYNC with AFL_SPIN_SYNC: ${execs:-0} executions"
fi

exit $CODE
