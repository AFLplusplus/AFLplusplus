#!/bin/sh
#
# american fuzzy lop++ - tests for the bug detection helpers
# ----------------------------------------------------------
#
# Copyright 2019-2026 AFLplusplus Project. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at:
#
#   https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
#
# Checks that the bugs in the bad examples are found and the good ones pass. Run
# this with "make selftest".

set -u

HERE=`dirname "$0"`
cd "$HERE/.." || exit 2

FAIL=0

ok() { echo "[+] $1"; }
no() { echo "[-] $1" >&2; FAIL=1; }

# a write to the guard page is a SIGSEGV on Linux and a SIGBUS on macOS

case `uname -s` in

  Darwin)
    PRELOAD_VAR=DYLD_INSERT_LIBRARIES
    FAULT_RCS="139 138"
    ;;
  *)
    PRELOAD_VAR=LD_PRELOAD
    FAULT_RCS="139"
    ;;

esac

is_fault() {

  for want in $FAULT_RCS; do

    test "$1" = "$want" && return 0

  done

  return 1

}

# save/load/save

rc=`./tests/roundtrip_bad >/dev/null 2>&1; echo $?`
test "$rc" = 134 && ok "save/load/save check finds roundtrip_bad" \
                 || no "save/load/save check does not find roundtrip_bad (rc=$rc, expected 134)"

rc=`./tests/roundtrip_good >/dev/null 2>&1; echo $?`
test "$rc" = 0 && ok "save/load/save check passes roundtrip_good" \
               || no "save/load/save check fails for roundtrip_good (rc=$rc)"

# guard page

rc=`./tests/exactbuf_bad >/dev/null 2>&1; echo $?`
is_fault "$rc" && ok "guard page finds exactbuf_bad (rc=$rc)" \
                || no "guard page does not find exactbuf_bad (rc=$rc, expected $FAULT_RCS)"

rc=`./tests/exactbuf_good >/dev/null 2>&1; echo $?`
test "$rc" = 0 && ok "guard page passes exactbuf_good" \
               || no "guard page fails for exactbuf_good (rc=$rc)"

# failing allocations, try several as the first ones are from the libc

hit=0
n=1
while [ "$n" -le 20 ]; do

  rc=`AFL_ALLOCFAIL_N=$n env "$PRELOAD_VAR=./afl_allocfail.so" ./tests/allocfail_bad >/dev/null 2>&1; echo $?`
  test "$rc" -ge 128 && hit=1
  n=`expr $n + 1`

done

test "$hit" = 1 && ok "failing allocation finds allocfail_bad" \
                || no "failing allocation does not find allocfail_bad"

bad=0
n=1
while [ "$n" -le 20 ]; do

  rc=`AFL_ALLOCFAIL_N=$n env "$PRELOAD_VAR=./afl_allocfail.so" ./tests/allocfail_good >/dev/null 2>&1; echo $?`
  test "$rc" = 0 || bad=1
  n=`expr $n + 1`

done

test "$bad" = 0 && ok "failing allocation passes allocfail_good" \
                || no "failing allocation crashes allocfail_good"

# uninitialized memory

INPUT=`mktemp "${TMPDIR:-/tmp}/afl-oracle-input.XXXXXX"` || exit 2
trap 'rm -f "$INPUT"' EXIT INT TERM
printf 'x' >"$INPUT"

./afl-perturb-check.sh ./tests/perturb_bad "$INPUT" >/dev/null 2>&1
rc=$?
test "$rc" = 1 && ok "afl-perturb-check.sh finds perturb_bad" \
               || no "afl-perturb-check.sh does not find perturb_bad (rc=$rc, expected 1)"

./afl-perturb-check.sh ./tests/perturb_good "$INPUT" >/dev/null 2>&1
rc=$?
test "$rc" = 0 && ok "afl-perturb-check.sh passes perturb_good" \
               || no "afl-perturb-check.sh fails for perturb_good (rc=$rc)"

if [ "$FAIL" = 0 ]; then
  echo "[+] all tests passed"
else
  echo "[-] some tests failed" >&2
fi

exit $FAIL
