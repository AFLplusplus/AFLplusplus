#!/bin/bash

set -o pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

cd "${SCRIPT_DIR}" || exit 1
export AFL_PATH="${ROOT_DIR}"
unset AFL_DISABLE_TRIM

GREY="\033[1;90m"
GREEN="\033[0;32m"
RED="\033[0;31m"
YELLOW="\033[1;93m"
RESET="\033[0m"

CODE=0
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/afl-state-signals.XXXXXX")"

say() {

  printf "%b\n" "$*"

}

ok() {

  say "${GREEN}[+] $*${RESET}"

}

fail() {

  say "${RED}[!] $*${RESET}"
  CODE=1

}

cleanup() {

  rm -rf "${WORKDIR}"

}

trap cleanup EXIT

say "${GREY}[*] testing state fuzzing stats and autostate${RESET}"

AFL_FUZZ="${ROOT_DIR}/afl-fuzz"
AFL_CC="${ROOT_DIR}/afl-clang-fast"

if [ ! -x "${AFL_FUZZ}" ] || [ ! -x "${AFL_CC}" ]; then

  say "${YELLOW}[-] skipped: afl-fuzz or afl-clang-fast not built${RESET}"
  exit 0

fi

cat > "${WORKDIR}/reset.c" <<'EOF'
#include <unistd.h>

__AFL_FUZZ_INIT();

static int          initialized;
static volatile int sink;

__attribute__((noinline)) static void setup(int n) {

  if (n > 0) { sink += 1; }
  if (n > 1) { sink += 2; }

}

int main(void) {

  __AFL_INIT();
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;

  while (__AFL_LOOP(10000)) {

    int len = __AFL_FUZZ_TESTCASE_LEN;

#ifdef LEAK
    if (!initialized) {

      initialized = 1;
      setup(len);

    }

#else
    initialized = 1;
    setup(len);
#endif
    if (len > 2 && buf[0] == 'A' && buf[1] == 'B') { sink += buf[2]; }

  }

  return initialized - 1;

}
EOF

cat > "${WORKDIR}/autostate.c" <<'EOF'
#include <stdlib.h>
#include <unistd.h>

struct sess {

  int phase;
  int auth;

};

__AFL_FUZZ_INIT();

static volatile int sink;
static struct sess  boot;

__attribute__((noinline)) static void step(struct sess *s, int c) {

  switch (s->phase) {

    case 0:
      if (c == 'A') { s->phase = 1; }
      break;
    case 1:
      if (c == 'B') { s->phase = 2; }
      break;
    case 2:
      if (c == 'C') { s->phase = 3; }
      break;
    case 3:
      sink += 1;
      break;

  }

  switch (s->auth) {

    case 0:
      if (c == 'B') { s->auth = 1; }
      break;
    case 1:
      if (c == 'C') { s->auth = 2; }
      break;
    case 2:
      if (c == 'D') { s->auth = 3; }
      break;
    case 3:
      sink += 2;
      break;

  }

}

int main(void) {

  __AFL_INIT();
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;

  step(&boot, 'A');
  step(&boot, 'B');

  while (__AFL_LOOP(10000)) {

    int          i, len = __AFL_FUZZ_TESTCASE_LEN;
    struct sess *s = calloc(1, sizeof(*s));

    if (!s) { return 1; }
    for (i = 0; i < len && i < 16; ++i) {

      step(s, buf[i]);

    }

    free(s);

  }

  return 0;

}
EOF

cat > "${WORKDIR}/loops.c" <<'EOF'
#include <stdint.h>
#include <string.h>
#include <unistd.h>

__AFL_FUZZ_INIT();

static volatile int sink;

int main(void) {

  __AFL_INIT();
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;

  while (__AFL_LOOP(10000)) {

    int      i, n;
    uint32_t v = 0;
    uint64_t x;

    memcpy(&v, buf, sizeof(v));
    x = (uint32_t)(v * 0x9e3779b1U);

#pragma clang loop unroll(full)
    for (i = 0; i < 14; ++i) {

      x = (x * x) >> 32;

    }

    n = 130 + (int)((x * 120) >> 32);

#pragma clang loop unroll(disable) vectorize(disable)
    for (i = 0; i < n; ++i) {

      sink += i;

    }

  }

  return 0;

}
EOF

cat > "${WORKDIR}/bits.c" <<'EOF'
#include <unistd.h>

struct conn {

  int      id;
  unsigned open : 3;
  unsigned phase : 3;
  int      mode : 2;

};

static struct conn  conn;
static volatile int sink;

__attribute__((noinline)) static void set(struct conn *c, unsigned v) {

  c->phase = v;

}

__attribute__((noinline)) static int classify(struct conn *c) {

  switch (c->phase) {

    case 0:
      return 5;
    case 1:
      return 6;
    case 2:
      return 9;
    case 3:
      return 11;

  }

  switch (c->mode) {

    case 0:
      return 1;
    case 1:
      return 2;
    case -1:
      return 3;

  }

  return 0;

}

__attribute__((noinline)) static void work(int n) {

  if (n > 5) { sink += 1; }
  if (n > 9) { sink += 2; }
  if (n > 12) { sink += 3; }

}

int main(void) {

  unsigned char c = 0;

  if (read(0, &c, 1) != 1) { return 0; }
  set(&conn, c & 7);
  work(c & 0x40);
  sink += classify(&conn);
  return 0;

}
EOF

cat > "${WORKDIR}/mod_a.c" <<'EOF'
#include <unistd.h>

int work(int n);

int main(void) {

  unsigned char c = 0;

  if (read(0, &c, 1) != 1) { return 0; }
  IJON_STATE(c & 3);
  return work(c & 0x40);

}
EOF

cat > "${WORKDIR}/mod_b.c" <<'EOF'
static volatile int sink;

int work(int n) {

  if (n > 5) { sink += 1; }
  if (n > 9) { sink += 2; }
  if (n > 12) { sink += 3; }
  if (n > 200) { sink += 4; }
  return 0;

}
EOF

cat > "${WORKDIR}/slow_init.c" <<'EOF'
#include <unistd.h>

__AFL_FUZZ_INIT();

static volatile int sink;

int main(void) {

  __AFL_INIT();
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;

  usleep(5000);

  while (__AFL_LOOP(1000000)) {

    if (__AFL_FUZZ_TESTCASE_LEN > 0 && buf[0] == 'A') { sink += 1; }

  }

  return 0;

}
EOF

cat > "${WORKDIR}/sleepy.c" <<'EOF'
#include <unistd.h>

int main(void) {

  unsigned char c = 0;

  usleep(4000);
  if (read(0, &c, 1) == 1 && c == 'A') { return 1; }
  return 0;

}
EOF

cat > "${WORKDIR}/first_byte.c" <<'EOF'
#include <unistd.h>

static volatile int sink;

int main(void) {

  unsigned char c = 0;

  if (read(0, &c, 1) != 1) { return 0; }
  if (c == 'A') { sink += 1; }
  if (c == 'B') { sink += 2; }
  return 0;

}
EOF

cat > "${WORKDIR}/describe.c" <<'EOF'
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

struct data {

  unsigned char buf[8];

};

void *afl_custom_init(void *afl, unsigned int seed) {

  (void)afl;
  (void)seed;
  return calloc(1, sizeof(struct data));

}

uint8_t afl_custom_describe_state(void *data, const unsigned char *buf,
                                  size_t len, uint32_t *ops, uint32_t *id) {

  (void)data;
  (void)buf;
  *ops = (uint32_t)len;
  *id = 0;
  return 1;

}

#ifdef TRIM
int32_t afl_custom_init_trim(struct data *d, unsigned char *buf, size_t len) {

  if (len <= sizeof(d->buf)) { return 0; }
  memcpy(d->buf, buf, sizeof(d->buf));
  return 1;

}

size_t afl_custom_trim(struct data *d, unsigned char **out) {

  *out = d->buf;
  return sizeof(d->buf);

}

int32_t afl_custom_post_trim(struct data *d, unsigned char ok) {

  (void)d;
  (void)ok;
  return 1;

}

#endif

void afl_custom_deinit(void *data) {

  free(data);

}
EOF

build() {

  local out="$1"
  shift

  if ! AFL_QUIET=1 "${AFL_CC}" -O1 -o "${WORKDIR}/${out}" "$@" \
        > "${WORKDIR}/${out}.build" 2>&1; then

    fail "could not build ${out}"
    tail -20 "${WORKDIR}/${out}.build"
    exit 1

  fi

}

build leak -DLEAK "${WORKDIR}/reset.c"
build clean "${WORKDIR}/reset.c"
build loops "${WORKDIR}/loops.c"
AFL_LLVM_AUTOSTATE=1 AFL_AUTOSTATE_VERBOSE=1 \
  build autostate "${WORKDIR}/autostate.c"
AFL_LLVM_AUTOSTATE=1 AFL_LLVM_IJON_STATE_MAX=8 \
  build regions "${WORKDIR}/autostate.c"
AFL_LLVM_AUTOSTATE=1 AFL_AUTOSTATE_VERBOSE=1 \
  build bits "${WORKDIR}/bits.c"
build slow_init "${WORKDIR}/slow_init.c"
build sleepy "${WORKDIR}/sleepy.c"
build first_byte "${WORKDIR}/first_byte.c"

(

  export AFL_LLVM_IJON=1 AFL_LLVM_IJON_STATE_MAX=4
  build mod_a.o -c "${WORKDIR}/mod_a.c"
  build mod_b.o -c "${WORKDIR}/mod_b.c"
  build two_modules "${WORKDIR}/mod_a.o" "${WORKDIR}/mod_b.o"

) || exit 1

for trim in "" -DTRIM; do

  if ! ${CC:-cc} -O1 -fPIC -shared ${trim} \
        -o "${WORKDIR}/describe${trim}.so" "${WORKDIR}/describe.c"; then

    fail "could not build describe${trim}.so"
    exit 1

  fi

done

mkdir -p "${WORKDIR}/in" "${WORKDIR}/in_zero" "${WORKDIR}/in_long" \
  "${WORKDIR}/in_many"
printf 'ABCD' > "${WORKDIR}/in/a"
printf 'xAyB' > "${WORKDIR}/in/b"
printf '\0\0\0\0' > "${WORKDIR}/in_zero/a"
printf 'x%.0s' {1..4096} > "${WORKDIR}/in_long/a"

for i in {1..60}; do

  printf 'x%s' "${i}" > "${WORKDIR}/in_many/${i}"

done

run_afl() {

  local out="${WORKDIR}/out_$1" in="$2" bin="$3" letters="$4" secs="$5"

  AFL_NO_UI=1 AFL_NO_AFFINITY=1 \
    timeout -s INT 60 "${AFL_FUZZ}" "${letters}" -V "${secs}" \
      -i "${WORKDIR}/${in}" -o "${out}" -- "${WORKDIR}/${bin}" \
      > "${out}.log" 2>&1

}

stat_of() {

  sed -n "s/^$2 *: *//p" "${WORKDIR}/out_$1/default/fuzzer_stats" 2>/dev/null

}

expect() {

  local got
  got="$(stat_of "$1" "$2")"

  if [ "${got}" = "$3" ]; then

    ok "$4"

  else

    fail "$4: $2 is '${got}', expected '$3'"

  fi

}

run_afl leak in leak -Jc 2 &
AFL_OLD_CHILD_SYNC=1 run_afl leak_stop in leak -Jc 2 &
run_afl clean in clean -Jc 2 &
AFL_OLD_CHILD_SYNC=1 run_afl clean_stop in clean -Jc 2 &
wait
run_afl autostate in autostate -Jc 5 &
run_afl regions in regions -Jc 5 &
run_afl loops in_zero loops -Jm 5 &
wait

for sync in "" _stop; do

  expect "leak${sync}" contract_check fail \
    "self-check finds a missing reset${sync:+ (SIGSTOP)}"
  expect "clean${sync}" contract_check pass \
    "self-check passes for a correct harness${sync:+ (SIGSTOP)}"

done

for field in 0 1; do

  if grep -q "f:struct.sess:${field}:" "${WORKDIR}/autostate.build"; then

    ok "autostate tracks struct field ${field}"

  else

    fail "autostate does not track struct field ${field}"
    cat "${WORKDIR}/autostate.build"

  fi

done

if grep -q ' 0 stored' "${WORKDIR}/autostate.build"; then

  fail "autostate does not count the constant stores"

else

  ok "autostate counts the constant stores"

fi

for bin in autostate regions; do

  expect "${bin}" stability 100.00% "${bin}: stable in persistent mode"
  expect "${bin}" contract_check pass "${bin}: self-check passes"

done

HW="$(stat_of loops hw_only_saves)"
COUNT="$(find "${WORKDIR}/out_loops/default/queue" -type f -name 'id:*,op:*' \
         ! -name '*,+hw' 2>/dev/null | wc -l)"

if [ "${HW:-0}" -gt 0 ] && [ "${COUNT}" -eq 0 ]; then

  expect loops last_find 0 "high-water saves are not counted as finds"

  DONE="$(stat_of loops cycles_done)"
  IDLE="$(stat_of loops cycles_wo_finds)"

  if [ "${DONE:-0}" -gt 5 ] && [ "${IDLE:-0}" -ge $((DONE - 1)) ]; then

    ok "high-water saves do not reset cycles_wo_finds"

  else

    fail "cycles_wo_finds is ${IDLE:-0} after ${DONE:-0} cycles"

  fi

else

  fail "expected only high-water saves (hw: ${HW:-0}, other: ${COUNT})"

fi

common_edges() {

  local bin="$1" c

  for c in A B; do

    printf '%s' "${c}" | "${ROOT_DIR}/afl-showmap" -q -o "${WORKDIR}/map_${c}" \
      -- "${WORKDIR}/${bin}" > /dev/null 2>&1
    sort -o "${WORKDIR}/map_${c}" "${WORKDIR}/map_${c}"

  done

  comm -12 "${WORKDIR}/map_A" "${WORKDIR}/map_B" | wc -l

}

expect_split() {

  local common total
  common="$(common_edges "$1")"
  total="$(wc -l < "${WORKDIR}/map_A")"

  if [ "${total}" -ge 6 ] && [ $((common * 2)) -lt "${total}" ]; then

    ok "$2"

  else

    fail "$2: ${common} of ${total} edges are the same in both states"

  fi

}

expect_split two_modules "modules without IJON_STATE use the state"
expect_split bits "autostate works with bitfields"

cat > "${WORKDIR}/ijon_set_state.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>

void ijon_set(uint32_t loc_addr, uint32_t val);
void ijon_inc(uint32_t loc_addr, uint32_t val);

int main(void) {

  int c = getchar();

  if (c == 'A') {

    ijon_set(0x10001U, 0x10000U);
    ijon_inc(0x10002U, 0x10000U);

  }

  return 0;

}
EOF

(

  export AFL_LLVM_IJON=1 AFL_LLVM_IJON_STATE_MAX=4
  build ijon_set_state "${WORKDIR}/ijon_set_state.c"

) || exit 1

SET_TOTAL="$(AFL_DUMP_MAP_SIZE=1 "${WORKDIR}/ijon_set_state" 2>/dev/null)"
SET_END=$(( ${SET_TOTAL:-0} - 4096 ))
SET_BASE=$((SET_END - 65536))
SET_COV=$((SET_BASE / 5))

printf 'A' | "${ROOT_DIR}/afl-showmap" -q -o "${WORKDIR}/map_ijon_set" \
  -- "${WORKDIR}/ijon_set_state" > /dev/null 2>&1

STATE_DIRTY="$(awk -F: -v lo="${SET_COV}" -v hi="${SET_BASE}" \
  '($1 + 0) >= lo && ($1 + 0) < hi { n++ } END { print n + 0 }' \
  "${WORKDIR}/map_ijon_set")"
SET_HITS="$(awk -F: -v lo="${SET_BASE}" -v hi="${SET_END}" \
  '($1 + 0) >= lo && ($1 + 0) < hi { n++ } END { print n + 0 }' \
  "${WORKDIR}/map_ijon_set")"

if [ "${SET_TOTAL:-0}" -gt 69632 ] && [ "${SET_COV}" -gt 0 ] && \
   [ "${STATE_DIRTY}" -eq 0 ] && [ "${SET_HITS}" -eq 2 ]; then

  ok "IJON_SET/IJON_INC write to dedicated region with AFL_LLVM_IJON_STATE_MAX"

else

  fail "IJON_SET/IJON_INC region mismatch (total=${SET_TOTAL}, cov=${SET_COV}, base=${SET_BASE}, state_dirty=${STATE_DIRTY}, set_hits=${SET_HITS})"

fi

SET_PARTS="$(AFL_DUMP_MAP_SIZE=1 "${WORKDIR}/ijon_set_state" 2>&1 >/dev/null)"

if [ "${SET_PARTS}" = "${SET_TOTAL} = coverage ${SET_COV} * 5 states + ijon 65536 + ijon max 4096" ]; then

  ok "AFL_DUMP_MAP_SIZE shows the state maps"

else

  fail "AFL_DUMP_MAP_SIZE breakdown is wrong: ${SET_PARTS}"

fi

cat > "${WORKDIR}/ijon_early.c" <<'EOF'
#include <stdint.h>
#include <stdio.h>

void ijon_set(uint32_t loc_addr, uint32_t val);
void ijon_xor_state(uint32_t val);

static volatile int sink;

#define E1(x) \
  if (sink == (x)) { sink += 2; }
#define E4(x) E1(x) E1((x) + 1) E1((x) + 2) E1((x) + 3)
#define E16(x) E4(x) E4((x) + 4) E4((x) + 8) E4((x) + 12)
#define E64(x) E16(x) E16((x) + 16) E16((x) + 32) E16((x) + 48)
#define E256(x) E64(x) E64((x) + 64) E64((x) + 128) E64((x) + 192)

__attribute__((noinline)) static void setup(void) {

  E256(1) E256(257) E256(513) E256(769)

}

__attribute__((constructor(1000))) static void early(void) {

  for (uint32_t i = 0; i < 256; ++i) {

    ijon_xor_state(i);
    setup();

  }

  ijon_xor_state(0);
  ijon_set(0x1ffffU, 0x10000U);

}

int main(void) {

  if (getchar() == 'A') { ijon_set(0x1fffeU, 0x10000U); }

  return 0;

}
EOF

(

  export AFL_LLVM_IJON=1 AFL_LLVM_IJON_STATE_MAX=255
  build ijon_early "${WORKDIR}/ijon_early.c"

) || exit 1

EARLY_TOTAL="$(AFL_DUMP_MAP_SIZE=1 "${WORKDIR}/ijon_early" 2>/dev/null)"
EARLY_ID=$(( ${EARLY_TOTAL:-0} - 4096 - 2 ))

printf 'A' | AFL_MAP_SIZE=65536 "${ROOT_DIR}/afl-showmap" -q \
  -o "${WORKDIR}/map_ijon_early" -- "${WORKDIR}/ijon_early" > /dev/null 2>&1
EARLY_RC=$?

if [ "${EARLY_RC}" -eq 0 ] && \
   grep -q "^0*${EARLY_ID}:" "${WORKDIR}/map_ijon_early" 2>/dev/null; then

  ok "IJON before the forkserver works when the map is too small at first"

else

  fail "IJON before the forkserver with a small map: afl-showmap exit code ${EARLY_RC}"

fi

for mask in 0x38 0xc0; do

  if grep -q "mask ${mask}," "${WORKDIR}/bits.build"; then

    ok "autostate finds the bitfield at mask ${mask}"

  else

    fail "autostate does not find the bitfield at mask ${mask}"
    cat "${WORKDIR}/bits.build"

  fi

done

NOISE="$(AFL_LLVM_AUTOSTATE=1 "${AFL_CC}" -O1 -c -o "${WORKDIR}/quiet.o" \
           "${WORKDIR}/autostate.c" 2> /dev/null)"

if [ -z "${NOISE}" ]; then

  ok "autostate does not print to stdout"

else

  fail "autostate prints to stdout: ${NOISE}"

fi

AFL_TIME_ACCOUNTING=1 run_afl sleepy in_many sleepy -Jm 3 &
AFL_CUSTOM_MUTATOR_LIBRARY="${WORKDIR}/describe.so" \
  run_afl trimmed in_long first_byte -Jd 3 &
AFL_CUSTOM_MUTATOR_LIBRARY="${WORKDIR}/describe-DTRIM.so" \
  run_afl custom_trimmed in_long first_byte -Jd 3 &
run_afl bench in slow_init -Jb 3 &
wait

pct_ok() {

  awk -v pct="${1%\%}" 'BEGIN { exit !(pct > 60 && pct <= 101) }'

}

PCT="$(stat_of sleepy target_time_pct)"

if pct_ok "${PCT:-0}"; then

  ok "target_time_pct is correct"

else

  fail "target_time_pct is ${PCT}"

fi

for out in trimmed custom_trimmed; do

  LONGEST="$(find "${WORKDIR}/out_${out}/default/queue" -maxdepth 1 -type f \
               -exec wc -c {} \; 2> /dev/null | sort -n | tail -1 |
               awk '{ print $1 }')"
  OPS="$(stat_of "${out}" plugin_ops_max)"

  if [ "${LONGEST:-4096}" -lt 4096 ] && [ "${OPS:-0}" = "${LONGEST}" ]; then

    ok "${out}: operation count is updated after trimming"

  else

    fail "${out}: longest entry has ${LONGEST} bytes, plugin_ops_max is ${OPS}"

  fi

done

FORK_US="$(stat_of bench cost_fork_us)"

if [ "${FORK_US:-0}" -ge 5000 ]; then

  ok "cost_fork_us is correct in persistent mode"

else

  fail "cost_fork_us is ${FORK_US}, expected at least 5000"

fi

AFL_TIME_ACCOUNTING=1 AFL_AUTORESUME=1 \
  run_afl sleepy in_many sleepy -Jm 3 &
AFL_CUSTOM_MUTATOR_LIBRARY="${WORKDIR}/describe.so" AFL_AUTORESUME=1 \
  run_afl trimmed in_long first_byte -Jd 3 &
wait

PCT="$(stat_of sleepy target_time_pct)"

if pct_ok "${PCT:-0}"; then

  ok "target_time_pct is correct after a resume"

else

  fail "target_time_pct is ${PCT} after a resume"

fi

if [ "$(stat_of trimmed plugin_described)" = \
     "$(stat_of trimmed corpus_count)" ]; then

  ok "all entries have an operation count after a resume"

else

  fail "$(stat_of trimmed plugin_described) of $(stat_of trimmed corpus_count)" \
    "entries have an operation count after a resume"

fi

if [ -x "${ROOT_DIR}/afl-clang-lto" ]; then

  for var in AFL_LLVM_AUTOSTATE AFL_LLVM_IJON_STATE_MAX; do

    if env "${var}=4" "${ROOT_DIR}/afl-clang-lto" -c -o "${WORKDIR}/lto.o" \
         "${WORKDIR}/mod_b.c" 2>&1 | grep -q "${var}.*ignor"; then

      ok "afl-clang-lto warns about ${var}"

    else

      fail "afl-clang-lto does not warn about ${var}"

    fi

  done

  if AFL_QUIET=1 AFL_LLVM_IJON=1 AFL_LLVM_MAP_ADDR=0x10000000 \
       AFL_LLVM_LTO_STARTID=3000000 "${ROOT_DIR}/afl-clang-lto" -O1 \
       -o "${WORKDIR}/fixed" "${WORKDIR}/mod_a.c" "${WORKDIR}/mod_b.c" \
       > "${WORKDIR}/fixed.build" 2>&1; then

    if printf 'A' | "${WORKDIR}/fixed" > /dev/null 2>&1; then

      ok "AFL_LLVM_MAP_ADDR with a large map runs standalone"

    else

      fail "AFL_LLVM_MAP_ADDR with a large map crashes standalone"

    fi

    if printf 'A' | "${ROOT_DIR}/afl-showmap" -q -o "${WORKDIR}/map_fixed" \
         -- "${WORKDIR}/fixed" > /dev/null 2>&1; then

      ok "AFL_LLVM_MAP_ADDR with a large map works in afl-showmap"

    else

      fail "AFL_LLVM_MAP_ADDR with a large map fails in afl-showmap"

    fi

  else

    fail "could not build the AFL_LLVM_MAP_ADDR target"
    tail -20 "${WORKDIR}/fixed.build"

  fi

fi

if [ ${CODE} -eq 0 ]; then

  say "${GREEN}[+] state signals tests passed${RESET}"

else

  say "${RED}[!] state signals tests failed${RESET}"

fi

exit ${CODE}
