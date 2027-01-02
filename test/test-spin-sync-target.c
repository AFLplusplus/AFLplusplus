/* SPDX-License-Identifier: AGPL-3.0-or-later */

/* Target of test-spin-sync.sh. -DMODE=: 0 fast, 1 hangs on "HA", 2 aborts
   on "CR", 3 exits on "E". -DLOOPS= iterations per child. */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef MODE
  #define MODE 0
#endif
#ifndef LOOPS
  #define LOOPS 100000
#endif

__AFL_FUZZ_INIT();

static volatile unsigned sink;

int main(void) {

  __AFL_INIT();
  const uint8_t *buf = __AFL_FUZZ_TESTCASE_BUF;

  while (__AFL_LOOP(LOOPS)) {

    size_t   len = __AFL_FUZZ_TESTCASE_LEN;
    unsigned h = 0;

    for (size_t i = 0; i < len; i++) {

      h = h * 31 + buf[i];
      if (buf[i] == 'x' + (i & 3)) { sink++; }

    }

#if MODE == 1
    if (len > 2 && buf[0] == 'H' && buf[1] == 'A') {

      for (;;) {

        sink++;

      }

    }

#elif MODE == 2
    if (len > 2 && buf[0] == 'C' && buf[1] == 'R') { abort(); }
#elif MODE == 3
    if (len > 1 && buf[0] == 'E') { exit(0); }
#endif
    sink += h;

  }

  return 0;

}

