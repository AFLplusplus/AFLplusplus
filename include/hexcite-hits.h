/*
   HeXcite trap mode: the block `hit' log shared between afl-fuzz and the
   LD_PRELOAD library (src/hexcite-trap-preload.c) running inside the oracle.
   Plain C types only: the library is built without any afl headers.
 */

#ifndef _AFL_HEXCITE_HITS_H
#define _AFL_HEXCITE_HITS_H

#include <stdint.h>

#define HEXCITE_HITS_CAP (1u << 20)

struct hexcite_hits {

  uint32_t count;                     /* hits recorded so far (may exceed CAP) */
  uint32_t reserved;
  uint64_t addr[HEXCITE_HITS_CAP];    /* oracle virtual addresses, 0 = unwritten */

};

#endif
