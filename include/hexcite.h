/*
   american fuzzy lop++ - HeXcite (coverage-preserving coverage-guided tracing)
   ---------------------------------------------------------------------------

   HeXcite (Nagy et al., ACM CCS 2021, "Same Coverage, Less Bloat") fuzzes a
   binary with two ZAFL-rewritten copies:

     oracle - forkserver only, no tracing; the first instruction of every
              basic block is overwritten with an interrupt (0xCC), so an
              input only stops it (SIGTRAP) when it reaches a block that has
              not been seen before.
     tracer - full block-coverage instrumentation (zafl.sh -u); this is the
              normal afl-fuzz target (the binary given on the command line).

   Inputs are first run on the oracle (fast). Only inputs that trap are
   re-run on the tracer; if they are interesting the newly covered blocks are
   un-patched in the oracle, which is then restarted.

   Enable by setting AFL_HEXCITE_ORACLE (path of the oracle binary) and
   AFL_HEXCITE_BBMAP (block map from hexcite-mapper.py). The target on the
   command line is the tracer.
 */

#ifndef _AFL_HEXCITE_H
#define _AFL_HEXCITE_H

#include "types.h"
#include "forkserver.h"

#define HEXCITE_MAX_MOD_BYTES 8

typedef struct hexcite_state {

  u8 enabled;
  u8 oracle_running;  /* the oracle forkserver is currently up           */
  u8 startup_checked;  /* blocks reached before the forkserver are restored */

  char *oracle_orig_path;  /* pristine oracle (AFL_HEXCITE_ORACLE)       */
  char *oracle_path;       /* patched working copy, in the output dir    */
  char *bbmap_path;

  afl_forkserver_t oracle;  /* the oracle's own forkserver               */

  /* Per trace-map index (a.k.a. block id), all of size map_size: */
  s64 *file_off;                          /* patch offset in the oracle, -1 = none */
  u8  *mod_len;                           /* number of bytes patched               */
  u8  *mod_bytes;                         /* mod_len bytes each, stride MAX_MOD    */
  u8  *unpatched;                         /* already restored in the oracle        */
  u32  map_size;
  u32  blocks_total;
  u32  blocks_unpatched;
  u32  blocks_startup;  /* restored because they run before the forkserver */

  /* stats */
  u64 oracle_intrpts;  /* oracle SIGTRAPs (guaranteed-new-block signals)       */
  u64 oracle_crashes;  /* oracle crashes other than SIGTRAP                    */
  u64 trace_execs;     /* tracer re-runs                                       */
  u64 trace_tmouts;    /* tracer timeouts                                      */
  u64 trace_nnbits;    /* oracle trapped but the tracer saw no unseen block    */
  u64 oracle_restarts;

} hexcite_state_t;

#endif

