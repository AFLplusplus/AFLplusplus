/* Regression test: discarded IJON-only inputs under AFL_IJON_ADMIT_PCT must
   not clear IJON bits from afl->virgin_bits or inflate edges_found. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "afl-fuzz.h"

/* --- minimal stubs for symbols referenced by src/afl-fuzz-bitmap.c --- */

u8 add_to_queue(afl_state_t *afl, u8 *fname, u32 len, u8 passed_det) {

  (void)afl;
  (void)fname;
  (void)len;
  (void)passed_det;
  return 0;

}

void afl_fsrv_write_to_testcase(afl_forkserver_t *fsrv, u8 *mem, size_t len) {

  (void)fsrv;
  (void)mem;
  (void)len;

}

u8 calibrate_case(afl_state_t *afl, struct queue_entry *q, u8 *use_mem,
                  u32 handicap, u8 from_queue) {

  (void)afl;
  (void)q;
  (void)use_mem;
  (void)handicap;
  (void)from_queue;
  return FSRV_RUN_OK;

}

fsrv_run_result_t fuzz_run_target(afl_state_t *afl, afl_forkserver_t *fsrv,
                                  u32 timeout) {

  (void)afl;
  (void)fsrv;
  (void)timeout;
  return FSRV_RUN_OK;

}

u64 get_cur_time(void) {

  return 0;

}

u64 get_cur_time_us(void) {

  return 0;

}

u32 hash32(u8 *key, u32 len, u32 seed) {

  (void)key;
  (void)len;
  return seed;

}

u64 hash64(u8 *key, u32 len, u64 seed) {

  (void)key;
  (void)len;
  return seed;

}

void hw_admit_bound(afl_state_t *afl) {

  (void)afl;

}

u8 hw_frontier_check(afl_state_t *afl) {

  (void)afl;
  return 0;

}

void ijon_admit_bound(afl_state_t *afl) {

  (void)afl;

}

void queue_testcase_store_mem(afl_state_t *afl, struct queue_entry *q,
                              u8 *mem) {

  (void)afl;
  (void)q;
  (void)mem;

}

char *sha1_hex(const u8 *data, size_t len) {

  (void)data;
  (void)len;
  return NULL;

}

void state_credit_parent(afl_state_t *afl, u8 kind) {

  (void)afl;
  (void)kind;

}

u8 *stringify_mem_size(u8 *buf, size_t len, u64 val) {

  (void)len;
  (void)val;
  buf[0] = 0;
  return buf;

}

u8 vp_collect_signal_for_input(afl_state_t *afl, u8 *mem, u32 len) {

  (void)afl;
  (void)mem;
  (void)len;
  return 0;

}

void vp_disable_unowned_entry(afl_state_t *afl, struct queue_entry *q) {

  (void)afl;
  (void)q;

}

void vp_frontier_apply(afl_state_t *afl, struct queue_entry *q) {

  (void)afl;
  (void)q;

}

u8 vp_frontier_would_improve(afl_state_t *afl) {

  (void)afl;
  return 0;

}

void vp_mark_entry_vp_only(afl_state_t *afl, struct queue_entry *q) {

  (void)afl;
  (void)q;

}

u32 write_to_testcase(afl_state_t *afl, void **mem, u32 len, u32 fix) {

  (void)afl;
  (void)mem;
  (void)fix;
  return len;

}

static void reset_afl(afl_state_t *afl, u32 map_size) {

  memset(afl->fsrv.trace_bits, 0, map_size);
  memset(afl->virgin_bits, 0xFF, map_size);
  memset(afl->virgin_undo, 0, map_size);
  memset(afl->virgin_reclaim, 0, map_size);
  memset(afl->var_bytes, 0, map_size);
  afl->bitmap_changed = 0;
  afl->ijon_only_new = 0;
  afl->ijon_admit_off = 0;
  afl->virgin_undo_armed = 0;
  afl->virgin_undo_valid = 0;

}

int main(void) {

  const u32   map_size = 64;
  int         result = 0;
  u8          input[4] = {'t', 'e', 's', 't'};
  afl_state_t afl;

  memset(&afl, 0, sizeof(afl));
  afl.fsrv.map_size = map_size;
  afl.fsrv.real_map_size = map_size;
  afl.map_size = map_size;
  afl.ijon_cov_bytes = 32;
  afl.fsrv.trace_bits = calloc(1, map_size);
  afl.virgin_bits = malloc(map_size);
  afl.virgin_undo = malloc(map_size);
  afl.virgin_reclaim = calloc(1, map_size);
  afl.var_bytes = calloc(1, map_size);
  if (!afl.fsrv.trace_bits || !afl.virgin_bits || !afl.virgin_undo ||
      !afl.virgin_reclaim || !afl.var_bytes) {

    result = 1;
    goto cleanup;

  }

  init_count_class16();

  /* Case 1: ijon_admit_off=1 with an IJON-only hit must discard without
     clearing virgin_bits, setting bitmap_changed, or arming undo snapshot. */
  reset_afl(&afl, map_size);
  afl.ijon_admit_off = 1;
  afl.fsrv.trace_bits[40] = 1;

  if (save_if_interesting(&afl, input, sizeof(input), FSRV_RUN_OK) != 0 ||
      afl.ijon_only_new != 0 || afl.bitmap_changed != 0 ||
      afl.virgin_bits[40] != 0xFF ||
      count_non_255_bytes(&afl, afl.virgin_bits) != 0 ||
      afl.virgin_undo_valid != 0) {

    fprintf(stderr, "case 1 failed: off=1 ijon-only corrupted virgin_bits\n");
    result = 2;
    goto cleanup;

  }

  /* Case 2: ijon_admit_off=1 with a real coverage edge must still record both
     the coverage edge and the accompanying IJON byte. */
  reset_afl(&afl, map_size);
  afl.ijon_admit_off = 1;
  afl.fsrv.trace_bits[8] = 1;
  afl.fsrv.trace_bits[40] = 1;

  if (has_new_bits(&afl, afl.virgin_bits) != 2 || afl.ijon_only_new != 0 ||
      afl.bitmap_changed != 1 || afl.virgin_bits[8] != 0xFE ||
      afl.virgin_bits[40] != 0xFE) {

    fprintf(stderr, "case 2 failed: off=1 cov+ijon did not record both\n");
    result = 3;
    goto cleanup;

  }

  /* Case 3: ijon_admit_off=0 with an IJON-only hit must still discover it and
     flag ijon_only_new. */
  reset_afl(&afl, map_size);
  afl.ijon_admit_off = 0;
  afl.fsrv.trace_bits[40] = 1;

  if (has_new_bits(&afl, afl.virgin_bits) != 2 || afl.ijon_only_new != 1 ||
      afl.bitmap_changed != 1 || afl.virgin_bits[40] != 0xFE) {

    fprintf(stderr, "case 3 failed: off=0 ijon-only not discovered\n");
    result = 4;
    goto cleanup;

  }

  /* Case 4: secondary maps (e.g. virgin_crash) must stay unaffected by
     ijon_admit_off. */
  reset_afl(&afl, map_size);
  afl.ijon_admit_off = 1;
  afl.virgin_crash = malloc(map_size);
  if (!afl.virgin_crash) {

    result = 5;
    goto cleanup;

  }

  memset(afl.virgin_crash, 0xFF, map_size);
  afl.fsrv.trace_bits[40] = 1;
  if (has_new_bits(&afl, afl.virgin_crash) != 2 ||
      afl.virgin_crash[40] != 0xFE) {

    fprintf(stderr, "case 4 failed: secondary virgin map affected\n");
    free(afl.virgin_crash);
    result = 6;
    goto cleanup;

  }

  free(afl.virgin_crash);

cleanup:
  free(afl.fsrv.trace_bits);
  free(afl.virgin_bits);
  free(afl.virgin_undo);
  free(afl.virgin_reclaim);
  free(afl.var_bytes);
  return result;

}
