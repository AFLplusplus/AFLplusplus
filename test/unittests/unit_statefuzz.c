// Tests for state fuzzing mode (-J)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <setjmp.h>
#include <math.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <cmocka.h>
#include "afl-fuzz.h"

/* --- stubs --- */

AFL_RAND_RETURN rand_next(afl_state_t *afl) {

  (void)afl;
  return 0;

}

u32 write_to_testcase(afl_state_t *afl, void **mem, u32 len, u32 fix) {

  (void)afl;
  (void)mem;
  (void)fix;
  return len;

}

fsrv_run_result_t fuzz_run_target(afl_state_t *afl, afl_forkserver_t *fsrv,
                                  u32 timeout) {

  (void)afl;
  (void)fsrv;
  (void)timeout;
  return FSRV_RUN_OK;

}

void classify_counts(afl_forkserver_t *fsrv) {

  (void)fsrv;

}

u8 has_new_bits(afl_state_t *afl, u8 *virgin_map) {

  (void)afl;
  (void)virgin_map;
  return 0;

}

u8 *queue_testcase_get(afl_state_t *afl, struct queue_entry *q) {

  (void)afl;
  (void)q;
  return NULL;

}

u32 run_afl_custom_describe_state_ops(afl_state_t *afl, u8 *mem, u32 len,
                                      u32 *offsets, u32 max_ops) {

  (void)afl;
  (void)mem;
  (void)len;
  (void)offsets;
  (void)max_ops;
  return 0;

}

u64 hash64(u8 *key, u32 len, u64 seed) {

  (void)key;
  (void)len;
  return seed;

}

u64 get_cur_time(void) {

  return 0;

}

u64 get_cur_time_us(void) {

  struct timeval tv;

  gettimeofday(&tv, NULL);
  return (u64)tv.tv_sec * 1000000ULL + (u64)tv.tv_usec;

}

u32 count_bytes(afl_state_t *afl, u8 *mem) {

  u32 i, ret = 0;

  for (i = 0; i < afl->fsrv.map_size; i++) {

    if (mem[i]) { ++ret; }

  }

  return ret;

}

u32 count_non_255_bytes(afl_state_t *afl, u8 *mem) {

  u32 i, ret = 0;

  for (i = 0; i < afl->fsrv.map_size; i++) {

    if (mem[i] != 0xff) { ++ret; }

  }

  return ret;

}

#define TEST_MAP 512

static afl_state_t         *afl;
static struct queue_entry **entries;
static u32                  entry_cnt;

static void setup(u32 state_mode) {

  afl = calloc(1, sizeof(afl_state_t));
  assert_non_null(afl);

  afl->fsrv.map_size = TEST_MAP;
  afl->fsrv.real_map_size = TEST_MAP;
  afl->state_mode = state_mode;

  afl->fsrv.trace_bits = calloc(1, TEST_MAP);
  afl->virgin_bits = malloc(TEST_MAP);
  memset(afl->virgin_bits, 255, TEST_MAP);

  state_alloc(afl);

  entries = NULL;
  entry_cnt = 0;

}

static void teardown(void) {

  u32 i;

  state_free(afl);
  free(afl->fsrv.trace_bits);
  free(afl->virgin_bits);

  for (i = 0; i < entry_cnt; i++) {

    free(entries[i]);

  }

  free(entries);
  free(afl->queue_buf);
  free(afl);

}

static struct queue_entry *add_entry(void) {

  struct queue_entry *q = calloc(1, sizeof(struct queue_entry));

  assert_non_null(q);

  entries = realloc(entries, (entry_cnt + 1) * sizeof(void *));
  entries[entry_cnt] = q;

  afl->queue_buf = realloc(afl->queue_buf, (entry_cnt + 1) * sizeof(void *));
  afl->queue_buf[entry_cnt] = q;

  ++entry_cnt;
  afl->queued_items = entry_cnt;

  return q;

}

/* --- shelf --- */

static void test_shelf_cell_separates_depth(void **unused) {

  (void)unused;
  setup(STATE_MODE_DEEP);

  struct queue_entry *shallow = add_entry();
  struct queue_entry *deep = add_entry();

  shallow->len = 8;
  shallow->exec_us = 100;
  deep->len = 4000;
  deep->exec_us = 100;

  state_shelf_cell(afl, shallow);
  state_shelf_cell(afl, deep);

  u32 a = state_shelf_cell(afl, shallow);
  u32 b = state_shelf_cell(afl, deep);

  assert_int_not_equal(a, b);
  assert_true(a < STATE_SHELF_CELLS);
  assert_true(b < STATE_SHELF_CELLS);

  teardown();

}

static void test_shelf_cell_separates_cost(void **unused) {

  (void)unused;
  setup(STATE_MODE_DEEP);

  struct queue_entry *fast = add_entry();
  struct queue_entry *slow = add_entry();

  fast->len = 4;
  fast->exec_us = 10;
  slow->len = 4;
  slow->exec_us = 900000;

  state_shelf_cell(afl, fast);
  state_shelf_cell(afl, slow);

  assert_int_not_equal(state_shelf_cell(afl, fast),
                       state_shelf_cell(afl, slow));

  teardown();

}

// the operation count is used instead of the file size if there is one

static void test_shelf_cell_prefers_op_count(void **unused) {

  (void)unused;
  setup(STATE_MODE_DEEP);

  struct queue_entry *few = add_entry();
  struct queue_entry *many = add_entry();

  few->len = 4000;
  few->exec_us = 100;
  few->op_count = 2;
  many->len = 8;
  many->exec_us = 100;
  many->op_count = 200;

  state_shelf_cell(afl, few);
  state_shelf_cell(afl, many);

  assert_true(state_shelf_cell(afl, many) > state_shelf_cell(afl, few));

  teardown();

}

static void test_shelf_cell_always_in_range(void **unused) {

  (void)unused;
  setup(STATE_MODE_DEEP);

  struct queue_entry *q = add_entry();

  for (u32 i = 0; i < 64; i++) {

    q->len = (u64)1 << i % 40;
    q->exec_us = (u64)1 << i % 40;
    q->op_count = i * 2654435761u;
    assert_true(state_shelf_cell(afl, q) < STATE_SHELF_CELLS);

  }

  teardown();

}

static void test_calibration_asks_for_a_new_shelf(void **unused) {

  (void)unused;
  struct queue_entry *q;

  setup(STATE_MODE_DEEP);
  q = add_entry();
  q->len = 100;
  q->exec_us = 100;

  state_calibration_stats(afl, q);
  assert_int_equal(afl->score_changed, 1);
  teardown();

  setup(STATE_MODE_HIWATER);
  q = add_entry();
  q->len = 100;
  q->exec_us = 100;

  state_calibration_stats(afl, q);
  assert_int_equal(afl->score_changed, 0);
  teardown();

}

/* --- setup --- */

static void test_alloc_follows_the_letters(void **unused) {

  (void)unused;
  setup(STATE_MODE_CONTRACT);

  assert_null(afl->hw_bits);
  assert_null(afl->shelf);

  teardown();

  setup(STATE_MODE_DEEP | STATE_MODE_HIWATER);

  assert_non_null(afl->hw_bits);
  assert_non_null(afl->shelf);
  assert_non_null(afl->shelf_count);

  teardown();

}

static void test_alloc_is_idempotent(void **unused) {

  (void)unused;
  setup(STATE_MODE_DEEP | STATE_MODE_HIWATER);

  struct queue_entry **shelf = afl->shelf;
  u8                  *hw = afl->hw_bits;

  state_alloc(afl);
  state_alloc(afl);

  assert_ptr_equal(afl->shelf, shelf);
  assert_ptr_equal(afl->hw_bits, hw);

  teardown();

}

static void test_credit_counts_an_entry_once(void **unused) {

  (void)unused;
  setup(STATE_MODE_HIWATER);

  struct queue_entry *hw = add_entry();
  struct queue_entry *ijon = add_entry();

  hw->hw_only = 1;
  ijon->ijon_only = 1;

  afl->queue_cur = hw;
  state_credit_parent(afl, 1);
  state_credit_parent(afl, 1);
  afl->queue_cur = ijon;
  state_credit_parent(afl, 1);
  state_credit_parent(afl, 1);

  assert_int_equal(afl->hw_only_paid, 1);
  assert_int_equal(afl->ijon_only_paid, 1);

  teardown();

}

static void test_credit_needs_a_coverage_find(void **unused) {

  (void)unused;
  setup(STATE_MODE_HIWATER);

  struct queue_entry *q = add_entry();

  q->hw_only = 1;
  afl->queue_cur = q;
  state_credit_parent(afl, 0);

  assert_int_equal(afl->hw_only_paid, 0);

  teardown();

}

static void test_credit_ignores_synced_finds(void **unused) {

  (void)unused;
  setup(STATE_MODE_HIWATER);

  struct queue_entry *q = add_entry();

  q->hw_only = 1;
  afl->queue_cur = q;
  afl->syncing_party = "other";
  state_credit_parent(afl, 1);

  assert_int_equal(afl->hw_only_paid, 0);

  teardown();

}

static void test_credit_ignores_ordinary_parents(void **unused) {

  (void)unused;
  setup(STATE_MODE_HIWATER);

  afl->queue_cur = add_entry();
  state_credit_parent(afl, 1);
  afl->queue_cur = NULL;
  state_credit_parent(afl, 1);

  assert_int_equal(afl->hw_only_paid, 0);
  assert_int_equal(afl->ijon_only_paid, 0);

  teardown();

}

static pid_t spawn_sleeper(u32 us) {

  pid_t pid = fork();

  assert_true(pid >= 0);
  if (!pid) {

    usleep(us);
    _exit(0);

  }

  return pid;

}

static void test_wait_child_times_short_runs(void **unused) {

  (void)unused;
  setup(STATE_MODE_BENCH);

  u64 best = UINT64_MAX, reference = UINT64_MAX;
  int status;

  for (u32 i = 0; i < 50; i++) {

    u64 start = get_cur_time_us(), us = 0;

    assert_true(waitpid(spawn_sleeper(200), &status, 0) > 0);
    reference = MIN(reference, get_cur_time_us() - start);

    assert_int_equal(state_wait_child(afl, spawn_sleeper(200), 5000, &us), 1);
    best = MIN(best, us);

  }

  assert_true(best <= reference + 500);

  teardown();

}

static void test_wait_child_enforces_the_deadline(void **unused) {

  (void)unused;
  setup(STATE_MODE_BENCH);

  pid_t pid = spawn_sleeper(30000000);
  u64   us = 0;
  int   status;

  assert_int_equal(state_wait_child(afl, pid, 20, &us), 0);
  assert_int_equal(waitpid(pid, &status, WNOHANG), -1);

  teardown();

}

int main(void) {

  const struct CMUnitTest tests[] = {

      cmocka_unit_test(test_shelf_cell_separates_depth),
      cmocka_unit_test(test_shelf_cell_separates_cost),
      cmocka_unit_test(test_shelf_cell_prefers_op_count),
      cmocka_unit_test(test_shelf_cell_always_in_range),
      cmocka_unit_test(test_calibration_asks_for_a_new_shelf),
      cmocka_unit_test(test_alloc_follows_the_letters),
      cmocka_unit_test(test_alloc_is_idempotent),
      cmocka_unit_test(test_credit_counts_an_entry_once),
      cmocka_unit_test(test_credit_needs_a_coverage_find),
      cmocka_unit_test(test_credit_ignores_synced_finds),
      cmocka_unit_test(test_credit_ignores_ordinary_parents),
      cmocka_unit_test(test_wait_child_times_short_runs),
      cmocka_unit_test(test_wait_child_enforces_the_deadline),

  };

  return cmocka_run_group_tests(tests, NULL, NULL);

}

