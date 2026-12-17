/*
   american fuzzy lop++ - globals declarations
   -------------------------------------------

   Originally written by Michal Zalewski

   Now maintained by Marc Heuse <mh@mh-sec.de>,
                        Heiko Eissfeldt <heiko.eissfeldt@hexco.de> and
                        Andrea Fioraldi <andreafioraldi@gmail.com>

   Copyright 2016, 2017 Google Inc. All rights reserved.
   Copyright 2019-2026 AFLplusplus Project. All rights reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at:

     https://www.apache.org/licenses/LICENSE-2.0

   SPDX-License-Identifier: Apache-2.0

   This is the real deal: the program takes an instrumented binary and
   attempts a variety of basic fuzzing tricks, paying close attention to
   how they affect the execution path.

 */

#include <signal.h>
#include <limits.h>
#include "afl-fuzz.h"
#include "cmplog.h"

char *power_names[POWER_SCHEDULES_NUM] = {"explore", "mmopt", "exploit",
                                          "fast",    "coe",   "lin",
                                          "quad",    "rare",  "seek"};

/* Initializes an afl_state_t. */

void afl_state_init(afl_state_t *afl, uint32_t map_size) {

  /* thanks to this memset, growing vars like out_buf
  and out_size are NULL/0 by default. */
  memset(afl, 0, sizeof(afl_state_t));

  mopt_adaptive_init(afl);

  map_size = map_size ? map_size : MAP_SIZE;
  afl->shm.map_size = map_size;
  afl->map_size = map_size;

  afl->smallest_favored = -1;
  afl->afl_ijon_history_limit = 20;
  afl->schedule = EXPLORE;              /* Power schedule (default: EXPLORE)*/
  afl->havoc_max_mult = HAVOC_MAX_MULT;
  afl->clear_screen = 1;                /* Window resized?                  */
  // afl->primary_trace = 1;              /* trace_bits holds the coverage map
  // */
  afl->havoc_div = 1;                   /* Cycle count divisor for havoc    */
  afl->stage_name = "init";             /* Name of the current fuzz stage   */
  afl->splicing_with = -1;              /* Splicing with which test case?   */
  afl->cpu_to_bind = -1;
  afl->havoc_stack_pow2 = HAVOC_STACK_POW2;
  afl->hang_tmout = EXEC_TIMEOUT;
  afl->exit_on_time = 0;
  afl->stats_update_freq = 1;
  afl->stats_file_update_freq_msecs = STATS_UPDATE_SEC * 1000;
  afl->stats_avg_exec = 0;
  afl->skip_deterministic = 0;
  afl->sync_time = SYNC_TIME;
  afl->cmplog_lvl = 2;
  afl->min_length = 1;
  afl->max_length = MAX_FILE;
  afl->switch_fuzz_mode = STRATEGY_SWITCH_TIME * 1000;
  afl->q_testcase_max_cache_size = TESTCASE_CACHE_SIZE * 1048576UL;

#ifdef HAVE_AFFINITY
  afl->cpu_aff = -1;                    /* Selected CPU core                */
#endif                                                     /* HAVE_AFFINITY */

  afl->virgin_bits = ck_alloc(map_size);
  afl->virgin_tmout = ck_alloc(map_size);
  afl->virgin_crash = ck_alloc(map_size);
  afl->virgin_undo = ck_alloc(map_size);
  afl->virgin_reclaim = ck_alloc(map_size);
  afl->var_bytes = ck_alloc(map_size);
  afl->top_rated = ck_alloc(map_size * sizeof(void *));
  afl->clean_trace = ck_alloc(map_size);
  afl->clean_trace_custom = ck_alloc(map_size);
  afl->first_trace = ck_alloc(map_size);
  afl->map_tmp_buf = ck_alloc(map_size);

  /* Initialize IJON max tracking state */
  afl->ijon_state = NULL;
  afl->ijon_bits = NULL;
  afl->last_ijon_log_time = 0;
  afl->ijon_input_data = NULL;
  afl->ijon_input_len = 0;
  afl->is_doing_ijon = 0;

  afl->perm = DEFAULT_PERMISSION;
  afl->dir_perm = DEFAULT_DIRS_PERMISSION;

  afl->fsrv.use_stdin = 1;
  afl->fsrv.map_size = map_size;
  // afl_state_t is not available in forkserver.c
  afl->fsrv.afl_ptr = (void *)afl;
  afl->fsrv.add_extra_func = (void (*)(void *, u8 *, u32)) & add_extra;
  afl->fsrv.exec_tmout = EXEC_TIMEOUT;
  afl->fsrv.mem_limit = MEM_LIMIT;
  afl->fsrv.dev_urandom_fd = -1;
  afl->fsrv.dev_null_fd = -1;
  afl->fsrv.child_pid = -1;
  afl->fsrv.out_dir_fd = -1;

  /* Init SkipDet */
  afl->skipdet_g =
      (struct skipdet_global *)ck_alloc(sizeof(struct skipdet_global));
  afl->skipdet_g->inf_prof =
      (struct inf_profile *)ck_alloc(sizeof(struct inf_profile));
  afl->havoc_prof =
      (struct havoc_profile *)ck_alloc(sizeof(struct havoc_profile));

  afl_env_vars_init(&afl->afl_env);

}

void afl_resize_map_buffers(afl_state_t *afl, u32 old_size, u32 new_size) {

  afl->virgin_bits = ck_realloc(afl->virgin_bits, new_size);
  afl->virgin_tmout = ck_realloc(afl->virgin_tmout, new_size);
  afl->virgin_crash = ck_realloc(afl->virgin_crash, new_size);
  afl->virgin_undo = ck_realloc(afl->virgin_undo, new_size);
  afl->virgin_reclaim = ck_realloc(afl->virgin_reclaim, new_size);
  afl->virgin_undo_valid = 0;
  afl->var_bytes = ck_realloc(afl->var_bytes, new_size);
  afl->top_rated = ck_realloc(afl->top_rated, new_size * sizeof(void *));

  afl->clean_trace = ck_realloc(afl->clean_trace, new_size);
  afl->clean_trace_custom = ck_realloc(afl->clean_trace_custom, new_size);
  afl->first_trace = ck_realloc(afl->first_trace, new_size);
  afl->map_tmp_buf = ck_realloc(afl->map_tmp_buf, new_size);

  if (old_size < new_size) {

    u32 size_diff = new_size - old_size;

    memset(afl->var_bytes + old_size, 0, size_diff);
    memset(afl->virgin_reclaim + old_size, 0, size_diff);
    memset(afl->top_rated + old_size, 0, size_diff * sizeof(void *));

    memset(afl->clean_trace + old_size, 0, size_diff);
    memset(afl->clean_trace_custom + old_size, 0, size_diff);
    memset(afl->first_trace + old_size, 0, size_diff);
    memset(afl->map_tmp_buf + old_size, 0, size_diff);

  }

}

/* Removes this afl_state instance and frees it. */

void afl_state_deinit(afl_state_t *afl) {

  if (afl->in_place_resume) { ck_free(afl->in_dir); }
  if (afl->sync_id) { ck_free(afl->out_dir); }
  if (afl->pass_stats) { ck_free(afl->pass_stats); }
  if (afl->min_slack) { ck_free(afl->min_slack); }
  if (afl->min_slack_ids) { ck_free(afl->min_slack_ids); }
  if (afl->orig_cmp_map) {

    afl_free(afl->orig_cmp_map->log);
    ck_free(afl->orig_cmp_map);

  }

  if (afl->cmplog_binary) { ck_free(afl->cmplog_binary); }
  if (afl->sync_states) {

    for (u32 i = 0; i < afl->sync_states_cnt; ++i) {

      ck_free(afl->sync_states[i].name);

    }

    ck_free(afl->sync_states);

  }

  afl_free(afl->queue_buf);
  afl_free(afl->out_buf);
  afl_free(afl->out_scratch_buf);
  afl_free(afl->trim_scratch_buf);
  afl_free(afl->post_process_orig_buf);
  afl_free(afl->post_process_orig_buf_scratch);
  afl_free(afl->eff_buf);
  afl_free(afl->in_buf);
  afl_free(afl->in_scratch_buf);
  afl_free(afl->ex_buf);
  free(afl->alias_table);
  free(afl->alias_probability);
  free(afl->splice_buf_ids);
  if (afl->testcase_buf) { afl_free(afl->testcase_buf); }
  if (afl->splicecase_buf) { afl_free(afl->splicecase_buf); }

  if (afl->fsrv.use_ijon) { afl_free(afl->ijon_input_data); }

  ck_free(afl->virgin_bits);
  ck_free(afl->virgin_tmout);
  ck_free(afl->virgin_crash);
  ck_free(afl->var_bytes);
  ck_free(afl->top_rated);
  if (afl->vp_frontier) { ck_free(afl->vp_frontier); }
  if (afl->vp_focus_bitmap) { ck_free(afl->vp_focus_bitmap); }
  if (afl->vp_focus_prev) { ck_free(afl->vp_focus_prev); }
  if (afl->vp_focus_relevant) { ck_free(afl->vp_focus_relevant); }
  if (afl->vp_site_idle) { ck_free(afl->vp_site_idle); }
  if (afl->vp_site_owned) { ck_free(afl->vp_site_owned); }

  ck_free(afl->clean_trace);
  ck_free(afl->clean_trace_custom);
  ck_free(afl->first_trace);
  ck_free(afl->map_tmp_buf);

  /* Free IJON max tracking state */
  if (afl->ijon_state) {

    destroy_ijon_min_state((ijon_min_state *)afl->ijon_state);
    afl->ijon_state = NULL;
    afl->ijon_bits = NULL;

    if (afl->ijon_shared_access) {

      cleanup_dynamic_shared_access(afl->ijon_shared_access);
      afl->ijon_shared_access = NULL;

    }

    afl->ijon_input_len = 0;

  }

  ck_free(afl->skipdet_g->inf_prof);
  ck_free(afl->skipdet_g->virgin_det_bits);
  ck_free(afl->skipdet_g);
  ck_free(afl->havoc_prof);

  ck_free(afl->afl_env.afl_forksrv_supl_gids);

}

