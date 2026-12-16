/*
   american fuzzy lop++ - environment variable handling
   ----------------------------------------------------

   Copyright 2019-2026 AFLplusplus Project. All rights reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may obtain a copy at https://www.apache.org/licenses/LICENSE-2.0

   SPDX-License-Identifier: Apache-2.0

   Shared AFL_* environment variable data and helpers. This API is independent
   of afl_state_t so every tool can use the same environment handling.

 */

#ifndef _AFL_ENV_H
#define _AFL_ENV_H

#include <sys/types.h>

#include "types.h"

typedef struct afl_env_vars {

  u8 afl_skip_cpufreq, afl_exit_when_done, afl_no_affinity, afl_skip_bin_check,
      afl_dumb_forksrv, afl_import_first, afl_custom_mutator_only,
      afl_custom_mutator_late_send, afl_no_ui, afl_force_ui,
      afl_i_dont_care_about_missing_crashes, afl_bench_just_one,
      afl_bench_until_crash, afl_debug_child, afl_autoresume, afl_cal_fast,
      afl_expand_havoc, afl_statsd, afl_cmplog_only_new,
      afl_exit_on_seed_issues, afl_try_affinity, afl_ignore_problems,
      afl_keep_timeouts, afl_no_crash_readme, afl_ignore_timeouts,
      afl_no_startup_calibration, afl_no_warn_instability,
      afl_post_process_keep_original, afl_crashing_seeds_as_new_crash,
      afl_final_sync, afl_ignore_seed_problems, afl_disable_redundant,
      afl_sha1_filenames, afl_no_sync, afl_no_fastresume, afl_force_fastresume,
      afl_forksrv_uid_set, afl_forksrv_gid_set, afl_frameshift_disabled,
      afl_crash_traces, afl_starved_minimize_queue;

  u16 afl_forksrv_nb_supl_gids;

  u8 *afl_tmpdir, *afl_custom_mutator_library, *afl_python_module, *afl_path,
      *afl_hang_tmout, *afl_forksrv_init_tmout, *afl_preload,
      *afl_max_det_extras, *afl_statsd_host, *afl_statsd_port,
      *afl_crash_exitcode, *afl_statsd_tags_flavor, *afl_testcache_size,
      *afl_testcache_entries, *afl_child_kill_signal, *afl_fsrv_kill_signal,
      *afl_target_env, *afl_persistent_record, *afl_exit_on_time;

  s32 afl_pizza_mode, afl_ijon_history_limit;

  u32 afl_min_length, afl_max_length;

  u64 afl_sync_time, afl_stats_file_update_freq_msecs;

  uid_t afl_forksrv_uid;

  gid_t afl_forksrv_gid;

  gid_t *afl_forksrv_supl_gids;

  double afl_frameshift_max_overhead;           /* 0.0 to 1.0, default 0.10 */

} afl_env_vars_t;

/* Initialize an environment struct with the fuzzer defaults. */
void afl_env_vars_init(afl_env_vars_t *);

/* Parse and validate AFL_* variables from an environment array. */
void read_afl_environment(afl_env_vars_t *, char **);

/* Unified raw access to an environment variable. */
char *afl_env_get(const char *);

/* Return 1 if the environment variable is set, 0 otherwise. */
u8 afl_env_get_bool(const char *);

/* Return the value parsed as a signed integer, or default_value if unset. */
s32 afl_env_get_int(const char *, s32 default_value);

#endif

