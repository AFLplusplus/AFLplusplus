/*
   american fuzzy lop++ - fuzzer code
   --------------------------------

   Originally written by Michal Zalewski

   Now maintained by Marc Heuse <mh@mh-sec.de>,
                     Dominik Meier <mail@dmnk.co>,
                     Andrea Fioraldi <andreafioraldi@gmail.com>, and
                     Heiko Eissfeldt <heiko.eissfeldt@hexco.de>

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

#include "afl-fuzz.h"
#include "afl-ijon-min.h"
#include "alloc-inl.h"
#include "cmplog.h"
#include <sys/stat.h>
#include <errno.h>
#include "asanfuzz.h"
#include "common.h"
#include <limits.h>
#include <stdlib.h>
#ifndef USEMMAP
  #include <sys/mman.h>
  #include <sys/stat.h>
  #include <fcntl.h>
  #include <sys/ipc.h>
  #include <sys/shm.h>
#endif
#ifdef HAVE_ZLIB

  #define ck_gzread(fd, buf, len, fn)                                       \
    do {                                                                    \
                                                                            \
      s32 _len = (s32)(len);                                                \
      s32 _res = gzread(fd, buf, _len);                                     \
      if (_res != _len) {                                                   \
                                                                            \
        if (afl->afl_env.afl_force_fastresume) {                            \
                                                                            \
          FATAL(                                                            \
              "cannot force loading fastresume.bin due different coverage " \
              "map sizes");                                                 \
                                                                            \
        } else {                                                            \
                                                                            \
          RPFATAL(_res, "Short read from %s", fn);                          \
                                                                            \
        }                                                                   \
                                                                            \
      }                                                                     \
                                                                            \
    } while (0)

  #define ck_gzwrite(fd, buf, len, fn)                                    \
    do {                                                                  \
                                                                          \
      s32 _written = 0, _off = 0, _len = (s32)(len);                      \
      if (_len <= 0) break;                                               \
                                                                          \
      do {                                                                \
                                                                          \
        s32 _res = gzwrite(fd, (buf) + _off, _len);                       \
        if (_res != _len && (_res > 0 && _written + _res != _len)) {      \
                                                                          \
          if (_res > 0) {                                                 \
                                                                          \
            _written += _res;                                             \
            _len -= _res;                                                 \
            _off += _res;                                                 \
                                                                          \
          } else {                                                        \
                                                                          \
            RPFATAL(_res, "Short write to %s (%d of %d bytes)", fn, _res, \
                    _len);                                                \
                                                                          \
          }                                                               \
                                                                          \
        } else {                                                          \
                                                                          \
          break;                                                          \
                                                                          \
        }                                                                 \
                                                                          \
      } while (1);                                                        \
                                                                          \
                                                                          \
                                                                          \
    } while (0)

  #include <zlib.h>
  #define ZLIBOPEN gzopen
  #define ZLIBREAD ck_gzread
  #define NZLIBREAD gzread
  #define ZLIBWRITE ck_gzwrite
  #define ZLIBCLOSE gzclose
  #define ZLIB_EXTRA "9"
#else
  #define ZLIBOPEN open
  #define NZLIBREAD read
  #define ZLIBREAD ck_read
  #define ZLIBWRITE ck_write
  #define ZLIBCLOSE close
#endif

#ifdef __APPLE__
  #include <sys/qos.h>
  #include <pthread/qos.h>
#endif

#ifdef PROFILING
extern u64 time_spent_working;
#endif

static void at_exit() {

  s32 i, pid1 = 0, pid2 = 0, pgrp = -1;
  /* Backstop for a shared map that afl_shm_deinit_all() could not reach. On
     USEMMAP builds the maps are normally already unlinked at creation and
     only reachable through the inherited descriptor, so these unlinks are
     expected to be no-ops - they still matter with AFL_SHM_KEEP_NAME. */
  char *list[5] = {SHM_ENV_VAR, SHM_FUZZ_ENV_VAR, CMPLOG_SHM_ENV_VAR,
                   VP_SHM_ENV_VAR, NULL};
  char *ptr;

  ptr = getenv("__AFL_TARGET_PID2");
  if (ptr && *ptr && (pid2 = atoi(ptr)) > 0) {

    /* cmplog fsrv (pid2) was not deinit'ed, so using getpgid(pid2) is fine. */
    pgrp = getpgid(pid2);
    if (pgrp > 0) { killpg(pgrp, SIGTERM); }
    kill(pid2, SIGTERM);

  }

  ptr = getenv("__AFL_TARGET_PID1");
  if (ptr && *ptr && (pid1 = atoi(ptr)) > 0) {

    /* forkserver (pid1) was deinit'ed by afl_fsrv_deinit,
     so getpgid(pid1) would fail; use pid1 directly as pgid. */
    killpg(pid1, SIGTERM);
    kill(pid1, SIGTERM);

  }

  ptr = getenv(CPU_AFFINITY_ENV_VAR);
  if (ptr && *ptr) unlink(ptr);

  afl_shm_deinit_all();

  i = 0;
  while (list[i] != NULL) {

    ptr = getenv(list[i]);
    if (ptr && *ptr) {

#ifdef USEMMAP

      shm_unlink(ptr);

#else

      shmctl(atoi(ptr), IPC_RMID, NULL);

#endif

    }

    i++;

  }

  int kill_signal = SIGKILL;
  /* AFL_KILL_SIGNAL should already be a valid int at this point */
  if ((ptr = getenv("AFL_KILL_SIGNAL"))) { kill_signal = atoi(ptr); }

  if (pid1 > 0) {

    killpg(pid1, kill_signal);
    kill(pid1, kill_signal);

  }

  if (pid2 > 0) {

    pgrp = getpgid(pid2);
    if (pgrp > 0) { killpg(pgrp, kill_signal); }
    kill(pid2, kill_signal);

  }

}

/* Targets compiled with AFL_LLVM_BUG_* append a 64 KiB bug map at the
   END of the shared trace_bits region.  Subtract it from map_size so
   coverage code doesn't treat it as edges.  Call BEFORE
   configure_ijon_runtime: with the bug map as the trailing tail, the
   layout when both are active is [cov | IJON_MAP | IJON_BYTES | BUG] —
   trimming BUG first leaves IJON at the new tail, and IJON's own
   trim then addresses ijon_bits at the correct offset. */
static void configure_bug_runtime(afl_state_t *afl) {

  if (afl->fsrv.map_size <= 4 + MAP_SIZE_BUG_BYTES) {

    FATAL("target forkserver reports too small map for bug-pass - BUG!");

  }

  afl->fsrv.map_size -= MAP_SIZE_BUG_BYTES;
  afl->fsrv.real_map_size -= MAP_SIZE_BUG_BYTES;
  if (!afl->non_instrumented_mode && afl->debug) {

    ACTF("Bug-pass map detected; subtracted %u bytes from coverage region.",
         (u32)MAP_SIZE_BUG_BYTES);

  }

}

static void configure_ijon_runtime(afl_state_t *afl) {

  u32 target_map_size = afl->fsrv.real_map_size +
                        (afl->fsrv.use_bug_map ? MAP_SIZE_BUG_BYTES : 0);

#ifdef __linux__
  if (afl->fsrv.nyx_mode) {

    FATAL(
        "IJON mode is not compatible with nyx mode (-X/-Y). Nyx uses full "
        "system emulation with different memory management.");

  }

#endif

  if (afl->fsrv.map_size <= 4 + MAP_SIZE_IJON_BYTES + MAP_SIZE_IJON_MAP) {

    FATAL("target forkserver reports too small map for IJON - BUG!");

  }

  afl->fsrv.map_size -= MAP_SIZE_IJON_BYTES;
  afl->fsrv.real_map_size -= MAP_SIZE_IJON_BYTES;

  afl->ijon_bits = (u64 *)(afl->fsrv.trace_bits + afl->fsrv.map_size);

  if (afl->ijon_shared_access) {

    cleanup_dynamic_shared_access(afl->ijon_shared_access);

  }

  afl->ijon_shared_access = setup_dynamic_shared_access(
      afl->fsrv.trace_bits, afl->fsrv.map_size, afl->fsrv.real_map_size);

  save_ijon_state_for_fastresume(afl->fsrv.map_size, afl->fsrv.map_size,
                                 afl->fsrv.real_map_size, target_map_size);

  afl->ijon_cov_bytes = afl->fsrv.real_map_size > MAP_SIZE_IJON_MAP
                            ? afl->fsrv.real_map_size - MAP_SIZE_IJON_MAP
                            : 0;

  afl_ijon_retire_max = getenv("AFL_IJON_RETIRE_MAX") != NULL;

  if (getenv("AFL_IJON_REPLAY_INTERVAL")) {

    int interval = atoi(getenv("AFL_IJON_REPLAY_INTERVAL"));

    if (interval < 0) { interval = 0; }
    afl_ijon_replay_interval = interval;

  }

}

/* Display usage hints. */

static void usage(u8 *argv0, int more_help) {

  SAYF(
      "\n%s [ options ] -- /path/to/fuzzed_app [ ... ]\n\n"

      "Required parameters:\n"
      "  -i dir        - input directory with test cases (or '-' to resume, "
      "also see \n"
      "                  AFL_AUTORESUME)\n"
      "  -o dir        - output directory for fuzzer findings\n\n"

      "Execution control settings:\n"
      "  -P strategy   - set fix mutation strategy: explore (focus on new "
      "coverage),\n"
      "                  exploit (focus on triggering crashes). You can also "
      "set a\n"
      "                  number of seconds after without any finds it switches "
      "to\n"
      "                  exploit mode, and back on new coverage (default: %u)\n"
      "  -p schedule   - power schedules compute a seed's performance score:\n"
      "                  explore(default), fast, exploit, seek, rare, mmopt, "
      "coe, lin\n"
      "                  quad -- see docs/FAQ.md for more information\n"
      "  -f file       - location read by the fuzzed program (default: stdin "
      "or @@)\n"
      "  -t msec       - timeout for each run (auto-scaled, default %u ms). "
      "Add a '+'\n"
      "                  to auto-calculate the timeout and raise it towards "
      "msec\n"
      "                  as slower reachable code is found.\n"
      "  -m megs       - memory limit for child process (%u MB, 0 = no limit "
      "[default])\n"
#if defined(__linux__) && defined(__aarch64__)
      "  -A            - use binary-only instrumentation (ARM CoreSight mode)\n"
#endif
      "  -O            - use binary-only instrumentation (FRIDA mode)\n"
#if defined(__linux__)
      "  -Q            - use binary-only instrumentation (QEMU mode)\n"
      "  -U            - use unicorn-based instrumentation (Unicorn mode)\n"
      "  -W            - use qemu-based instrumentation with Wine (Wine mode)\n"
#endif
#if defined(__linux__)
      "  -X            - use VM fuzzing (NYX mode - standalone mode)\n"
      "  -Y            - use VM fuzzing (NYX mode - multiple instances mode)\n"
#endif
#if defined(__linux__)
      "  -K dir        - use python script to interact with GUI (GUI mode)\n"
#endif
      "  -J[letters]   - state fuzzing mode for stateful targets, -J without\n"
      "                  letters is the same as -Jdcbm:\n"
      "                  d=deep-input shelf, c=harness self-check,\n"
      "                  b=execution cost benchmark,\n"
#ifdef AFL_TARGET_WATCHDOG
      "                  m=hit-count high-water, w=hang watchdog\n"
#else
      "                  m=hit-count high-water\n"
#endif
      "\n"

      "Mutator settings:\n"
      "  -a type       - target input format, \"text\" or \"binary\" (default: "
      "generic)\n"
      "  -g minlength  - set min length of generated fuzz input (default: 1)\n"
      "  -G maxlength  - set max length of generated fuzz input (default: "
      "%lu)\n"
      "  -L            - enable MOpt adaptive mutation (default: standard "
      "havoc)\n"
      "  -u            - enable testcase splicing\n"
      "  -c program    - enable CmpLog by specifying a binary compiled for "
      "it.\n"
      "                  if using QEMU/FRIDA or the fuzzing target is "
      "compiled\n"
      "                  for CmpLog then use '-c 0'. To disable CMPLOG use '-c "
      "-'.\n"
      "  -r seconds    - enable value profiling after the given period of\n"
      "                  edge-coverage stagnation; once enabled, it stays\n"
      "                  active. Use -r0 for always-on VP, -r -1 to enable\n"
      "                  it when the queue starves\n"
      "  -l cmplog_opts - CmpLog configuration values (e.g. \"2ATR\"):\n"
      "                  1=small files, 2=larger files (default), 3=all "
      "files,\n"
      "                  A=arithmetic solving, T=transformational solving,\n"
      "                  X=extreme transform solving, R=random colorization "
      "bytes,\n"
      "                  M=tightness scheduling (favour barely-passed cmps),\n"
      "                  Z=size-derive mining (compile target with "
      "AFL_LLVM_BUG_ALLOCSIZE_DERIVE).\n\n"
      "Fuzzing behavior settings:\n"
      "  -Z             - sequential queue selection instead of weighted "
      "random\n"
      "  -N             - do not unlink the fuzzing input file (for devices "
      "etc.)\n"
      "  -n             - fuzz without instrumentation (non-instrumented "
      "mode)\n"
      "  -x dict_file   - fuzzer dictionary (see README.md, specify up to 4 "
      "times)\n"
      "  -w san_binary  - Specify the extra sanitizer instrumented binaries,\n"
      "                   can be specified multiple times.\n"
      "                   Read docs/SAND.md for details.\n\n"

      "Test settings:\n"
      "  -s seed       - use a fixed seed for the RNG\n"
      "  -V seconds    - fuzz for a specified time then terminate (fuzz time "
      "only!)\n"
      "  -E execs      - fuzz for an approx. no. of total executions then "
      "terminate\n"
      "                  Note: not precise and can have several more "
      "executions.\n\n"

      "Other stuff:\n"
      "  -M/-S id      - distributed mode (-M sets -Z and disables trimming)\n"
      "                  see docs/fuzzing_in_depth.md#c-using-multiple-cores\n"
      "                  for effective recommendations for parallel fuzzing.\n"
      "  -F path       - sync to a foreign fuzzer queue directory (requires "
      "-M, can\n"
      "                  be specified up to %u times)\n"
      "  -z            - skip the enhanced deterministic fuzzing\n"
      "                  (note that the old -d and -D flags are ignored.)\n"
      "  -T text       - text banner to show on the screen\n"
      "  -I command    - execute this command when a new crash is found, the "
      "crash\n"
      "                  file path is passed as argument\n"
      //"  -B bitmap.txt - mutate a specific test case, use the
      // out/default/fuzz_bitmap file\n"
      "  -C            - crash exploration mode (the peruvian rabbit thing)\n"
      "  -b cpu_id     - bind the fuzzing process to the specified CPU core "
      "(0-...)\n"
      "  -e ext        - file extension for the fuzz test input file (if "
      "needed)\n"
      "\n",
      argv0, STRATEGY_SWITCH_TIME, EXEC_TIMEOUT, MEM_LIMIT, MAX_FILE,
      FOREIGN_SYNCS_MAX);

  if (more_help > 1) {

#if defined USE_COLOR && !defined ALWAYS_COLORED
  #define DYN_COLOR \
    "AFL_NO_COLOR or AFL_NO_COLOUR: switch colored console output off\n"
#else
  #define DYN_COLOR
#endif

#ifdef AFL_PERSISTENT_RECORD
  #define PERSISTENT_MSG                                                 \
    "AFL_PERSISTENT_RECORD: record the last X inputs to every crash in " \
    "out/crashes\n"
#else
  #define PERSISTENT_MSG
#endif

    SAYF(
      "Environment variables used:\n"
      "LD_BIND_LAZY: do not set LD_BIND_NOW env var for target\n"
      "ASAN_OPTIONS: custom settings for ASAN\n"
      "              (must contain abort_on_error=1 and symbolize=0)\n"
      "MSAN_OPTIONS: custom settings for MSAN\n"
      "              (must contain exitcode="STRINGIFY(MSAN_ERROR)" and symbolize=0)\n"
      "AFL_ALLOW_CORES: allow creating core files of target crashes\n"
      "AFL_AUTORESUME: resume fuzzing if directory specified by -o already exists\n"
      "AFL_BENCH_JUST_ONE: run the target just once\n"
      "AFL_BENCH_UNTIL_CRASH: exit soon when the first crashing input has been found\n"
      "AFL_CMPLOG_ONLY_NEW: do not run cmplog on initial testcases (good for resumes!)\n"
      "AFL_CRASH_EXITCODE: optional child exit code to be interpreted as crash\n"
      "AFL_CRASH_TRACES: write output and core to the crash file information - slow!\n"
      "AFL_CUSTOM_MUTATOR_LIBRARY: lib with afl_custom_fuzz() to mutate inputs\n"
      "AFL_CUSTOM_MUTATOR_ONLY: avoid AFL++'s internal mutators\n"
      "AFL_DEBUG: extra debugging output for Python mode trimming\n"
      "AFL_DEBUG_CHILD: do not suppress stdout/stderr from target\n"
      "AFL_DISABLE_REDUNDANT: disable any queue item that is redundant\n"
      "AFL_DISABLE_TRIM: disable the trimming of test cases\n"
      "AFL_DUMB_FORKSRV: use fork server without feedback from target\n"
      "AFL_EXIT_WHEN_DONE: exit when all inputs are run and no new finds are found\n"
      "AFL_EXIT_ON_TIME: exit when no new coverage is found within the specified time\n"
      "AFL_EXIT_ON_NO_NEW_EDGES=N: stop after N seconds without a new coverage edge\n"
      "AFL_EXIT_ON_SEED_ISSUES: exit on any kind of seed issues\n"
      "AFL_EXPAND_HAVOC_NOW: immediately enable expand havoc mode (default: after 60\n"
      "                      minutes and a cycle without finds)\n"
      "AFL_FAST_CAL: limit the calibration stage to three cycles for speedup\n"
      "AFL_FORCE_UI: force showing the status screen (for virtual consoles)\n"
      "AFL_FORKSRV_INIT_TMOUT: time spent waiting for forkserver during startup (in ms)\n"
      "AFL_FRAMESHIFT_DISABLE: disable FRAMESHIFT algorithm\n"
      "AFL_HANG_TMOUT: override timeout value (in milliseconds)\n"
      "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES: don't warn about core dump handlers\n"
      "AFL_IGNORE_PROBLEMS: do not abort fuzzing if an incorrect setup is detected\n"
      "AFL_IGNORE_PROBLEMS_COVERAGE: if set in addition to AFL_IGNORE_PROBLEMS - also\n"
      "                              ignore those libs for coverage\n"
      "AFL_IGNORE_SEED_PROBLEMS: skip over crashes and timeouts in the seeds instead of\n"
      "                          exiting\n"
      "AFL_IGNORE_TIMEOUTS: do not process or save any timeouts\n"
      "AFL_IGNORE_UNKNOWN_ENVS: don't warn on unknown env vars\n"
      "AFL_IMPORT_FIRST: sync and import test cases from other fuzzer instances first\n"
      "AFL_INPUT_LEN_MIN/AFL_INPUT_LEN_MAX: like -g/-G set min/max fuzz length produced\n"
      "AFL_INPUT_PLACEHOLDER: custom placeholder string for input file arguments (default: @@)\n"
      "                      use this when @@ conflicts with your target program's arguments\n"
      "AFL_PIZZA_MODE: 1 - enforce pizza mode, -1 - disable for April 1st,\n"
      "                0 (default) - activate on April 1st\n"
      "AFL_KILL_SIGNAL: Signal ID delivered to child processes on timeout, etc.\n"
      "                 (default: SIGKILL)\n"
      "AFL_FORK_SERVER_KILL_SIGNAL: Kill signal for the fork server on termination\n"
      "                             (default: SIGTERM). If unset and AFL_KILL_SIGNAL is\n"
      "                             set, that value will be used.\n"
      "AFL_MAP_SIZE: the shared memory size for that target. must be >= the size\n"
      "              the target was compiled for\n"
      "AFL_MAX_DET_EXTRAS: if more entries are in the dictionary list than this value\n"
      "                    then they are randomly selected instead all of them being\n"
      "                    used. Defaults to 200.\n"
      "AFL_NO_AFFINITY: do not check for an unused cpu core to use for fuzzing\n"
      "AFL_TRY_AFFINITY: try to bind to an unused core, but don't fail if unsuccessful\n"
      "AFL_NO_ARITH: skip arithmetic mutations in deterministic stage\n"
      "AFL_NO_AUTODICT: do not load an offered auto dictionary compiled into a target\n"
      "AFL_NO_CPU_RED: avoid red color for showing very high cpu usage\n"
      "AFL_NO_FORKSRV: run target via execve instead of using the forkserver\n"
      "AFL_NO_SNAPSHOT: do not use the snapshot feature (if the snapshot lkm is loaded)\n"
      "AFL_NO_STARTUP_CALIBRATION: no initial seed calibration, start fuzzing at once\n"
      "AFL_NO_WARN_INSTABILITY: no warn about instability issues on startup calibration\n"
      "AFL_NO_UI: switch status screen off\n"
      "AFL_NYX_AUX_SIZE: size of the Nyx auxiliary buffer. Must be a multiple of 4096.\n"
      "                  Increase this value in case the crash reports are truncated.\n"
      "                  Default value is 4096.\n"
      "AFL_NYX_DISABLE_SNAPSHOT_MODE: disable snapshot mode (must be supported by the agent)\n"
      "AFL_NYX_LOG: output NYX hprintf messages to another file\n"
      "AFL_NYX_REUSE_SNAPSHOT: reuse an existing Nyx root snapshot\n"
      DYN_COLOR

      "AFL_OLD_CHILD_SYNC: use file descriptor persistent-mode synchronization\n"
      "                    instead of the default shared memory + futex path\n"
      "                    (Linux only)\n"
      "AFL_PATH: path to AFL support binaries\n"
      "AFL_PYTHON_MODULE: mutate and trim inputs with the specified Python module\n"
      "AFL_QUIET: suppress forkserver status messages\n"

      PERSISTENT_MSG

      "AFL_POST_PROCESS_KEEP_ORIGINAL: save the file as it was prior post-processing to\n"
      "                                the queue, but execute the post-processed one\n"
      "AFL_PRELOAD: LD_PRELOAD / DYLD_INSERT_LIBRARIES settings for target\n"
      "AFL_TARGET_ENV: pass extra environment variables to target\n"
      "AFL_SHUFFLE_QUEUE: reorder the input queue randomly on startup\n"
      "AFL_SKIP_BIN_CHECK: skip afl compatibility checks, also disables auto map size\n"
      "AFL_SKIP_CPUFREQ: do not warn about variable cpu clocking\n"
      //"AFL_SKIP_CRASHES: during initial dry run do not terminate for crashing inputs\n"
      "AFL_STARVED_MINIMIZE_QUEUE: minimize the queue when starving for long\n"
      "AFL_STATSD: enables StatsD metrics collection\n"
      "AFL_STATSD_HOST: change default statsd host (default 127.0.0.1)\n"
      "AFL_STATSD_PORT: change default statsd port (default: 8125)\n"
      "AFL_STATSD_TAGS_FLAVOR: set statsd tags format (default: disable tags)\n"
      "                        supported formats: dogstatsd, librato, signalfx, influxdb\n"
      "AFL_FORCE_FASTRESUME: force loading a fast resume file even if the target changed.\n"
      "AFL_NO_FASTRESUME: do not read or write a fast resume file\n"
      "AFL_NO_SYNC: disables all syncing\n"
      "AFL_SYNC_TIME: sync time between fuzzing instances (in minutes)\n"
      "AFL_FINAL_SYNC: sync a final time when exiting (will delay the exit!)\n"
      "AFL_NO_CRASH_README: do not create a README in the crashes directory\n"
      "AFL_TESTCACHE_SIZE: use a cache for testcases, improves performance (in MB)\n"
      "AFL_TMPDIR: directory to use for input file generation (ramdisk recommended)\n"
      "AFL_EARLY_FORKSERVER: force an early forkserver in an afl-clang-fast/\n"
      "                      afl-clang-lto/afl-gcc-fast target\n"
      "AFL_PERSISTENT: enforce persistent mode (if __AFL_LOOP is in a shared lib)\n"
      "AFL_DEFER_FORKSRV: enforced deferred forkserver (__AFL_INIT is in a shared lib)\n"
      "AFL_FUZZER_STATS_UPDATE_INTERVAL: interval to update fuzzer_stats file in\n"
      "                                  seconds (default: 60, minimum: 1)\n"
      "\n"
    );

  } else {

    SAYF(
        "To view also the supported environment variables of afl-fuzz please "
        "use \"-hh\".\n\n");

  }

#ifdef USE_PYTHON
  SAYF("Compiled with %s module support, see docs/custom_mutators.md\n",
       (char *)PYTHON_VERSION);
#else
  SAYF("Compiled without Python module support.\n");
#endif

#ifdef AFL_PERSISTENT_RECORD
  SAYF("Compiled with AFL_PERSISTENT_RECORD support.\n");
#else
  SAYF("Compiled without AFL_PERSISTENT_RECORD support.\n");
#endif

#ifdef USEMMAP
  SAYF("Compiled with shm_open support.\n");
#else
  SAYF("Compiled with shmat support.\n");
#endif

#ifdef ASAN_BUILD
  SAYF("Compiled with ASAN_BUILD.\n");
#endif

#ifdef FANCY_BOXES_NO_UTF
  SAYF("Compiled without UTF-8 support for line rendering in status screen.\n");
#endif

#ifdef PROFILING
  SAYF("Compiled with PROFILING.\n");
#endif

#ifdef INTROSPECTION
  SAYF("Compiled with INTROSPECTION.\n");
#endif

#ifdef _DEBUG
  SAYF("Compiled with _DEBUG.\n");
#endif

#ifdef _AFL_DOCUMENT_MUTATIONS
  SAYF("Compiled with _AFL_DOCUMENT_MUTATIONS.\n");
#endif

#ifdef _AFL_SPECIAL_PERFORMANCE
  SAYF(
      "Compiled with special performance options for this specific system, it "
      "might not work on other platforms!\n");
#endif

  SAYF("For additional help please consult %s/README.md :)\n\n", doc_path);

  exit(1);
#undef PHYTON_SUPPORT

}

#ifndef AFL_LIB

static int stricmp(char const *a, char const *b) {

  if (!a || !b) { FATAL("Null reference"); }

  for (;; ++a, ++b) {

    int d;
    d = tolower((int)*a) - tolower((int)*b);
    if (d != 0 || !*a) { return d; }

  }

}

static void fasan_check_afl_preload(char *afl_preload) {

  char   first_preload[PATH_MAX + 1] = {0};
  char  *separator = strchr(afl_preload, ':');
  size_t first_preload_len = PATH_MAX;
  char  *basename;
  char   clang_runtime_prefix[] = "libclang_rt.asan";

  if (separator != NULL && (separator - afl_preload) < PATH_MAX) {

    first_preload_len = separator - afl_preload;

  }

  strncpy(first_preload, afl_preload, first_preload_len);

  basename = strrchr(first_preload, '/');
  if (basename == NULL) {

    basename = first_preload;

  } else {

    basename = basename + 1;

  }

  if (strncmp(basename, clang_runtime_prefix,
              sizeof(clang_runtime_prefix) - 1) != 0) {

    FATAL("Address Sanitizer DSO must be the first DSO in AFL_PRELOAD");

  }

  if (access(first_preload, R_OK) != 0) {

    FATAL("Address Sanitizer DSO not found");

  }

  OKF("Found ASAN DSO: %s", first_preload);

}

/* Throttle syncs by `sync_time` and `sync_interval_cnt`. Pass NULL for
   sync_interval_cnt to only limit by sync_time. Main node sync time is half of
   secondary nodes, and a third of SYNC_INTERVAL
 */
void maybe_sync_fuzzers(afl_state_t *afl, u64 cur_time,
                        u32 *sync_interval_cnt) {

  u64 sync_time = afl->is_main_node ? afl->sync_time >> 1 : afl->sync_time;

  if (unlikely(cur_time > sync_time + afl->last_sync_time ||
               afl->sync_requested)) {

    u32 sync_interval = afl->is_main_node ? SYNC_INTERVAL / 3 : SYNC_INTERVAL;

    if (afl->sync_requested || NULL == sync_interval_cnt ||
        !((*sync_interval_cnt)++ % sync_interval)) {

      sync_fuzzers(afl);
      afl->sync_requested = 0;

    }

  }

}

afl_state_t *afl_init(void) {

  u8 debug = 0;

  afl_state_t *afl = calloc(1, sizeof(afl_state_t));
  if (!afl) { FATAL("Could not create afl state"); }

  afl->map_size = get_map_size();

  if (get_afl_env("AFL_DEBUG")) { debug = afl->debug = 1; }

  afl_state_init(afl, afl->map_size);

  afl->debug = debug;
  afl->default_output = 1;

  afl_fsrv_init(&afl->fsrv);
  if (debug) { afl->fsrv.debug = true; }

  afl->runs_in_current_cycle = (u32)-1;
  #ifndef HAVE_ZLIB
  afl->fr_fd = -1;
  #endif
  return afl;

}

void afl_parse_env(afl_state_t *afl, char **envp) {

  struct timespec ts;

  read_afl_environment(afl, envp);
  if (afl->shm.map_size) { afl->fsrv.map_size = afl->shm.map_size; }

  if (afl->afl_env.afl_forksrv_uid_set) {

    afl->fsrv.uid_set = 1;
    afl->fsrv.uid = afl->afl_env.afl_forksrv_uid;

  }

  if (afl->afl_env.afl_forksrv_gid_set) {

    afl->fsrv.gid_set = 1;
    afl->fsrv.gid = afl->afl_env.afl_forksrv_gid;
    afl->fsrv.nb_supl_gids = afl->afl_env.afl_forksrv_nb_supl_gids;
    afl->fsrv.supl_gids = afl->afl_env.afl_forksrv_supl_gids;

  }

  if (afl->fsrv.uid_set) {

    /* If the UID is modified, allow group to open files and dirs */
    afl->perm = DEFAULT_PERMISSION | 0060;
    afl->fsrv.perm = afl->perm;
    afl->dir_perm = DEFAULT_DIRS_PERMISSION | 0070;

    /* Ensure permissions will be really set*/
    umask(~(afl->perm | afl->dir_perm));

    /* If the GID is also modified, then change the group of files and dirs */
    if (afl->fsrv.gid_set) {

      afl->chown_needed = 1;
      afl->fsrv.chown_needed = 1;

    }

  } else {

    afl->perm = DEFAULT_PERMISSION;
    afl->fsrv.perm = afl->perm;
    afl->dir_perm = DEFAULT_DIRS_PERMISSION;

  }

  afl->exit_1 = !!afl->afl_env.afl_bench_just_one;

  SAYF(cCYA "afl-fuzz" VERSION cRST "\n");
  SAYF(cGRN
       "Licensed under AGPL-3.0-or-later. A (good cause donation) commercial "
       "license is\n"
       "available to companies that do not want to use the AGPL, see "
       "LICENSE.COMMERCIAL.\n" cRST);

  clock_gettime(CLOCK_REALTIME, &ts);
  rand_set_seed(afl, ts.tv_sec ^ ts.tv_nsec ^ getpid());

  afl->shmem_testcase_mode = 1;  // we always try to perform shmem fuzzing

}

/* Main entry point */

// handle --version / -h / --help before any setup, so they print cleanly
void afl_handle_version_help(int argc, char **argv) {

  doc_path = access(DOC_PATH, F_OK) != 0 ? (u8 *)"docs" : (u8 *)DOC_PATH;

  if (argc > 1 && strcmp(argv[1], "--version") == 0) {

    printf("afl-fuzz" VERSION "\n");
    exit(0);

  }

  if (argc > 1 &&
      (strcmp(argv[1], "--help") == 0 || strncmp(argv[1], "-h", 2) == 0)) {

    SAYF(cCYA "afl-fuzz" VERSION cRST "\n");

    if (argc == 2 &&
        (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {

      usage(argv[0], 1);

    } else {

      usage(argv[0], 2);

    }

    exit(0);

  }

}

void afl_parse_commandline(afl_state_t *afl, int argc, char **argv) {

  s32 opt /*, user_set_cache = 0*/;
  u32 show_help = 0;
  u8  mem_limit_given = 0;

  #if defined USE_COLOR && defined ALWAYS_COLORED
  if (getenv("AFL_NO_COLOR") || getenv("AFL_NO_COLOUR")) {

    WARNF(
        "Setting AFL_NO_COLOR has no effect (colors are configured on at "
        "compile time)");

  }

  #endif

  char **argv_dup = argv_cpy_dup(argc, argv);
  argv = argv_dup;
  afl->argv_cpy = argv_dup;
  afl->argc_cpy = argc;

  // still available: Hjkqv
  while ((opt = getopt(
              argc, argv,
              "+a:Ab:B:c:CdDe:E:f:F:g:G:hi:I:J::K:l:L::m:M:nNo:Op:P:Qr:s:S:t:T:"
              "uUV:w:WXx:YzZ")) > 0) {

    switch (opt) {

      case 'a':

        if (!stricmp(optarg, "text") || !stricmp(optarg, "ascii") ||
            !stricmp(optarg, "txt") || !stricmp(optarg, "asc")) {

          afl->input_mode = 1;

        } else if (!stricmp(optarg, "bin") || !stricmp(optarg, "binary")) {

          afl->input_mode = 2;

        } else if (!stricmp(optarg, "def") || !stricmp(optarg, "default")) {

          afl->input_mode = 0;

        } else {

          FATAL("-a input mode needs to be \"text\" or \"binary\".");

        }

        break;

      case 'P':
        if (!stricmp(optarg, "explore") || !stricmp(optarg, "exploration")) {

          afl->fuzz_mode = 0;
          afl->switch_fuzz_mode = 0;

        } else if (!stricmp(optarg, "exploit") ||

                   !stricmp(optarg, "exploitation")) {

          afl->fuzz_mode = 1;
          afl->switch_fuzz_mode = 0;

        } else {

          if ((afl->switch_fuzz_mode = (u32)atoi(optarg)) > INT_MAX) {

            FATAL(
                "Parameter for option -P must be \"explore\", \"exploit\" or a "
                "number!");

          } else {

            afl->switch_fuzz_mode *= 1000;

          }

        }

        break;

      case 'g':
        afl->min_length = atoi(optarg);

        if (afl->min_length < 1) { afl->min_length = 1; }
        if (afl->min_length >= MAX_FILE) {

          FATAL("Option -g must be below %lu", (long unsigned int)MAX_FILE);

        }

        break;

      case 'G':
        afl->max_length = atoi(optarg);
        if (afl->max_length < 4) { afl->max_length = 4; }
        if (afl->max_length > MAX_FILE) {

          FATAL(
              "Option -G max value is %lu, change by editing config.h and "
              "recompiling afl-fuzz.",
              (long unsigned int)MAX_FILE);

        }

        break;

      case 'J': {                                     /* state fuzzing mode */

        if (afl->state_mode) { FATAL("Multiple -J options not supported"); }

        if (!optarg || !*optarg) {

          afl->state_mode = STATE_MODE_DEFAULT;

        } else {

          char *c = optarg;
          while (*c) {

            switch (*c) {

              case 'd':
              case 'D':
                afl->state_mode |= STATE_MODE_DEEP;
                break;
              case 'c':
              case 'C':
                afl->state_mode |= STATE_MODE_CONTRACT;
                break;
              case 'b':
              case 'B':
                afl->state_mode |= STATE_MODE_BENCH;
                break;
              case 'm':
              case 'M':
                afl->state_mode |= STATE_MODE_HIWATER;
                break;
              case 'w':
              case 'W':
  #ifdef AFL_TARGET_WATCHDOG
                afl->state_mode |= STATE_MODE_WATCHDOG;
  #else
                WARNF(
                    "-J%c ignored, AFL_TARGET_WATCHDOG is not compiled in "
                    "(see include/config.h)",
                    *c);
  #endif
                break;
              default:
                FATAL("Unknown option value '%c' in -J %s", *c, optarg);

            }

            ++c;

          }

        }

        break;

      }

      case 'Z':
        afl->old_seed_selection = 1;
        break;

      case 'u':
        afl->use_splicing = 1;
        break;

      case 'I':
        afl->infoexec = optarg;
        break;

      case 'b': {                                          /* bind CPU core */

        if (afl->cpu_to_bind != -1) FATAL("Multiple -b options not supported");

        if (sscanf(optarg, "%d", &afl->cpu_to_bind) != 1) {

          FATAL("Bad syntax used for -b");

        }

        break;

      }

      case 'c': {

        if (strcmp(optarg, "-") == 0) {

          if (afl->shm.cmplog_mode) {

            ACTF("Disabling cmplog again because of '-c -'.");
            afl->shm.cmplog_mode = 0;
            afl->cmplog_binary = NULL;

          }

        } else {

          afl->shm.cmplog_mode = 1;
          afl->cmplog_binary = ck_strdup(optarg);

        }

        break;

      }

      case 'r': {

        if (afl->value_profile_mode) {

          FATAL("Multiple -r options not supported");

        }

        if (strcmp(optarg, "-1") == 0) {

          afl->value_profile_mode = 3;
          afl->value_profile_active = 0;

        } else {

          char         *endptr = NULL;
          unsigned long stag_val;
          errno = 0;
          stag_val = strtoul(optarg, &endptr, 10);
          if (errno == ERANGE || endptr == optarg || *endptr != '\0' ||
              stag_val > UINT_MAX) {

            FATAL(
                "Invalid -r value '%s'; expected 0 for always-on value "
                "profiling, -1 to enable it when starved, or a positive "
                "number of stagnation seconds.",
                optarg);

          }

          if (stag_val) {

            afl->value_profile_mode = 2;
            afl->value_profile_active = 0;
            afl->value_profile_stagnation_secs = (u32)stag_val;

          } else {

            afl->value_profile_mode = 1;
            afl->value_profile_active = 1;

          }

        }

        break;

      }

      case 'w': {

        if (afl->san_binary_length == MAX_EXTRA_SAN_BINARY) {

          FATAL("Only %d extra sanitizer instrumented binaries are supported.",
                MAX_EXTRA_SAN_BINARY);

        }

        afl->shm.sanfuzz_mode = 1;
        afl->san_binary[afl->san_binary_length++] = optarg;
        break;

      }

      case 's': {

        if (optarg == NULL) { FATAL("No valid seed provided. Got NULL."); }
        rand_set_seed(afl, strtoul(optarg, 0L, 10));
        afl->fixed_seed = 1;
        break;

      }

      case 'p':                                           /* Power schedule */

        if (!stricmp(optarg, "fast")) {

          afl->schedule = FAST;

        } else if (!stricmp(optarg, "coe")) {

          afl->schedule = COE;

        } else if (!stricmp(optarg, "exploit")) {

          afl->schedule = EXPLOIT;

        } else if (!stricmp(optarg, "lin")) {

          afl->schedule = LIN;

        } else if (!stricmp(optarg, "quad")) {

          afl->schedule = QUAD;

        } else if (!stricmp(optarg, "mopt") || !stricmp(optarg, "mmopt")) {

          afl->schedule = MMOPT;

        } else if (!stricmp(optarg, "rare")) {

          afl->schedule = RARE;

        } else if (!stricmp(optarg, "explore") || !stricmp(optarg, "afl") ||

                   !stricmp(optarg, "default") ||

                   !stricmp(optarg, "normal")) {

          afl->schedule = EXPLORE;

        } else if (!stricmp(optarg, "seek")) {

          afl->schedule = SEEK;

        } else {

          FATAL("Unknown -p power schedule");

        }

        // have_p = 1;

        break;

      case 'e':

        if (afl->file_extension) { FATAL("Multiple -e options not supported"); }

        afl->file_extension = optarg;

        break;

      case 'i':                                                /* input dir */

        if (afl->in_dir) { FATAL("Multiple -i options not supported"); }
        if (optarg == NULL) { FATAL("Invalid -i option (got NULL)."); }
        afl->in_dir = optarg;

        if (!strcmp(afl->in_dir, "-")) { afl->in_place_resume = 1; }

        break;

      case 'o':                                               /* output dir */

        if (afl->out_dir) { FATAL("Multiple -o options not supported"); }
        afl->out_dir = optarg;
        break;

      case 'M': {                                           /* main sync ID */

        u8 *c;

        if (afl->non_instrumented_mode) {

          FATAL("-M is not supported in non-instrumented mode");

        }

        if (afl->fsrv.cs_mode) {

          FATAL("-M is not supported in ARM CoreSight mode");

        }

        if (afl->sync_id) { FATAL("Multiple -S or -M options not supported"); }

        /* sanity check for argument: should not begin with '-' (possible
         * option) */
        if (optarg && *optarg == '-') {

          FATAL(
              "argument for -M started with a dash '-', which is used for "
              "options");

        }

        if (strlen(optarg) > SYNC_ID_MAX_LEN) {

          FATAL("maximum -S/-M name length exceeded");

        }

        afl->sync_id = ck_strdup(optarg);
        afl->old_seed_selection = 1;  // force old queue walking seed selection
        afl->disable_trim = 1;        // disable trimming

        if ((c = strchr(afl->sync_id, ':'))) {

          *c = 0;

          if (sscanf(c + 1, "%u/%u", &afl->main_node_id, &afl->main_node_max) !=
                  2 ||
              !afl->main_node_id || !afl->main_node_max ||
              afl->main_node_id > afl->main_node_max ||
              afl->main_node_max > 1000000) {

            FATAL("Bogus main node ID passed to -M");

          }

        }

        afl->is_main_node = 1;

      }

      break;

      case 'S':                                        /* secondary sync id */

        if (afl->non_instrumented_mode) {

          FATAL("-S is not supported in non-instrumented mode");

        }

        if (afl->fsrv.cs_mode) {

          FATAL("-S is not supported in ARM CoreSight mode");

        }

        if (afl->sync_id) { FATAL("Multiple -S or -M options not supported"); }

        /* sanity check for argument: should not begin with '-' (possible
         * option) */
        if (optarg && *optarg == '-') {

          FATAL(
              "argument for -M started with a dash '-', which is used for "
              "options");

        }

        if (strlen(optarg) > SYNC_ID_MAX_LEN) {

          FATAL("maximal -S/-M name is %u characters",
                (unsigned)SYNC_ID_MAX_LEN);

        }

        afl->sync_id = ck_strdup(optarg);
        afl->is_secondary_node = 1;
        break;

      case 'F':                                         /* foreign sync dir */

        if (!optarg) { FATAL("Missing path for -F"); }
        if (!afl->is_main_node) {

          FATAL(
              "Option -F can only be specified after the -M option for the "
              "main fuzzer of a fuzzing campaign");

        }

        if (afl->foreign_sync_cnt >= FOREIGN_SYNCS_MAX) {

          FATAL("Maximum %u entried of -F option can be specified",
                FOREIGN_SYNCS_MAX);

        }

        afl->foreign_syncs[afl->foreign_sync_cnt].dir = optarg;
        while (afl->foreign_syncs[afl->foreign_sync_cnt]
                   .dir[strlen(afl->foreign_syncs[afl->foreign_sync_cnt].dir) -
                        1] == '/') {

          afl->foreign_syncs[afl->foreign_sync_cnt]
              .dir[strlen(afl->foreign_syncs[afl->foreign_sync_cnt].dir) - 1] =
              0;

        }

        afl->foreign_sync_cnt++;
        break;

      case 'f':                                              /* target file */

        if (afl->fsrv.out_file) { FATAL("Multiple -f options not supported"); }

        afl->fsrv.out_file = ck_strdup(optarg);
        afl->fsrv.use_stdin = 0;
        afl->default_output = 0;
        break;

      case 'x':                                               /* dictionary */

        if (afl->extras_dir_cnt >= 4) {

          FATAL("More than four -x options are not supported");

        }

        afl->extras_dir[afl->extras_dir_cnt++] = optarg;
        break;

      case 't': {                                                /* timeout */

        u8 suffix = 0;

        if (afl->timeout_given) { FATAL("Multiple -t options not supported"); }

        if (!optarg ||
            sscanf(optarg, "%u%c", &afl->fsrv.exec_tmout, &suffix) < 1 ||
            optarg[0] == '-') {

          FATAL("Bad syntax used for -t");

        }

        if (afl->fsrv.exec_tmout < 5) { FATAL("Dangerously low value of -t"); }

        if (suffix == '+') {

          afl->exec_tmout_ceil = afl->fsrv.exec_tmout;
          afl->timeout_given = 2;

        } else {

          afl->timeout_given = 1;

        }

        break;

      }

      case 'm': {                                              /* mem limit */

        u8 suffix = 'M';

        if (mem_limit_given) {

          WARNF("Overriding previous -m option.");

        } else {

          mem_limit_given = 1;

        }

        if (!optarg) { FATAL("Wrong usage of -m"); }

        if (!strcmp(optarg, "none")) {

          afl->fsrv.mem_limit = 0;
          break;

        }

        if (sscanf(optarg, "%llu%c", &afl->fsrv.mem_limit, &suffix) < 1 ||
            optarg[0] == '-') {

          FATAL("Bad syntax used for -m");

        }

        switch (suffix) {

          case 'T':
            afl->fsrv.mem_limit *= 1024 * 1024;
            break;
          case 'G':
            afl->fsrv.mem_limit *= 1024;
            break;
          case 'k':
            afl->fsrv.mem_limit /= 1024;
            break;
          case 'M':
            break;

          default:
            FATAL("Unsupported suffix or bad syntax for -m");

        }

        if (afl->fsrv.mem_limit && afl->fsrv.mem_limit < 5) {

          FATAL("Dangerously low value of -m");

        }

        if (sizeof(rlim_t) == 4 && afl->fsrv.mem_limit > 2000) {

          FATAL("Value of -m out of range on 32-bit systems");

        }

      }

      break;

      case 'd':
      case 'D':                                        /* old deterministic */

        WARNF(
            "Parameters -d and -D are deprecated, a new enhanced deterministic "
            "fuzzing is active by default, to disable it use -z");
        break;

      case 'z':                                         /* no deterministic */

        afl->skip_deterministic = 1;
        break;

      case 'B':                                              /* load bitmap */

        /* This is a secret undocumented option! It is useful if you find
           an interesting test case during a normal fuzzing process, and want
           to mutate it without rediscovering any of the test cases already
           found during an earlier run.

           To use this mode, you need to point -B to the fuzz_bitmap produced
           by an earlier run for the exact same binary... and that's it.

           I only used this once or twice to get variants of a particular
           file, so I'm not making this an official setting. */

        if (afl->in_bitmap) { FATAL("Multiple -B options not supported"); }

        afl->in_bitmap = optarg;
        break;

      case 'C':                                               /* crash mode */

        if (afl->crash_mode) { FATAL("Multiple -C options not supported"); }
        afl->crash_mode = FSRV_RUN_CRASH;
        break;

      case 'n':                                                /* dumb mode */

        if (afl->is_main_node || afl->is_secondary_node) {

          FATAL("Non instrumented mode is not supported with -M / -S");

        }

        if (afl->non_instrumented_mode) {

          FATAL("Multiple -n options not supported");

        }

        if (afl->afl_env.afl_dumb_forksrv) {

          afl->non_instrumented_mode = 2;

        } else {

          afl->non_instrumented_mode = 1;

        }

        break;

      case 'T':                                                   /* banner */

        if (afl->use_banner) { FATAL("Multiple -T options not supported"); }
        afl->use_banner = optarg;
        break;

  #ifdef __linux__
      case 'X':                                                 /* NYX mode */

        if (afl->fsrv.nyx_mode) { FATAL("Multiple -X options not supported"); }

        afl->fsrv.nyx_parent = true;
        afl->fsrv.nyx_standalone = true;
        afl->fsrv.nyx_mode = 1;
        afl->fsrv.nyx_id = 0;

        break;

      case 'Y':                                     /* NYX distributed mode */
        if (afl->fsrv.nyx_mode) { FATAL("Multiple -Y options not supported"); }

        afl->fsrv.nyx_mode = 1;

        break;
  #else
      case 'X':
      case 'Y':
        FATAL("Nyx mode is only available on linux...");
        break;
  #endif
      case 'A':                                           /* CoreSight mode */

  #if !defined(__aarch64__) || !defined(__linux__)
        FATAL("-A option is not supported on this platform");
  #endif

        if (afl->is_main_node || afl->is_secondary_node) {

          FATAL("ARM CoreSight mode is not supported with -M / -S");

        }

        if (afl->fsrv.cs_mode) { FATAL("Multiple -A options not supported"); }

        afl->fsrv.cs_mode = 1;

        break;

      case 'O':                                               /* FRIDA mode */

        if (afl->fsrv.frida_mode) {

          FATAL("Multiple -O options not supported");

        }

        afl->fsrv.frida_mode = 1;
        if (get_afl_env("AFL_USE_FASAN")) { afl->fsrv.frida_asan = 1; }

        break;

      case 'Q':                                                /* QEMU mode */

        if (afl->fsrv.qemu_mode) { FATAL("Multiple -Q options not supported"); }

        afl->fsrv.qemu_mode = 1;

        if (!mem_limit_given) { afl->fsrv.mem_limit = MEM_LIMIT_QEMU; }

        break;

      case 'N':                                             /* Unicorn mode */

        if (afl->no_unlink) { FATAL("Multiple -N options not supported"); }
        afl->fsrv.no_unlink = (afl->no_unlink = true);

        break;

      case 'U':                                             /* Unicorn mode */

        if (afl->unicorn_mode) { FATAL("Multiple -U options not supported"); }
        afl->unicorn_mode = 1;
        afl->fsrv.unicorn_mode = 1;

        if (!mem_limit_given) { afl->fsrv.mem_limit = MEM_LIMIT_UNICORN; }

        break;

      case 'W':                                           /* Wine+QEMU mode */

        if (afl->use_wine) { FATAL("Multiple -W options not supported"); }
        afl->fsrv.qemu_mode = 1;
        afl->use_wine = 1;

        if (!mem_limit_given) { afl->fsrv.mem_limit = 0; }

        break;

      case 'V': {

        afl->most_time_key = 1;
        if (!optarg || sscanf(optarg, "%llu", &afl->most_time) < 1 ||
            optarg[0] == '-') {

          FATAL("Bad syntax used for -V");

        }

      } break;

      case 'E': {

        afl->most_execs_key = 1;
        if (!optarg || sscanf(optarg, "%llu", &afl->most_execs) < 1 ||
            optarg[0] == '-') {

          FATAL("Bad syntax used for -E");

        }

      } break;

      case 'l': {

        if (!optarg) { FATAL("missing parameter for 'l'"); }
        char *c = optarg;
        while (*c) {

          switch (*c) {

            case '0':
            case '1':
              afl->cmplog_lvl = 1;
              break;
            case '2':
              afl->cmplog_lvl = 2;
              break;
            case '3':
              afl->cmplog_lvl = 3;

              if (!afl->disable_trim) {

                ACTF("Deactivating trimming due CMPLOG level 3");
                afl->disable_trim = 1;

              }

              break;
            case 'a':
            case 'A':
              afl->cmplog_enable_arith = 1;
              break;
            case 's':
            case 'S':
              afl->cmplog_enable_scale = 1;
              break;
            case 't':
            case 'T':
              afl->cmplog_enable_transform = 1;
              break;
            case 'x':
            case 'X':
              afl->cmplog_enable_xtreme_transform = 1;
              break;
            case 'r':
            case 'R':
              afl->cmplog_random_colorization = 1;
              break;
            case 'm':
            case 'M':
              afl->cmplog_tightness = 1;
              break;
            case 'z':
            case 'Z':
              afl->cmplog_size_derive = 1;
              break;
            default:
              FATAL("Unknown option value '%c' in -l %s", *c, optarg);

          }

          ++c;

        }

        if (afl->cmplog_lvl == CMPLOG_LVL_MAX) {

          afl->cmplog_max_filesize = MAX_FILE;

        }

      } break;

      case 'L': {                                           /* MOpt mutator */

        afl->mopt_adaptive.enabled = 1;

        /* Accept the legacy "-L <n>" form: an attached value is ignored, and a
           following all-numeric token (the old, now-meaningless parameter) is
           consumed so it is not mistaken for the target. */
        if (!optarg && optind < argc && argv[optind][0]) {

          u8 numeric = 1;
          for (u8 *p = (u8 *)argv[optind]; *p; ++p)
            if (*p < '0' || *p > '9') {

              numeric = 0;
              break;

            }

          if (numeric) {

            ++optind;
            WARNF(
                "MOpt parameter does not use an optional parameter anymore. In "
                "a future this can be a fatal fail.");

          }

        }

      } break;

      case 'h':
        show_help++;
        break;  // not needed

  #ifdef __linux__
      case 'K':                                                 /* GUI mode */
        if (afl->fsrv.gui_mode) { FATAL("Multiple -K options not supported"); }
        if (!optarg || optarg[0] == '-') {

          FATAL(
              "No directory provided for GUI interaction script. "
              "Use custom_mutators/guifuzz/guifuzz_clicks.py");

        } else {

          afl->fsrv.gui_python_dir = ck_strdup(optarg);
          afl->fsrv.gui_mode = 1;

        }

        break;

  #else
      case 'K':
        FATAL("GUI mode is only available on linux...");
        break;

  #endif

      default:
        if (!show_help) { show_help = 1; }

    }

  }

  if (afl->sync_id && strcmp(afl->sync_id, "addseeds") == 0) {

    FATAL("-M/-S name 'addseeds' is a reserved name, choose something else");

  }

  if (afl->is_main_node == 1 && afl->schedule != FAST &&
      afl->schedule != EXPLORE) {

    WARNF(
        "When using -M, it is recommended to use only fast or explore -p power "
        "schedules");

  }

  afl->saved_schedule = afl->schedule;
  afl->saved_input_mode = afl->input_mode;
  afl->saved_use_splicing = afl->use_splicing;
  afl->saved_cmplog_enable_arith = afl->cmplog_enable_arith;

  if (optind == argc || !afl->in_dir || !afl->out_dir || show_help) {

    usage(argv[0], show_help);

  }

  if (unlikely(afl->afl_env.afl_persistent_record)) {

  #ifdef AFL_PERSISTENT_RECORD

    afl->fsrv.persistent_record = atoi(afl->afl_env.afl_persistent_record);

    if (afl->fsrv.persistent_record < 2) {

      FATAL(
          "AFL_PERSISTENT_RECORD value must be be at least 2, recommended is "
          "100 or 1000.");

    }

  #else

    FATAL(
        "afl-fuzz was not compiled with AFL_PERSISTENT_RECORD enabled in "
        "config.h!");

  #endif

  }

  if (afl->fsrv.mem_limit && afl->shm.cmplog_mode) afl->fsrv.mem_limit += 260;

  OKF("AFL++ is maintained by Marc \"van Hauser\" Heuse, Dominik Maier, Andrea "
      "Fioraldi and Heiko \"hexcoder\" Eißfeldt");
  OKF("AFL++ is open source, get it at "
      "https://github.com/AFLplusplus/AFLplusplus");
  OKF("NOTE: AFL++ >= v3 has changed defaults and behaviours - see README.md");

  #ifdef __linux__
  if (afl->fsrv.nyx_mode) {

    OKF("AFL++ Nyx mode is enabled (developed and maintained by Sergej "
        "Schumilo)");
    OKF("Nyx is open source, get it at https://github.com/Nyx-Fuzz");

  }

  #endif

  if (afl->fixed_seed) {

    OKF("Running with fixed seed: %u", (u32)afl->init_seed);

  }

  #if defined(__SANITIZE_ADDRESS__)
  if (afl->fsrv.mem_limit) {

    WARNF("in the ASAN build we disable all memory limits");
    afl->fsrv.mem_limit = 0;

  }

  #endif

  configure_afl_kill_signals(
      &afl->fsrv, afl->afl_env.afl_child_kill_signal,
      afl->afl_env.afl_fsrv_kill_signal,
      (afl->fsrv.qemu_mode || afl->unicorn_mode || afl->fsrv.use_fauxsrv
  #ifdef __linux__
       || afl->fsrv.nyx_mode
  #endif
       )
          ? SIGKILL
          : SIGTERM);

}

void afl_check_environment(afl_state_t *afl) {

  char *afl_preload;

  check_asan_opts(afl);

  if (get_afl_env("AFL_NO_FORKSRV")) { afl->no_forkserver = 1; }

  afl->power_name = power_names[afl->schedule];

  if (!afl->non_instrumented_mode && !afl->sync_id) {

    afl->auto_sync = 1;
    afl->sync_id = ck_strdup("default");
    afl->is_secondary_node = 1;
    OKF("No -M/-S set, autoconfiguring for \"-S %s\"", afl->sync_id);

  }

  #ifdef __linux__
  if (afl->fsrv.nyx_mode) {

    if (afl->non_instrumented_mode) {

      FATAL("-n is not supported in Nyx mode");

    }

    if (afl->fsrv.nyx_standalone && strcmp(afl->sync_id, "default") != 0) {

      FATAL(
          "distributed fuzzing is not supported in this Nyx mode (use -Y "
          "instead)");

    }

    if (!afl->fsrv.nyx_standalone) {

      if (afl->is_main_node) {

        if (strcmp("0", afl->sync_id) != 0) {

          FATAL(
              "for Nyx -Y mode, the Main (-M) parameter has to be set to 0 (-M "
              "0)");

        }

        afl->fsrv.nyx_parent = true;
        afl->fsrv.nyx_id = 0;

      }

      if (afl->is_secondary_node) {

        long nyx_id = strtol(afl->sync_id, NULL, 10);

        if (nyx_id == 0 || nyx_id == LONG_MAX) {

          FATAL(
              "for Nyx -Y mode, the Secondary (-S) parameter has to be a "
              "numeric value and >= 1 (e.g. -S 1)");

        }

        afl->fsrv.nyx_id = nyx_id;

      }

    }

  }

  #endif

  if (afl->sync_id) { fix_up_sync(afl); }

  if (!strcmp(afl->in_dir, afl->out_dir)) {

    FATAL("Input and output directories can't be the same");

  }

  if (afl->non_instrumented_mode) {

    if (afl->crash_mode) { FATAL("-C and -n are mutually exclusive"); }
    if (afl->fsrv.frida_mode) { FATAL("-O and -n are mutually exclusive"); }
    if (afl->fsrv.qemu_mode) { FATAL("-Q and -n are mutually exclusive"); }
    if (afl->fsrv.cs_mode) { FATAL("-A and -n are mutually exclusive"); }
    if (afl->unicorn_mode) { FATAL("-U and -n are mutually exclusive"); }

  }

  if (afl->value_profile_mode) {

    if (afl->no_forkserver) {

      FATAL(
          "Value profiling (-r) requires the target forkserver and cannot be "
          "combined with AFL_NO_FORKSRV");

    }

    if (afl->non_instrumented_mode) {

      FATAL(
          "Value profiling (-r) is not supported in non-instrumented mode "
          "(-n)");

    }

    if (afl->fsrv.qemu_mode || afl->fsrv.frida_mode || afl->unicorn_mode ||
        afl->fsrv.cs_mode
  #ifdef __linux__
        || afl->fsrv.nyx_mode
  #endif
    ) {

      FATAL(
          "Value profiling (-r) currently requires an LLVM-instrumented main "
          "target and cannot be combined with binary-only execution modes.");

    }

    if (afl->cmplog_binary && !strcmp("0", (char *)afl->cmplog_binary)) {

      WARNF(
          "-c 0 reuses the main target as the CmpLog binary, but a target "
          "built with AFL_LLVM_VALUE_PROFILE=1 has no CmpLog instrumentation. "
          "CmpLog will collect nothing. Build a separate CmpLog binary and "
          "pass it with -c <binary>.");

    }

  }

  setenv("__AFL_OUT_DIR", afl->out_dir, 1);

  if (get_afl_env("AFL_DISABLE_TRIM") || get_afl_env("AFL_NO_TRIM")) {

    afl->disable_trim = 1;

  }

  if (getenv("AFL_NO_UI") && getenv("AFL_FORCE_UI")) {

    FATAL("AFL_NO_UI and AFL_FORCE_UI are mutually exclusive");

  }

  if (unlikely(afl->afl_env.afl_statsd)) { statsd_setup_format(afl); }

  if (!afl->use_banner) { afl->use_banner = afl->argv_cpy[optind]; }

  if (afl->shm.cmplog_mode && strcmp("0", afl->cmplog_binary) == 0) {

    ck_free(afl->cmplog_binary);
    afl->cmplog_binary = ck_strdup(afl->argv_cpy[optind]);

  }

  /* -l -M / -l -Z are CmpLog-only features; without a CmpLog binary they
     would silently no-op.  Mirror the existing -l Z FATAL check. */
  if (afl->cmplog_tightness && !afl->shm.cmplog_mode) {

    FATAL(
        "-l with 'm' selector (predicate-tightness scheduling) requires "
        "CmpLog enabled. Pass -c <cmplog-target> as well.");

  }

  if (afl->cmplog_size_derive && !afl->shm.cmplog_mode) {

    FATAL(
        "-l with 'z' selector (size-derive logging) requires CmpLog enabled. "
        "Pass -c <cmplog-target> as well.");

  }

  if (strchr(afl->argv_cpy[optind], '/') == NULL && !afl->unicorn_mode) {

    WARNF(cLRD
          "Target binary called without a prefixed path, make sure you are "
          "fuzzing the right binary: " cRST "%s",
          afl->argv_cpy[optind]);

  }

  ACTF("Getting to work...");

  switch (afl->schedule) {

    case FAST:
      OKF("Using exponential power schedule (FAST)");
      break;
    case COE:
      OKF("Using cut-off exponential power schedule (COE)");
      break;
    case EXPLOIT:
      OKF("Using exploitation-based constant power schedule (EXPLOIT)");
      break;
    case LIN:
      OKF("Using linear power schedule (LIN)");
      break;
    case QUAD:
      OKF("Using quadratic power schedule (QUAD)");
      break;
    case MMOPT:
      OKF("Using modified MOpt power schedule (MMOPT)");
      break;
    case RARE:
      OKF("Using rare edge focus power schedule (RARE)");
      break;
    case SEEK:
      OKF("Using seek power schedule (SEEK)");
      break;
    case EXPLORE:
      OKF("Using exploration-based constant power schedule (EXPLORE)");
      break;
    default:
      FATAL("Unknown power schedule");
      break;

  }

  if (afl->shm.cmplog_mode) { OKF("CmpLog level: %u", afl->cmplog_lvl); }

  if (afl->afl_env.afl_time_accounting) { afl->time_accounting = 1; }

  if (afl->value_profile_mode) {

    afl->shm.vp_mode = 1;

    afl->value_profile_replay_idx = 0;

    size_t vp_frontier_slots = (size_t)VP_MAP_W * VP_SLOTS;
    afl->vp_frontier =
        ck_alloc(vp_frontier_slots * sizeof(vp_frontier_entry_t));

    for (size_t i = 0; i < vp_frontier_slots; ++i) {

      afl->vp_frontier[i].dist = VP_DIST_UNSOLVED;

    }

    vp_focus_init(afl);

    OKF("Value profiling: mode %u%s, slots %u, source=%s",
        afl->value_profile_mode,
        afl->value_profile_mode == 1
            ? " (always on)"
            : (afl->value_profile_mode == 3 ? " (starved)" : " (stagnation)"),
        VP_SLOTS, "runtime-shm");

  }

  /* Dynamically allocate memory for AFLFast schedules */
  if (afl->schedule >= FAST && afl->schedule <= RARE) {

    afl->n_fuzz = ck_alloc(N_FUZZ_SIZE * sizeof(u32));

  }

  if (get_afl_env("AFL_NO_CPU_RED")) { afl->no_cpu_meter_red = 1; }
  if (get_afl_env("AFL_NO_ARITH")) { afl->no_arith = 1; }
  if (get_afl_env("AFL_SHUFFLE_QUEUE")) { afl->shuffle_queue = 1; }
  if (get_afl_env("AFL_EXPAND_HAVOC_NOW")) { afl->expand_havoc = 1; }

  if (afl->afl_env.afl_autoresume) { afl->autoresume = 1; }

  if (afl->afl_env.afl_hang_tmout) {

    s32 hang_tmout = atoi(afl->afl_env.afl_hang_tmout);
    if (hang_tmout < 1) { FATAL("Invalid value for AFL_HANG_TMOUT"); }
    afl->hang_tmout = (u32)hang_tmout;

  }

  if (afl->afl_env.afl_exit_on_time) {

    u64 exit_on_time = atoi(afl->afl_env.afl_exit_on_time);
    afl->exit_on_time = (u64)exit_on_time * 1000;

  }

  const char *edge_idle = get_afl_env("AFL_EXIT_ON_NO_NEW_EDGES");
  if (edge_idle) {

    char *end;
    errno = 0;
    u64 seconds = strtoull(edge_idle, &end, 10);
    if (*edge_idle < '0' || *edge_idle > '9' || *end || errno == ERANGE ||
        seconds > UINT64_MAX / 1000) {

      FATAL(
          "Invalid AFL_EXIT_ON_NO_NEW_EDGES value '%s': expected a "
          "non-negative whole number of seconds",
          edge_idle);

    }

    if (seconds && afl->non_instrumented_mode) {

      FATAL("AFL_EXIT_ON_NO_NEW_EDGES requires coverage instrumentation");

    }

    afl->edge_idle_timeout_ms = seconds * 1000;

  }

  if (afl->afl_env.afl_max_det_extras) {

    s32 max_det_extras = atoi(afl->afl_env.afl_max_det_extras);
    if (max_det_extras < 1) { FATAL("Invalid value for AFL_MAX_DET_EXTRAS"); }
    afl->max_det_extras = (u32)max_det_extras;

  } else {

    afl->max_det_extras = MAX_DET_EXTRAS;

  }

  if (afl->afl_env.afl_testcache_size) {

    afl->q_testcase_max_cache_size =
        (u64)atoi(afl->afl_env.afl_testcache_size) * 1048576;

  }

  if (afl->afl_env.afl_testcache_entries) {

    ACTF("AFL_TESTCACHE_ENTRIES is obsolete and ignored");

  }

  if (!afl->q_testcase_max_cache_size) {

    ACTF(
        "No testcache was configured. it is recommended to use a testcache, it "
        "improves performance: set AFL_TESTCACHE_SIZE=(value in MB)");

  } else if (afl->q_testcase_max_cache_size < 2 * MAX_FILE) {

    FATAL("AFL_TESTCACHE_SIZE must be set to %ld or more, or 0 to disable",
          (2 * MAX_FILE) % 1048576 == 0 ? (2 * MAX_FILE) / 1048576
                                        : 1 + ((2 * MAX_FILE) / 1048576));

  } else {

    OKF("Enabled testcache with %llu MB",
        afl->q_testcase_max_cache_size / 1048576);

  }

  if (afl->afl_env.afl_forksrv_init_tmout) {

    afl->fsrv.init_tmout = atoi(afl->afl_env.afl_forksrv_init_tmout);
    if (!afl->fsrv.init_tmout) {

      FATAL("Invalid value of AFL_FORKSRV_INIT_TMOUT");

    }

  } else {

    afl->fsrv.init_tmout = afl->fsrv.exec_tmout * FORK_WAIT_MULT;

  }

  configure_afl_crash_exitcode(&afl->fsrv, afl->afl_env.afl_crash_exitcode);

  if (afl->non_instrumented_mode == 2 && afl->no_forkserver) {

    FATAL("AFL_DUMB_FORKSRV and AFL_NO_FORKSRV are mutually exclusive");

  }

  // Marker: ADD_TO_INJECTIONS
  if (getenv("AFL_LLVM_INJECTIONS_ALL") || getenv("AFL_LLVM_INJECTIONS_SQL") ||
      getenv("AFL_LLVM_INJECTIONS_LDAP") || getenv("AFL_LLVM_INJECTIONS_XSS")) {

    OKF("Adding injection tokens to dictionary.");
    if (getenv("AFL_LLVM_INJECTIONS_ALL") ||
        getenv("AFL_LLVM_INJECTIONS_SQL")) {

      add_extra(afl, "'\"\"'", 4);

    }

    if (getenv("AFL_LLVM_INJECTIONS_ALL") ||
        getenv("AFL_LLVM_INJECTIONS_LDAP")) {

      add_extra(afl, "*)(1=*))(|", 10);

    }

    if (getenv("AFL_LLVM_INJECTIONS_ALL") ||
        getenv("AFL_LLVM_INJECTIONS_XSS")) {

      add_extra(afl, "1\"><\"", 5);

    }

  }

  if (afl->min_length > afl->max_length) {

    FATAL(
        "Minimum length (-g / AFL_INPUT_LEN_MIN = %u) may not exceed maximum "
        "length (-G / AFL_INPUT_LEN_MAX = %u)",
        afl->min_length, afl->max_length);

  }

  OKF("Generating fuzz data with a length of min=%u max=%u", afl->min_length,
      afl->max_length);

  if (afl->afl_env.afl_custom_mutator_only) {

    afl->afl_env.afl_frameshift_disabled = 1;

  }

  if (afl->afl_env.afl_frameshift_disabled) {

    OKF("FrameShift status: disabled");

  } else {

    OKF("FrameShift status: enabled (%.0f%% overhead configured)",
        afl->afl_env.afl_frameshift_max_overhead * 100);

  }

  u32 min_alloc = MAX(64U, afl->min_length);
  afl_realloc(AFL_BUF_PARAM(in_scratch), min_alloc);
  afl_realloc(AFL_BUF_PARAM(in), min_alloc);
  afl_realloc(AFL_BUF_PARAM(out_scratch), min_alloc);
  afl_realloc(AFL_BUF_PARAM(out), min_alloc);
  afl_realloc(AFL_BUF_PARAM(eff), min_alloc);
  afl_realloc(AFL_BUF_PARAM(ex), min_alloc);
  if (afl->fsrv.use_ijon) {

    afl_realloc((void **)&afl->ijon_input_data, min_alloc);

  }

  afl->fsrv.use_fauxsrv = afl->non_instrumented_mode == 1 || afl->no_forkserver;
  afl->fsrv.max_length = afl->max_length;

  #ifdef __linux__
  if (!afl->fsrv.nyx_mode) {

    check_crash_handling();
    check_cpu_governor(afl);

  } else {

    u8 *libnyx_binary = find_afl_binary(afl->argv_cpy[0], "libnyx.so");
    afl->fsrv.nyx_handlers = afl_load_libnyx_plugin(libnyx_binary);
    if (afl->fsrv.nyx_handlers == NULL) {

      FATAL("failed to initialize libnyx.so...");

    }

  }

  #else
  check_crash_handling();
  check_cpu_governor(afl);
  #endif

  #ifdef __APPLE__
  setenv("DYLD_NO_PIE", "1", 0);
  #endif

  if (getenv("LD_PRELOAD")) {

    WARNF(
        "LD_PRELOAD is set, are you sure that is what you want to do "
        "instead of using AFL_PRELOAD?");

  }

  if (afl->afl_env.afl_preload) {

    if (afl->fsrv.qemu_mode) {

      /* afl-qemu-trace takes care of converting AFL_PRELOAD. */

    } else if (afl->fsrv.frida_mode) {

      afl_preload = getenv("AFL_PRELOAD");
      u8 *frida_binary =
          find_afl_binary(afl->argv_cpy[0], "afl-frida-trace.so");
      OKF("Injecting %s ...", frida_binary);
      if (afl_preload) {

        if (afl->fsrv.frida_asan) {

          OKF("Using Frida Address Sanitizer Mode");

          if (afl->fsrv.mem_limit) {

            WARNF(
                "in the Frida Address Sanitizer Mode we disable all memory "
                "limits");
            afl->fsrv.mem_limit = 0;

          }

          fasan_check_afl_preload(afl_preload);

          setenv("ASAN_OPTIONS", "detect_leaks=false", 1);

        }

        u8 *frida_binary =
            find_afl_binary(afl->argv_cpy[0], "afl-frida-trace.so");
        OKF("Injecting %s ...", frida_binary);
        afl->frida_afl_preload =
            alloc_printf("%s:%s", afl_preload, frida_binary);

        ck_free(frida_binary);

        setenv("LD_PRELOAD", afl->frida_afl_preload, 1);
  #ifdef __APPLE__
        setenv("DYLD_INSERT_LIBRARIES", afl->frida_afl_preload, 1);
  #endif

      }

    } else {

      /* CoreSight mode uses the default behavior. */

      setenv("LD_PRELOAD", getenv("AFL_PRELOAD"), 1);
  #ifdef __APPLE__
      setenv("DYLD_INSERT_LIBRARIES", getenv("AFL_PRELOAD"), 1);
  #endif

    }

  } else if (afl->fsrv.frida_mode) {

    if (afl->fsrv.frida_asan) {

      OKF("Using Frida Address Sanitizer Mode");
      FATAL(
          "Address Sanitizer DSO must be loaded using AFL_PRELOAD in Frida "
          "Address Sanitizer Mode");

    } else {

      u8 *frida_binary =
          find_afl_binary(afl->argv_cpy[0], "afl-frida-trace.so");
      OKF("Injecting %s ...", frida_binary);
      setenv("LD_PRELOAD", frida_binary, 1);
  #ifdef __APPLE__
      setenv("DYLD_INSERT_LIBRARIES", frida_binary, 1);
  #endif
      ck_free(frida_binary);

    }

  }

  if (getenv("AFL_LD_PRELOAD")) {

    FATAL("Use AFL_PRELOAD instead of AFL_LD_PRELOAD");

  }

  if (afl->afl_env.afl_target_env &&
      !extract_and_set_env(afl->afl_env.afl_target_env)) {

    FATAL("Bad value of AFL_TARGET_ENV");

  }

  save_cmdline(afl, afl->argc_cpy, afl->argv_cpy);
  check_if_tty(afl);
  if (afl->afl_env.afl_force_ui) { afl->not_on_tty = 0; }

  get_core_count(afl);

  atexit(at_exit);

}

void afl_setup_environment(afl_state_t *afl) {

  setup_dirs_fds(afl);

  #ifdef HAVE_AFFINITY
  bind_to_free_cpu(afl);
  #endif                                                   /* HAVE_AFFINITY */

  #ifdef __linux__
  if (afl->fsrv.nyx_mode && afl->fsrv.nyx_bind_cpu_id == 0xFFFFFFFF) {

    afl->fsrv.nyx_bind_cpu_id = 0;

  }

  #endif

  #ifdef __HAIKU__
  /* Prioritizes performance over power saving */
  set_scheduler_mode(SCHEDULER_MODE_LOW_LATENCY);
  #endif

  #ifdef __APPLE__
  if (pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) != 0) {

    WARNF("general thread priority settings failed");

  }

  #endif

  init_count_class16();

  if (afl->is_main_node && check_main_node_exists(afl) == 1) {

    WARNF("it is wasteful to run more than one main node!");
    sleep(1);

  } else if (!afl->auto_sync && afl->is_secondary_node &&

             check_main_node_exists(afl) == 0) {

    WARNF(
        "no -M main node found. It is recommended to run exactly one main "
        "instance.");
    sleep(1);

  }

  #ifdef RAND_TEST_VALUES
  u32 counter;
  for (counter = 0; counter < 100000; counter++)
    printf("DEBUG: rand %06d is %u\n", counter, rand_below(afl, 65536));
  #endif

  if (!getenv("AFL_CUSTOM_INFO_PROGRAM")) {

    setenv("AFL_CUSTOM_INFO_PROGRAM", afl->argv_cpy[optind], 1);

  }

  if (!getenv("AFL_CUSTOM_INFO_PROGRAM_INPUT") && afl->fsrv.out_file) {

    setenv("AFL_CUSTOM_INFO_PROGRAM_INPUT", afl->fsrv.out_file, 1);

  }

  if (!getenv("AFL_CUSTOM_INFO_PROGRAM_ARGV")) {

    u8 envbuf[8096] = "", tmpbuf[8096] = "";
    for (s32 i = optind + 1; i < afl->argc_cpy; ++i) {

      strcpy(tmpbuf, envbuf);
      if (strchr(afl->argv_cpy[i], ' ') && !strchr(afl->argv_cpy[i], '"') &&
          !strchr(afl->argv_cpy[i], '\'')) {

        if (!strchr(afl->argv_cpy[i], '\'')) {

          snprintf(envbuf, sizeof(tmpbuf), "%s '%s'", tmpbuf, afl->argv_cpy[i]);

        } else {

          snprintf(envbuf, sizeof(tmpbuf), "%s \"%s\"", tmpbuf,
                   afl->argv_cpy[i]);

        }

      } else {

        snprintf(envbuf, sizeof(tmpbuf), "%s %s", tmpbuf, afl->argv_cpy[i]);

      }

    }

    setenv("AFL_CUSTOM_INFO_PROGRAM_ARGV", envbuf + 1, 1);

  }

  if (!getenv("AFL_CUSTOM_INFO_OUT")) {

    setenv("AFL_CUSTOM_INFO_OUT", afl->out_dir, 1);  // same as __AFL_OUT_DIR

  }

  setup_custom_mutators(afl);

  if (afl->afl_env.afl_custom_mutator_only) {

    if (!afl->custom_mutators_count) {

      if (afl->shm.cmplog_mode) {

        WARNF(
            "No custom mutator loaded, using AFL_CUSTOM_MUTATOR_ONLY is "
            "pointless and only allowed now to allow experiments with CMPLOG.");

      } else {

        FATAL(
            "No custom mutator loaded but AFL_CUSTOM_MUTATOR_ONLY specified.");

      }

    }

    /* This ensures we don't proceed to havoc/splice */
    afl->custom_only = 1;

    /* Ensure we also skip all deterministic steps */
    afl->skip_deterministic = 1;

  }

  if (afl->custom_mutators_count && afl->afl_env.afl_custom_mutator_late_send) {

    u32 count_send = 0;
    LIST_FOREACH(&afl->custom_mutator_list, struct custom_mutator, {

      if (el->afl_custom_fuzz_send) {

        if (count_send) {

          FATAL(
              "You can only have one custom send() function if you are using "
              "AFL_CUSTOM_MUTATOR_LATE_SEND!");

        }

        afl->fsrv.late_send = el->afl_custom_fuzz_send;
        afl->fsrv.custom_data_ptr = el->data;
        count_send = 1;

      }

    });

  }

  /* Simply code if AFL_TMPDIR is used or not */
  if (!afl->afl_env.afl_tmpdir) {

    afl->tmp_dir = afl->out_dir;

  } else {

    afl->tmp_dir = afl->afl_env.afl_tmpdir;

  }

  setup_cmdline_file(afl, afl->argv_cpy + optind);

  // Let's check SAND sanitizers binaries a bit earlier
  // so that we won't overwrite target_path.
  // Lazymio: why does cmplog fsrv even work?!
  for (u8 i = 0; i < afl->san_binary_length; i++) {

    check_binary(afl, afl->san_binary[i]);

  }

  check_binary(afl, afl->argv_cpy[optind]);

  u64 prev_target_hash = 0;

  if (afl->in_place_resume && !afl->afl_env.afl_no_fastresume &&
      !afl->afl_env.afl_force_fastresume) {

    u8 fn[PATH_MAX], buf[32];
    snprintf(fn, PATH_MAX, "%s/target_hash", afl->out_dir);
    s32 fd = open(fn, O_RDONLY);
    if (fd >= 0) {

      if (read(fd, buf, 32) >= 16) {

        sscanf(buf, "%p", (void **)&prev_target_hash);

      }

      close(fd);

    }

  }

  write_setup_file(afl, afl->argc_cpy, afl->argv_cpy);

  if (afl->in_place_resume && !afl->afl_env.afl_no_fastresume) {

    u64 target_hash = 0;

    if (!afl->afl_env.afl_force_fastresume) {

  #ifdef __linux__
      if (afl->fsrv.nyx_mode) {

        nyx_load_target_hash(&afl->fsrv);
        target_hash = afl->fsrv.nyx_target_hash64;

      } else {

        target_hash = get_binary_hash(afl->fsrv.target_path);

      }

  #else
      target_hash = get_binary_hash(afl->fsrv.target_path);
  #endif

    }

    if (afl->state_mode) {

      u8 fn[PATH_MAX];
      snprintf(fn, PATH_MAX, "%s/fastresume.bin", afl->out_dir);
      unlink(fn);

      ACTF(
          "State fuzzing mode needs to recalibrate the queue, no FAST RESUME.");
      if (unlikely(afl->fsrv.use_ijon)) { clear_saved_ijon_state(); }

    } else if ((!target_hash || prev_target_hash != target_hash) &&

               !afl->afl_env.afl_force_fastresume) {

      ACTF(
          "Target binary is different, cannot perform FAST RESUME! You can set "
          "'AFL_FORCE_FASTRESUME=1' to override this next time.");

    } else {

      u8 fn[PATH_MAX];
      snprintf(fn, PATH_MAX, "%s/fastresume.bin", afl->out_dir);
  #ifdef HAVE_ZLIB
      if ((afl->fr_fd = ZLIBOPEN(fn, "rb")) != NULL) {

  #else
      if (likely((afl->fr_fd = open(fn, O_RDONLY)) >= 0)) {

  #endif

        u8   ver_string[8];
        u64 *ver = (u64 *)ver_string;
        /* Try both version calculations to handle IJON/non-IJON compatibility
         */
        u64 expect_ver_no_ijon = FAST_RESUME_VERSION + afl->shm.cmplog_mode +
                                 (sizeof(struct queue_entry) << 1);
        u64 expect_ver_with_ijon =
            expect_ver_no_ijon + sizeof(u32) + sizeof(ijon_fastresume_state_t);

        if (NZLIBREAD(afl->fr_fd, ver_string, sizeof(ver_string)) !=
            sizeof(ver_string)) {

          WARNF("Empty fastresume.bin, ignoring, cannot perform FAST RESUME");

        } else {

          if (*ver != expect_ver_no_ijon && *ver != expect_ver_with_ijon) {

            WARNF(
                "Different AFL++ version or feature usage, cannot perform FAST "
                "RESUME");

          } else {

            OKF("Will perform FAST RESUME");
            afl->fast_resume = 1;

            /* Detect if this is an IJON fastresume file */
            afl->is_ijon_fastresume = (*ver == expect_ver_with_ijon);

          }

        }

      } else {

        ACTF("fastresume.bin not found, cannot perform FAST RESUME!");
        /* Clear any saved IJON state since we're not doing fastresume */
        if (unlikely(afl->fsrv.use_ijon)) { clear_saved_ijon_state(); }

      }

      // If the fast resume file is not valid we will be unable to start, so
      // we remove the file but keep the file descriptor open.
      unlink(fn);

    }

  }

  read_testcases(afl, NULL);

  pivot_inputs(afl);

  if (afl->timeout_given != 1) { find_timeout(afl); }  // only for resumes!

  if (afl->afl_env.afl_tmpdir && !afl->in_place_resume) {

    char tmpfile[PATH_MAX];

    if (afl->file_extension) {

      snprintf(tmpfile, PATH_MAX, "%s/.cur_input.%s", afl->tmp_dir,
               afl->file_extension);

    } else {

      snprintf(tmpfile, PATH_MAX, "%s/.cur_input", afl->tmp_dir);

    }

    /* there is still a race condition here, but well ... */
    if (access(tmpfile, F_OK) != -1) {

      FATAL(
          "AFL_TMPDIR already has an existing temporary input file: %s - if "
          "this is not from another instance, then just remove the file.",
          tmpfile);

    }

  }

  // read_foreign_testcases(afl, 1); for the moment dont do this
  /* That call is disabled, so nothing else ever announces -F. List the
     directories here: a typo in a foreign sync path is otherwise invisible
     for the whole run. */
  if (afl->foreign_sync_cnt) {

    u32 fs_i;
    for (fs_i = 0; fs_i < afl->foreign_sync_cnt; fs_i++) {

      ACTF("Foreign sync %u: '%s'%s", fs_i, afl->foreign_syncs[fs_i].dir,
           access(afl->foreign_syncs[fs_i].dir, R_OK) ? " (NOT READABLE YET)"
                                                      : "");

    }

  }

  OKF("Loaded a total of %u seeds.", afl->queued_items);

  /* If we don't have a file name chosen yet, use a safe default. */

  if (!afl->fsrv.out_file) {

    char *placeholder = (char *)get_afl_env("AFL_INPUT_PLACEHOLDER");
    if (!placeholder || !*placeholder) placeholder = (char *)"@@";

    u32 j = optind + 1;
    while (afl->argv_cpy[j]) {

      char *aa_loc = strstr(afl->argv_cpy[j], placeholder);

      if (aa_loc && !afl->fsrv.out_file) {

        afl->fsrv.use_stdin = 0;
        afl->default_output = 0;

        if (afl->file_extension) {

          afl->fsrv.out_file = alloc_printf("%s/.cur_input.%s", afl->tmp_dir,
                                            afl->file_extension);

        } else {

          afl->fsrv.out_file = alloc_printf("%s/.cur_input", afl->tmp_dir);

        }

        detect_file_args(afl->argv_cpy + optind + 1, afl->fsrv.out_file,
                         &afl->fsrv.use_stdin);
        break;

      }

      ++j;

    }

  }

  if (!afl->fsrv.out_file) { setup_stdio_file(afl); }

  if (afl->cmplog_binary) {

    if (!afl->fsrv.qemu_mode && !afl->fsrv.frida_mode && !afl->fsrv.cs_mode &&
        !afl->non_instrumented_mode && !afl->unicorn_mode) {

      u8 *saved_target_path =
          afl->fsrv.target_path ? ck_strdup(afl->fsrv.target_path) : NULL;

      check_binary(afl, afl->cmplog_binary);

      if (saved_target_path) {

        ck_free(afl->fsrv.target_path);
        afl->fsrv.target_path = saved_target_path;

      }

    }

  }

  if (afl->fsrv.target_path) {

    if (afl->cmplog_binary) {

      OKF("Coverage target: %s (CmpLog: %s)", afl->fsrv.target_path,
          afl->cmplog_binary);

    } else {

      OKF("Coverage target: %s", afl->fsrv.target_path);

    }

  }

  #ifdef AFL_PERSISTENT_RECORD
  if (unlikely(afl->fsrv.persistent_record)) {

    if (!getenv(PERSIST_ENV_VAR) && !getenv("AFL_FRIDA_PERSISTENT_ADDR") &&
        !getenv("AFL_QEMU_PERSISTENT_ADDR")) {

      FATAL(
          "Target binary is not compiled/run in persistent mode, "
          "AFL_PERSISTENT_RECORD makes no sense.");

    }

    afl->fsrv.persistent_record_dir = alloc_printf("%s", afl->out_dir);

  }

  #endif

  if (afl->shmem_testcase_mode) { setup_testcase_shmem(afl); }

  afl->start_time = get_cur_time();

}

/* Main entry point */

void afl_alloc_shared_memory(afl_state_t *afl) {

  char  *san_abstraction, *san_dedup_size;
  char **use_argv;

  if (afl->fsrv.qemu_mode) {

    if (afl->use_wine) {

      use_argv = get_wine_argv(afl->argv_cpy[0], &afl->fsrv.target_path,
                               afl->argc_cpy - optind, afl->argv_cpy + optind);

    } else {

      use_argv = get_qemu_argv(afl->argv_cpy[0], &afl->fsrv.target_path,
                               afl->argc_cpy - optind, afl->argv_cpy + optind);

    }

  } else if (afl->fsrv.cs_mode) {

    use_argv = get_cs_argv(afl->argv_cpy[0], &afl->fsrv.target_path,
                           afl->argc_cpy - optind, afl->argv_cpy + optind);

  } else {

    use_argv = afl->argv_cpy + optind;

  }

  if (afl->non_instrumented_mode || afl->fsrv.frida_mode || afl->fsrv.cs_mode ||
      afl->unicorn_mode) {

    afl->map_size = afl->fsrv.real_map_size = afl->fsrv.map_size = MAP_SIZE;
    afl_resize_map_buffers(afl, afl->map_size, MAP_SIZE);

  }

  afl->argv = use_argv;

  #ifdef AFL_TARGET_WATCHDOG
  if ((afl->state_mode & STATE_MODE_WATCHDOG) &&
      !afl->afl_env.afl_watchdog_ms) {

    u32 base = MAX(afl->fsrv.exec_tmout, afl->hang_tmout);
    u32 ms = MAX((u32)1000, base * 2);
    u8 *val = alloc_printf("%u", ms);
    setenv("AFL_WATCHDOG_MS", (char *)val, 1);
    ck_free(val);
    OKF("Target watchdog set to %u ms", ms);

  }

  #else
  afl->state_mode &= ~STATE_MODE_WATCHDOG;
  #endif

  afl->fsrv.trace_bits =
      afl_shm_init(&afl->shm, afl->fsrv.map_size, afl->non_instrumented_mode,
                   afl->perm, afl->chown_needed ? afl->fsrv.gid : -1);
  afl->fsrv.child_sync_offset = afl->shm.child_sync_offset;

  #ifdef __AFL_CODE_COVERAGE
  // Initialize pcmap and modmap before any forkserver starts
  if (getenv("AFL_DUMP_PC_MAP")) {

    afl_pcmap_init(afl, afl->fsrv.map_size);
    afl_modmap_init(afl);

  }

  #endif

  if (!afl->non_instrumented_mode && !afl->unicorn_mode &&
      !afl->fsrv.frida_mode && !afl->fsrv.cs_mode &&
      !afl->afl_env.afl_skip_bin_check) {

    if (afl->map_size <= DEFAULT_SHMEM_SIZE) {

      afl->fsrv.map_size = DEFAULT_SHMEM_SIZE;  // dummy temporary value
      char vbuf[16];
      snprintf(vbuf, sizeof(vbuf), "%u", DEFAULT_SHMEM_SIZE);
      setenv("AFL_MAP_SIZE", vbuf, 1);

    }

    u8  vp_env_armed = vp_env_arm(afl);
    u32 new_map_size = afl_fsrv_get_mapsize(
        &afl->fsrv, afl->argv, &afl->stop_soon, afl->afl_env.afl_debug_child);
    if (vp_env_armed) { vp_env_disarm(); }

    if (afl->value_profile_mode && !afl->fsrv.use_value_profile) {

      FATAL(
          "Value profiling requires target support for value profile runtime "
          "SHM. Recompile the target with "
          "AFL_LLVM_VALUE_PROFILE=1.");

    }

    // only reinitialize if the map needs to be larger than what we have.
    if (afl->map_size < new_map_size) {

      OKF("Re-initializing maps to %u bytes", new_map_size);
      afl_resize_map_buffers(afl, afl->map_size, new_map_size);

      afl_fsrv_kill(&afl->fsrv);
      afl_shm_deinit(&afl->shm);
      afl->fsrv.map_size = new_map_size;

      afl->fsrv.trace_bits =
          afl_shm_init(&afl->shm, new_map_size, afl->non_instrumented_mode,
                       afl->perm, afl->chown_needed ? afl->fsrv.gid : -1);
      afl->fsrv.child_sync_offset = afl->shm.child_sync_offset;
      setenv("AFL_NO_AUTODICT", "1", 1);  // loaded already

  #ifdef __AFL_CODE_COVERAGE
      if (getenv("AFL_DUMP_PC_MAP")) { afl_pcmap_resize(afl, new_map_size); }
  #endif

      vp_env_armed = vp_env_arm(afl);
      afl_fsrv_start(&afl->fsrv, afl->argv, &afl->stop_soon,
                     afl->afl_env.afl_debug_child);
      if (vp_env_armed) { vp_env_disarm(); }

      afl->map_size = new_map_size;

    }

  }

  /* Subtract bug-pass map (if any) BEFORE IJON.  Layout when both are
     active is [cov | IJON_MAP | IJON_BYTES | BUG] — trim the trailing
     BUG tail first, then IJON's own trim addresses ijon_bits at the
     right offset.  See __afl_bug_append_map in afl-compiler-rt.o.c. */
  if (unlikely(afl->fsrv.use_bug_map)) { configure_bug_runtime(afl); }

  /* Set up IJON state if enabled - MOVED here to use correct map size from
   * forkserver handshake */
  if (unlikely(afl->fsrv.use_ijon)) {

    configure_ijon_runtime(afl);

    // map_size still includes the IJON set/inc area, see afl-ijon-min.h
    OKF("IJON map: coverage bytes %u, ijon map bytes %u, ijon max size %u",
        (u32)(afl->fsrv.map_size - MAP_SIZE_IJON_MAP), (u32)MAP_SIZE_IJON_MAP,
        (u32)MAP_SIZE_IJON_BYTES);

    char *max_dir = alloc_printf("%s/ijon_max", afl->out_dir);
    afl->ijon_state = new_ijon_min_state_with_limit(max_dir, afl->max_length);
    ck_free(max_dir);

  }

  san_abstraction = getenv("AFL_SAN_ABSTRACTION");
  san_dedup_size = getenv("AFL_SAN_DEDUP_SIZE");
  if (!san_abstraction || !strcmp(san_abstraction, "simplify_trace")) {

    afl->san_abstraction = SIMPLIFY_TRACE;

  } else if (!strcmp(san_abstraction, "coverage_increase")) {

    afl->san_abstraction = COVERAGE_INCREASE;

  } else if (!strcmp(san_abstraction, "unique_trace")) {

    afl->san_abstraction = UNIQUE_TRACE;

  } else {

    FATAL("Unknown sanitizer abstraction: %s", san_abstraction);

  }

  if (!afl->san_binary_length && (san_abstraction || san_dedup_size)) {

    WARNF(
        "No extra sanitizer instrumented binaries are given, do you forget "
        "-a?\n");

  }

  if (afl->san_binary_length && (afl->san_abstraction == SIMPLIFY_TRACE ||
                                 afl->san_abstraction == UNIQUE_TRACE)) {

    u64 dedup_mb = SAN_DEDUP_DEFAULT_MB;
    if (san_dedup_size) {

      char *end = NULL;
      errno = 0;
      dedup_mb = strtoull(san_dedup_size, &end, 10);
      if (errno || end == san_dedup_size || *end || !dedup_mb ||
          dedup_mb > SAN_DEDUP_MAX_MB || dedup_mb > (SIZE_MAX >> 20)) {

        FATAL("AFL_SAN_DEDUP_SIZE must be between 1 and %u MB",
              SAN_DEDUP_MAX_MB);

      }

    }

    size_t dedup_bytes = (size_t)dedup_mb << 20;
    afl->san_dedup_entries = dedup_bytes / sizeof(u64);
    if (afl->san_abstraction == SIMPLIFY_TRACE) {

      afl->simplified_n_fuzz = ck_alloc(dedup_bytes);

    } else {

      afl->n_fuzz_dup = ck_alloc(dedup_bytes);

    }

  }

  /* Maybe merge with cmplog but much cmplog code was already copy-paste
   * style... */
  if (afl->san_binary_length) {

    for (u8 i = 0; i < afl->san_binary_length; i++) {

      ACTF("Spawning SAND forkserver for %s", afl->san_binary[i]);
      afl_fsrv_init_dup(&afl->san_fsrvs[i], &afl->fsrv);

      /*
       * We don't really collect trace bits for sanitizer instrumented binary so
       * we just allocate some dummy memory here.
       */
      afl->san_fsrvs[i].trace_bits = ck_alloc(
          afl->fsrv.map_size + 8); /* One more u64 according to afl_shm_init*/
      afl->san_fsrvs[i].san_but_not_instrumented = 1;
      afl->san_fsrvs[i].cs_mode = afl->fsrv.cs_mode;
      afl->san_fsrvs[i].qemu_mode = afl->fsrv.qemu_mode;
      afl->san_fsrvs[i].qemu_bridge = afl->fsrv.qemu_bridge;
      afl->san_fsrvs[i].frida_mode = afl->fsrv.frida_mode;
      afl->san_fsrvs[i].asanfuzz_binary = afl->san_binary[i];
      afl->san_fsrvs[i].target_path = afl->san_binary[i];
      afl->san_fsrvs[i].init_child_func = sanfuzz_exec_child;

      if ((afl->map_size <= DEFAULT_SHMEM_SIZE ||
           afl->san_fsrvs[i].map_size < afl->map_size) &&
          !afl->non_instrumented_mode &&
          (!afl->fsrv.qemu_mode || afl->fsrv.qemu_bridge) &&
          !afl->fsrv.frida_mode && !afl->unicorn_mode && !afl->fsrv.cs_mode &&
          !afl->afl_env.afl_skip_bin_check) {

        afl->san_fsrvs[i].map_size =
            MAX(afl->map_size, (u32)DEFAULT_SHMEM_SIZE);
        char vbuf[16];
        snprintf(vbuf, sizeof(vbuf), "%u", afl->san_fsrvs[i].map_size);
        setenv("AFL_MAP_SIZE", vbuf, 1);

      }

      u8 restore_ijon_env = 0;
      if (afl->fsrv.use_ijon && !getenv("AFL_NO_IJON")) {

        setenv("AFL_NO_IJON", "1", 1);
        restore_ijon_env = 1;

      }

      u32 new_map_size =
          afl_fsrv_get_mapsize(&afl->san_fsrvs[i], afl->argv, &afl->stop_soon,
                               afl->afl_env.afl_debug_child);

      // only reinitialize when it needs to be larger
      if (afl->map_size < new_map_size) {

        OKF("Re-initializing maps to %u bytes due to SAN instrumented binary",
            new_map_size);
        afl_resize_map_buffers(afl, afl->map_size, new_map_size);

        afl_fsrv_kill(&afl->fsrv);
        afl_fsrv_kill(&afl->san_fsrvs[i]);
        afl_shm_deinit(&afl->shm);

        afl->san_fsrvs[i].map_size = new_map_size;  // non-cmplog stays the same
        afl->map_size = new_map_size;
        afl->fsrv.map_size = new_map_size;
        afl->fsrv.real_map_size = new_map_size;

        setenv("AFL_NO_AUTODICT", "1", 1);  // loaded already
        afl->fsrv.trace_bits =
            afl_shm_init(&afl->shm, new_map_size, afl->non_instrumented_mode,
                         afl->perm, afl->chown_needed ? afl->fsrv.gid : -1);
        afl->fsrv.child_sync_offset = afl->shm.child_sync_offset;
        ck_free(afl->san_fsrvs[i].trace_bits);
        afl->san_fsrvs[i].trace_bits = ck_alloc(new_map_size + 8);
        afl->san_fsrvs[i].map_size = new_map_size;
        if (restore_ijon_env) { unsetenv("AFL_NO_IJON"); }
        u8 vp_env_armed = vp_env_arm(afl);
        afl_fsrv_start(&afl->fsrv, afl->argv, &afl->stop_soon,
                       afl->afl_env.afl_debug_child);
        if (vp_env_armed) { vp_env_disarm(); }
        if (afl->fsrv.use_bug_map) { configure_bug_runtime(afl); }
        if (afl->fsrv.use_ijon) { configure_ijon_runtime(afl); }
        if (restore_ijon_env) { setenv("AFL_NO_IJON", "1", 1); }
        afl_fsrv_start(&afl->san_fsrvs[i], afl->argv, &afl->stop_soon,
                       afl->afl_env.afl_debug_child);

      }

      if (restore_ijon_env) { unsetenv("AFL_NO_IJON"); }

      OKF("SAND forkserver for %s successfully started", afl->san_binary[i]);

    }

    OKF("All forkservers for extra sanitizers instrumented binaries are up and "
        "we have abstraction = %d",
        afl->san_abstraction);

  }

  if (afl->cmplog_binary) {

    ACTF("Spawning cmplog forkserver");
    afl_fsrv_init_dup(&afl->cmplog_fsrv, &afl->fsrv);
    // TODO: this is semi-nice
    afl->cmplog_fsrv.trace_bits = afl->fsrv.trace_bits;
    afl->cmplog_fsrv.child_sync_offset = afl->fsrv.child_sync_offset;
    afl->cmplog_fsrv.cs_mode = afl->fsrv.cs_mode;
    afl->cmplog_fsrv.qemu_mode = afl->fsrv.qemu_mode;
    afl->cmplog_fsrv.qemu_bridge = afl->fsrv.qemu_bridge;
    afl->cmplog_fsrv.unicorn_mode = afl->fsrv.unicorn_mode;
    afl->cmplog_fsrv.frida_mode = afl->fsrv.frida_mode;
    afl->cmplog_fsrv.cmplog_binary = afl->cmplog_binary;
    afl->cmplog_fsrv.cmplog_size_derive_requested = afl->cmplog_size_derive;
    afl->cmplog_fsrv.target_path = afl->fsrv.target_path;
    afl->cmplog_fsrv.init_child_func = cmplog_exec_child;

    if ((afl->map_size <= DEFAULT_SHMEM_SIZE ||
         afl->cmplog_fsrv.map_size < afl->map_size) &&
        !afl->non_instrumented_mode &&
        (!afl->fsrv.qemu_mode || afl->fsrv.qemu_bridge) &&
        !afl->fsrv.frida_mode && !afl->unicorn_mode && !afl->fsrv.cs_mode &&
        !afl->afl_env.afl_skip_bin_check) {

      afl->cmplog_fsrv.map_size = MAX(afl->map_size, (u32)DEFAULT_SHMEM_SIZE);
      char vbuf[16];
      snprintf(vbuf, sizeof(vbuf), "%u", afl->cmplog_fsrv.map_size);
      setenv("AFL_MAP_SIZE", vbuf, 1);

    }

    u8 restore_ijon_env = 0;
    if (afl->fsrv.use_ijon && !getenv("AFL_NO_IJON")) {

      setenv("AFL_NO_IJON", "1", 1);
      restore_ijon_env = 1;

    }

    u32 new_map_size =
        afl_fsrv_get_mapsize(&afl->cmplog_fsrv, afl->argv, &afl->stop_soon,
                             afl->afl_env.afl_debug_child);

    // only reinitialize when it needs to be larger
    if (afl->map_size < new_map_size) {

      OKF("Re-initializing maps to %u bytes due cmplog", new_map_size);
      afl_resize_map_buffers(afl, afl->map_size, new_map_size);

      afl_fsrv_kill(&afl->fsrv);
      afl_fsrv_kill(&afl->cmplog_fsrv);
      afl_shm_deinit(&afl->shm);

      afl->cmplog_fsrv.map_size = new_map_size;  // non-cmplog stays the same
      afl->map_size = new_map_size;
      afl->fsrv.map_size = new_map_size;
      afl->fsrv.real_map_size = new_map_size;

      setenv("AFL_NO_AUTODICT", "1", 1);  // loaded already
      afl->fsrv.trace_bits =
          afl_shm_init(&afl->shm, new_map_size, afl->non_instrumented_mode,
                       afl->perm, afl->chown_needed ? afl->fsrv.gid : -1);
      afl->fsrv.child_sync_offset = afl->shm.child_sync_offset;
      afl->cmplog_fsrv.trace_bits = afl->fsrv.trace_bits;
      afl->cmplog_fsrv.child_sync_offset = afl->fsrv.child_sync_offset;

  #ifdef __AFL_CODE_COVERAGE
      if (getenv("AFL_DUMP_PC_MAP")) { afl_pcmap_resize(afl, new_map_size); }
  #endif

      if (restore_ijon_env) { unsetenv("AFL_NO_IJON"); }
      u8 vp_env_armed = vp_env_arm(afl);
      afl_fsrv_start(&afl->fsrv, afl->argv, &afl->stop_soon,
                     afl->afl_env.afl_debug_child);
      if (vp_env_armed) { vp_env_disarm(); }
      if (afl->fsrv.use_bug_map) { configure_bug_runtime(afl); }
      if (afl->fsrv.use_ijon) { configure_ijon_runtime(afl); }
      if (restore_ijon_env) { setenv("AFL_NO_IJON", "1", 1); }
      afl_fsrv_start(&afl->cmplog_fsrv, afl->argv, &afl->stop_soon,
                     afl->afl_env.afl_debug_child);

    }

    if (restore_ijon_env) { unsetenv("AFL_NO_IJON"); }

    /* Starting the forkserver already ran the CmpLog binary once, so the
       shared trace buffer no longer holds the coverage target's map. */
    // afl->primary_trace = 0;

    OKF("CMPLOG forkserver successfully started");

  }

  load_auto(afl);

  if (afl->extras_dir_cnt) {

    for (u8 i = 0; i < afl->extras_dir_cnt; i++) {

      load_extras(afl, afl->extras_dir[i]);

    }

  }

  if (afl->fsrv.out_file && afl->fsrv.use_shmem_fuzz) {

    unlink(afl->fsrv.out_file);
    if (afl->fsrv.out_file) { ck_free(afl->fsrv.out_file); }
    afl->fsrv.out_file = NULL;
    afl->fsrv.use_stdin = 0;
    close(afl->fsrv.out_fd);
    afl->fsrv.out_fd = -1;

    if (!afl->unicorn_mode && !afl->fsrv.use_stdin && !afl->default_output) {

      WARNF(
          "You specified -f or @@ on the command line but the target harness "
          "specified fuzz cases via shmem, switching to shmem!");

    }

  }

  deunicode_extras(afl);
  dedup_extras(afl);
  if (afl->extras_cnt) { OKF("Loaded a total of %u extras.", afl->extras_cnt); }

}

static void measure_resume_child_init(afl_state_t *afl) {

  if (!afl->fsrv.persistent_mode || afl->fsrv.child_init_tmout ||
      afl->timeout_given == 1 || afl->afl_env.afl_no_startup_calibration) {

    return;

  }

  for (u32 i = 0; i < afl->queued_items; ++i) {

    struct queue_entry *q = afl->queue_buf[i];
    if (q->disabled) { continue; }

    u8 *mem = queue_testcase_get(afl, q);
    u8  saved_keep_original = afl->afl_env.afl_post_process_keep_original;
    afl->afl_env.afl_post_process_keep_original = 1;

    u32 cap = afl->exec_tmout_ceil ? afl->exec_tmout_ceil : EXEC_TIMEOUT;
    u32 cold_tmout = MAX(afl->fsrv.exec_tmout, cap);
    (void)write_to_testcase(afl, (void **)&mem, q->len, 1);
    u64 cold_start_us = get_cur_time_us();
    u8  fault = fuzz_run_target(afl, &afl->fsrv, cold_tmout);
    u64 cold_us = get_cur_time_us() - cold_start_us;

    if (fault == FSRV_RUN_OK && afl->fsrv.child_pid > 0 && !afl->stop_soon) {

      (void)write_to_testcase(afl, (void **)&mem, q->len, 1);
      u64 warm_start_us = get_cur_time_us();
      fault = fuzz_run_target(afl, &afl->fsrv, afl->fsrv.exec_tmout);
      u64 warm_us = get_cur_time_us() - warm_start_us;

      if (fault == FSRV_RUN_OK && cold_us > warm_us) {

        u64 init_ms = (cold_us - warm_us + 999) / 1000;
        afl->fsrv.child_init_tmout =
            MIN(cold_tmout,
                MAX(init_ms + CAL_TMOUT_ADD, init_ms * CAL_TMOUT_PERC / 100));

      }

    }

    afl->afl_env.afl_post_process_keep_original = saved_keep_original;
    break;

  }

}

void afl_load_seeds(afl_state_t *afl) {

  if (unlikely(afl->fast_resume)) {

    u64 resume_start = get_cur_time_us();
    // if we get here then we should abort on errors

    u32 stored_map_size;

    if (unlikely(afl->is_ijon_fastresume)) {

      // IJON fastresume: Read the stored map size from the fastresume file
      ZLIBREAD(afl->fr_fd, &stored_map_size, sizeof(stored_map_size),
               "stored_map_size");

      if (stored_map_size != afl->fsrv.map_size ||
          stored_map_size > afl->map_size) {

        FATAL(
            "fastresume.bin map size mismatch (stored %u, expected %u); "
            "cannot perform FAST RESUME",
            stored_map_size, afl->fsrv.map_size);

      }

      ZLIBREAD(afl->fr_fd, afl->virgin_bits, stored_map_size, "virgin_bits");
      ZLIBREAD(afl->fr_fd, afl->virgin_tmout, stored_map_size, "virgin_tmout");
      ZLIBREAD(afl->fr_fd, afl->virgin_crash, stored_map_size, "virgin_crash");
      ZLIBREAD(afl->fr_fd, afl->var_bytes, stored_map_size, "var_bytes");

      // Load IJON state from fastresume file
      ijon_fastresume_state_t saved_ijon_state;

      // Initialize with clean state
      memset(&saved_ijon_state, 0, sizeof(saved_ijon_state));

      ZLIBREAD(afl->fr_fd, &saved_ijon_state, sizeof(ijon_fastresume_state_t),
               "ijon_state");

      if (saved_ijon_state.is_initialized) {

        if (saved_ijon_state.map_size != stored_map_size ||
            saved_ijon_state.real_map_size > stored_map_size ||
            saved_ijon_state.map_size > afl->map_size ||
            afl->map_size - saved_ijon_state.map_size < MAP_SIZE_IJON_BYTES) {

          FATAL(
              "fastresume.bin contains inconsistent IJON map sizes "
              "(stored %u, ijon map %u, real %u, allocated %u)",
              stored_map_size, saved_ijon_state.map_size,
              saved_ijon_state.real_map_size, afl->map_size);

        }

        // IJON will be enabled after forkserver handshake confirms capability

        // Restore IJON state for consistent offset calculation
        save_ijon_state_for_fastresume(
            saved_ijon_state.ijon_offset, saved_ijon_state.map_size,
            saved_ijon_state.real_map_size, saved_ijon_state.target_map_size);

        afl->fsrv.use_ijon = 1;
        afl->fsrv.map_size = saved_ijon_state.map_size;
        afl->fsrv.real_map_size = saved_ijon_state.real_map_size;
        afl->ijon_bits = (u64 *)(afl->fsrv.trace_bits + afl->fsrv.map_size);
        afl->ijon_cov_bytes = afl->fsrv.real_map_size > MAP_SIZE_IJON_MAP
                                  ? afl->fsrv.real_map_size - MAP_SIZE_IJON_MAP
                                  : 0;

        if (afl->ijon_shared_access) {

          afl->ijon_shared_access->ijon_offset = afl->fsrv.map_size;
          afl->ijon_shared_access->ijon_max_area =
              (u64 *)(afl->fsrv.trace_bits + afl->fsrv.map_size);

        }

      }

    } else {

      /* Normal fuzzing: use current map_size directly */
      stored_map_size = afl->fsrv.map_size;
      ZLIBREAD(afl->fr_fd, afl->virgin_bits, stored_map_size, "virgin_bits");
      ZLIBREAD(afl->fr_fd, afl->virgin_tmout, stored_map_size, "virgin_tmout");
      ZLIBREAD(afl->fr_fd, afl->virgin_crash, stored_map_size, "virgin_crash");
      ZLIBREAD(afl->fr_fd, afl->var_bytes, stored_map_size, "var_bytes");

    }

    // recalculate var_bytes
    afl->var_byte_count = count_bytes(afl, afl->var_bytes);

    u8  res[1] = {0};
    u8 *o_start = (u8 *)&(afl->queue_buf[0]->colorized);
    u8 *o_end = (u8 *)&(afl->queue_buf[0]->mother);

    // Use stored map size for queue reading calculations (matches what was
    // saved)
    u32 r, m_len;
    u32 queue_map_size =
        stored_map_size;  // Use the map size that was used during save
    r = 8 + (afl->fsrv.use_ijon ? sizeof(u32) : 0) +
        queue_map_size *
            4;         /* +sizeof(u32) for map_size field only in IJON mode */
    m_len = ((queue_map_size + 7) >> 3);

    u32                 q_len = o_end - o_start;
    struct queue_entry *q;

    afl->max_depth = 0;

    for (u32 i = 0; i < afl->queued_items; i++) {

      q = afl->queue_buf[i];
      // this is very dirty and assumes nice memory :-)
      ZLIBREAD(afl->fr_fd, (u8 *)&(q->colorized), q_len, "queue data");
      ZLIBREAD(afl->fr_fd, res, 1, "check map");
      if (res[0]) {

        q->trace_mini = ck_alloc(m_len);
        ZLIBREAD(afl->fr_fd, q->trace_mini, m_len, "trace_mini");
        r += q_len + m_len + 1;

      } else {

        r += q_len + 1;

      }

      afl->total_bitmap_size += q->bitmap_size;
      ++afl->total_bitmap_entries;
      update_bitmap_score(afl, q, false);

      if (q->depth > afl->max_depth) { afl->max_depth = q->depth; }

      if (q->was_fuzzed) { --afl->pending_not_fuzzed; }

      if (q->disabled) {

        if (!q->was_fuzzed) { --afl->pending_not_fuzzed; }
        --afl->active_items;
        ++afl->disabled_items;

      }

      if (q->vp_only) { ++afl->vp_only_items; }
      if (q->var_behavior) { ++afl->queued_variable; }
      if (q->favored) {

        ++afl->queued_favored;
        if (!q->was_fuzzed) { ++afl->pending_favored; }

      }

    }

    u8  buf[4];
    int trailing_bytes = NZLIBREAD(afl->fr_fd, buf, 3);
    if (trailing_bytes > 0) {

      // Check if trailing bytes are just ZLIB padding (all zeros) - only for
      // IJON mode
      if (afl->is_ijon_fastresume) {

        u8 all_zeros = 1;
        for (int i = 0; i < trailing_bytes; i++) {

          if (buf[i] != 0) {

            all_zeros = 0;
            break;

          }

        }

        if (!all_zeros || trailing_bytes > 4) {

          if (afl->afl_env.afl_force_fastresume) {

            FATAL(
                "cannot force loading fastresume.bin due different coverage "
                "map sizes");

          } else {

            FATAL("invalid trailing data in fastresume.bin");

          }

        }

      } else {

        if (afl->afl_env.afl_force_fastresume) {

          FATAL(
              "cannot force loading fastresume.bin due different coverage map "
              "sizes");

        } else {

          // Non-IJON mode - strict check, no tolerance for trailing data
          FATAL("invalid trailing data in fastresume.bin");

        }

      }

    }

    OKF("Successfully loaded fastresume.bin (%u bytes)!", r);
    ZLIBCLOSE(afl->fr_fd);
    afl->reinit_table = 1;
    update_calibration_time(afl, &resume_start);

    if (afl->fsrv.cmplog_binary &&
        afl->fsrv.init_child_func != cmplog_exec_child) {

      FATAL("BUG in afl-fuzz detected. Cmplog mode not set correctly.");

    }

    // For IJON fastresume: temporarily unset AFL_NO_IJON so target can allocate
    // IJON map
    u8 need_restore_no_ijon = 0;
    if (has_saved_ijon_state()) {

      if (getenv("AFL_NO_IJON")) {

        unsetenv("AFL_NO_IJON");
        need_restore_no_ijon = 1;

      }

    }

    // Kill the forkserver that might have been started by
    // afl_fsrv_get_mapsize() earlier, so we don't leak an orphaned forkserver
    // process and its pipe fds.
    afl_fsrv_kill(&afl->fsrv);

    afl->fsrv.map_size = afl->map_size;
    afl->fsrv.real_map_size = afl->map_size;

    u8 vp_env_armed = vp_env_arm(afl);
    afl_fsrv_start(&afl->fsrv, afl->argv, &afl->stop_soon,
                   afl->afl_env.afl_debug_child);
    if (vp_env_armed) { vp_env_disarm(); }

    // Restore AFL_NO_IJON for subsequent processes (cmplog/asan)
    if (need_restore_no_ijon) { setenv("AFL_NO_IJON", "1", 1); }

    // Bug-map tail-trim must run on ANY fastresume of a bug-pass target,
    // not just the IJON-restore case.  The main start path calls
    // configure_bug_runtime before configure_ijon_runtime; the fastresume
    // path must do the same.  A static guard prevents a double-trim when
    // the IJON branch below also runs in the same restore.
    static u8 bug_runtime_configured = 0;
    if (afl->fsrv.use_bug_map && !bug_runtime_configured) {

      configure_bug_runtime(afl);
      bug_runtime_configured = 1;

    }

    // Enable IJON after forkserver handshake (for IJON fastresume)
    if (has_saved_ijon_state()) {

      ijon_fastresume_state_t *restored_state = get_saved_ijon_state();
      if (restored_state && restored_state->is_initialized) {

        // Enable IJON now that forkserver handshake is complete
        afl->fsrv.use_ijon = 1;
        configure_ijon_runtime(afl);

      }

    }

    if (afl->fsrv.support_shmem_fuzz && !afl->fsrv.use_shmem_fuzz) {

      afl_shm_deinit(afl->shm_fuzz);
      ck_free(afl->shm_fuzz);
      afl->shm_fuzz = NULL;
      afl->fsrv.support_shmem_fuzz = 0;
      afl->fsrv.shmem_fuzz = NULL;

    }

    measure_resume_child_init(afl);

  } else {

    state_alloc(afl);

    // after we have the correct bitmap size we can read the bitmap -B option
    // and set the virgin maps
    if (afl->in_bitmap) {

      read_bitmap(afl->in_bitmap, afl->virgin_bits, afl->fsrv.map_size);

    } else {

      memset(afl->virgin_bits, 255, afl->map_size);

    }

    memset(afl->virgin_tmout, 255, afl->map_size);
    memset(afl->virgin_crash, 255, afl->map_size);

    if (likely(!afl->afl_env.afl_no_startup_calibration)) {

      perform_dry_run(afl);

    } else {

      ACTF("Skipping initial seed calibration due option override!");

      /* Some modes start the forkserver during calibration rather than map
         size detection. Skipping calibration must not skip that setup. */

      if (!afl->fsrv.fsrv_pid) {

        u8 vp_env_armed = vp_env_arm(afl);
        afl_fsrv_start(&afl->fsrv, afl->argv, &afl->stop_soon,
                       afl->afl_env.afl_debug_child);
        if (vp_env_armed) { vp_env_disarm(); }

      }

      if (afl->fsrv.support_shmem_fuzz && !afl->fsrv.use_shmem_fuzz) {

        afl_shm_deinit(afl->shm_fuzz);
        ck_free(afl->shm_fuzz);
        afl->shm_fuzz = NULL;
        afl->fsrv.support_shmem_fuzz = 0;
        afl->fsrv.shmem_fuzz = NULL;

      }

      usleep(1000);

    }

  }

  state_alloc(afl);
  state_startup_checks(afl);

  if (afl->afl_env.afl_sha1_filenames) {

    WARNF(
        "Using AFL_SHA1_FILENAMES disables any syncing to other AFL "
        "instances!");

  }

  cull_queue(afl);

  // ensure we have at least one seed that is not disabled.
  u32 entry, valid_seeds = 0;
  for (entry = 0; entry < afl->queued_items; ++entry)
    if (!afl->queue_buf[entry]->disabled) { ++valid_seeds; }

  if (!valid_seeds) {

    FATAL("We need at least one valid input seed that does not crash!");

  }

  show_init_stats(afl);

  if (!getenv("AFL_NO_UI") && !afl->not_on_tty) { make_space_for_stats(); }

  if (unlikely(afl->old_seed_selection))
    afl->seek_to = find_start_position(afl);

  state_start_clock(afl);
  afl->last_tmout_probe = afl->start_time;
  if (afl->value_profile_mode == 1) {

    vp_note_activation(afl, afl->start_time);

  }

  if (afl->in_place_resume || afl->afl_env.afl_autoresume) {

    load_stats_file(afl);
    vp_restore_resume_state(afl);
    cull_queue(afl);

  }

  if (!afl->non_instrumented_mode) { write_stats_file(afl, 0, 0, 0, 0); }
  maybe_update_plot_file(afl, 0, 0, 0);
  save_auto(afl);

  if (afl->stop_soon) { return; }

  if (!afl->in_place_resume && afl->sync_dir) { check_sync_fuzzers(afl); }

  /* Woop woop woop */

  if (!afl->not_on_tty) {

    sleep(1);
    if (afl->stop_soon) { return; }

  }

  // (void)nice(-20);  // does not improve the speed

  #ifdef INTROSPECTION
  char ifn[4096];
  snprintf(ifn, sizeof(ifn), "%s/introspection.txt", afl->out_dir);
  if ((afl->introspection_file = fopen(ifn, "w")) == NULL) {

    PFATAL("could not create '%s'", ifn);

  }

  setvbuf(afl->introspection_file, NULL, _IONBF, 0);
  OKF("Writing mutation introspection to '%s'", ifn);
  #endif

  // real start time, we reset, so this works correctly with -V
  state_start_clock(afl);

}

void stop_fuzzing(afl_state_t *afl) {

  afl->force_ui_update = 1;  // ensure the screen is reprinted
  if (!afl->stop_soon) { afl->stop_soon = 1; }
  show_stats(afl);  // print the screen one last time
  write_bitmap(afl);
  save_auto(afl);

  #ifdef __AFL_CODE_COVERAGE
  if (afl->fsrv.persistent_trace_bits) {

    char cfn[4096];
    snprintf(cfn, sizeof(cfn), "%s/covmap.dump", afl->out_dir);

    FILE *cov_fd;
    if ((cov_fd = fopen(cfn, "w")) == NULL) {

      PFATAL("could not create '%s'", cfn);

    }

    // Write the real map size, as the map size must exactly match the pointer
    // map in length.
    fwrite(afl->fsrv.persistent_trace_bits, 1, afl->fsrv.real_map_size, cov_fd);
    fclose(cov_fd);

  }

  if (getenv("AFL_DUMP_PC_MAP")) {

    afl_dump_pc_map(afl);
    afl_dump_module_map(afl);

  }

  #endif

  if (afl->pizza_is_served) {

    SAYF(CURSOR_SHOW cLRD "\n\n+++ Baking aborted %s +++\n" cRST,
         afl->stop_soon == 2 ? "programmatically" : "by the chef");

  } else {

    SAYF(CURSOR_SHOW cLRD "\n\n+++ Testing aborted %s +++\n" cRST,
         afl->stop_soon == 2 ? "programmatically" : "by user");

  }

  if (afl->stopped_on_edge_timeout) {

    SAYF(cYEL "[!] " cRST "No new coverage edge for %llu s\n",
         afl->edge_idle_timeout_ms / 1000);

  }

  if (afl->most_time_key == 2) {

    SAYF(cYEL "[!] " cRST "Time limit was reached\n");

  }

  if (afl->most_execs_key == 2) {

    SAYF(cYEL "[!] " cRST "Execution limit was reached\n");

  }

  /* Running for more than 30 minutes but still doing first cycle? */

  if (afl->queue_cycle == 1 &&
      get_cur_time() - afl->start_time > 30 * 60 * 1000) {

    SAYF("\n" cYEL "[!] " cRST
         "Stopped during the first cycle, results may be incomplete.\n"
         "    (For info on resuming, see %s/README.md)\n",
         doc_path);

  }

  if (afl->not_on_tty) {

    u32 t_bytes = count_non_255_bytes(afl, afl->virgin_bits);
    u8  time_tmp[64];
    u_stringify_time_diff(time_tmp, get_cur_time(), afl->start_time);
    ACTF(
        "Statistics: %u new corpus items found, %.02f%% coverage achieved, "
        "%llu crashes saved, %llu timeouts saved, total runtime %s",
        afl->queued_discovered,
        ((double)t_bytes * 100) / afl->fsrv.real_map_size, afl->saved_crashes,
        afl->saved_hangs, time_tmp);

  }

  #ifdef PROFILING
  SAYF(cYEL "[!] " cRST
            "Profiling information: %llu ms total work, %llu ns/run\n",
       time_spent_working / 1000000,
       time_spent_working / afl->fsrv.total_execs);
  #endif

  if (afl->afl_env.afl_final_sync && afl->sync_id) {

    SAYF(cYEL "[!] " cRST
              "\nPerforming final sync, this make take some time ...\n");
    sync_fuzzers(afl);
    write_bitmap(afl);
    SAYF(cYEL "[!] " cRST "Done!\n\n");

  }

  if (afl->is_main_node) {

    u8 path[PATH_MAX];
    sprintf(path, "%s/is_main_node", afl->out_dir);
    unlink(path);

  }

  if (afl->frida_afl_preload) { ck_free(afl->frida_afl_preload); }

  fclose(afl->fsrv.plot_file);

  #ifdef INTROSPECTION
  fclose(afl->fsrv.det_plot_file);
  #endif

  if (!afl->afl_env.afl_no_fastresume) {

    /* create fastresume.bin */
    u8 fr[PATH_MAX];
    snprintf(fr, PATH_MAX, "%s/fastresume.bin", afl->out_dir);
    ACTF("Writing %s ...", fr);
  #ifdef HAVE_ZLIB
    if ((afl->fr_fd = ZLIBOPEN(fr, "wb9")) != NULL) {

  #else
    if ((afl->fr_fd = open(fr, O_WRONLY | O_TRUNC | O_CREAT, afl->perm)) >= 0) {

      if (afl->chown_needed) {

        if (fchown(afl->fr_fd, -1, afl->fsrv.gid) == -1) {

          PFATAL("fchown() failed");

        }

      }

  #endif

      u8   ver_string[8];
      u32  w = 0;
      u64 *ver = (u64 *)ver_string;
      /* Include IJON state size in version only when IJON is used */
      *ver = FAST_RESUME_VERSION + afl->shm.cmplog_mode +
             (sizeof(struct queue_entry) << 1) +
             (afl->fsrv.use_ijon ? sizeof(u32) + sizeof(ijon_fastresume_state_t)
                                 : 0);

      ZLIBWRITE(afl->fr_fd, ver_string, sizeof(ver_string), "ver_string");

      /* Write the map size first so it can be read during load (IJON only) */
      if (unlikely(afl->fsrv.use_ijon)) {

        ZLIBWRITE(afl->fr_fd, &afl->fsrv.map_size, sizeof(afl->fsrv.map_size),
                  "map_size");

      }

      ZLIBWRITE(afl->fr_fd, afl->virgin_bits, afl->fsrv.map_size,
                "virgin_bits");
      ZLIBWRITE(afl->fr_fd, afl->virgin_tmout, afl->fsrv.map_size,
                "virgin_tmout");
      ZLIBWRITE(afl->fr_fd, afl->virgin_crash, afl->fsrv.map_size,
                "virgin_crash");
      ZLIBWRITE(afl->fr_fd, afl->var_bytes, afl->fsrv.map_size, "var_bytes");

      /* Save IJON state only when IJON is enabled */
      if (unlikely(afl->fsrv.use_ijon)) {

        // Force IJON state to be saved if not already saved
        if (!has_saved_ijon_state()) {

          // Calculate current IJON parameters - use same logic as fresh session
          u32 current_ijon_offset = afl->fsrv.map_size;
          u32 target_map_size =
              afl->fsrv.real_map_size + MAP_SIZE_IJON_BYTES +
              (afl->fsrv.use_bug_map ? MAP_SIZE_BUG_BYTES : 0);
          save_ijon_state_for_fastresume(
              current_ijon_offset, afl->fsrv.map_size, afl->fsrv.real_map_size,
              target_map_size);

        }

        ijon_fastresume_state_t *ijon_state = get_saved_ijon_state();
        if (ijon_state) {

          // Only update map sizes to current values for consistency with virgin
          // arrays
          ijon_state->map_size = afl->fsrv.map_size;
          ijon_state->real_map_size = afl->fsrv.real_map_size;
          ijon_state->target_map_size =
              afl->fsrv.real_map_size + MAP_SIZE_IJON_BYTES +
              (afl->fsrv.use_bug_map ? MAP_SIZE_BUG_BYTES : 0);

          ZLIBWRITE(afl->fr_fd, ijon_state, sizeof(ijon_fastresume_state_t),
                    "ijon_state");
          w += sizeof(ijon_fastresume_state_t);

        }

      }

      w += sizeof(ver_string) + (afl->fsrv.use_ijon ? sizeof(u32) : 0) +
           afl->fsrv.map_size * 4;

      u8                  on[1] = {1}, off[1] = {0};
      u8                 *o_start = (u8 *)&(afl->queue_buf[0]->colorized);
      u8                 *o_end = (u8 *)&(afl->queue_buf[0]->mother);
      u32                 q_len = o_end - o_start;
      u32                 m_len = ((afl->fsrv.map_size + 7) >> 3);
      struct queue_entry *q;

      afl->pending_not_fuzzed = afl->queued_items;
      afl->active_items = afl->queued_items;

      for (u32 i = 0; i < afl->queued_items; i++) {

        q = afl->queue_buf[i];
        ZLIBWRITE(afl->fr_fd, (u8 *)&(q->colorized), q_len, "queue data");
        if (!q->trace_mini) {

          ZLIBWRITE(afl->fr_fd, off, 1, "no_mini");
          w += q_len + 1;

        } else {

          ZLIBWRITE(afl->fr_fd, on, 1, "yes_mini");
          ZLIBWRITE(afl->fr_fd, q->trace_mini, m_len, "trace_mini");
          w += q_len + m_len + 1;

        }

      }

      ZLIBCLOSE(afl->fr_fd);
      OKF("fastresume.bin successfully written with %u bytes.", w);

    } else {

      WARNF("Could not create fastresume.bin");

    }

  }

  destroy_queue(afl);
  destroy_extras(afl);
  destroy_custom_mutators(afl);
  afl_shm_deinit(&afl->shm);

  if (afl->shm_fuzz) {

    afl_shm_deinit(afl->shm_fuzz);
    ck_free(afl->shm_fuzz);

  }

  afl_fsrv_deinit(&afl->fsrv);

  for (u8 i = 0; i < afl->san_binary_length; i++) {

    ck_free(afl->san_fsrvs[i].trace_bits);
    afl_fsrv_deinit(&afl->san_fsrvs[i]);

  }

  if (afl->cmplog_binary) { afl_fsrv_deinit(&afl->cmplog_fsrv); }

  /* remove tmpfile */
  if (!afl->in_place_resume && afl->fsrv.out_file) {

    (void)unlink(afl->fsrv.out_file);

  }

  ck_free(afl->n_fuzz);
  ck_free(afl->n_fuzz_dup);
  ck_free(afl->simplified_n_fuzz);
  if (afl->frameshift_index_buffer) { free(afl->frameshift_index_buffer); }
  if (afl->fs_curr_meta) {

    if (afl->fs_curr_meta->relations) { free(afl->fs_curr_meta->relations); }
    free(afl->fs_curr_meta);

  }

  if (afl->orig_cmdline) { ck_free(afl->orig_cmdline); }
  ck_free(afl->fsrv.target_path);
  if (afl->fsrv.out_file) { ck_free(afl->fsrv.out_file); }
  ck_free(afl->sync_id);

  char **argv_cpy = afl->argv_cpy;

  afl_state_deinit(afl);
  free(afl);                                                 /* not tracked */

  argv_cpy_free(argv_cpy);

  alloc_report();

  OKF("We're done here. Have a nice day!\n");

  exit(0);

}

#endif                                                          /* !AFL_LIB */

