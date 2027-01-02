/*
   american fuzzy lop++ - type definitions and minor macros
   --------------------------------------------------------

   Originally written by Michal Zalewski

   Now maintained by Marc Heuse <mh@mh-sec.de>,
                     Heiko Eissfeldt <heiko.eissfeldt@hexco.de>,
                     Andrea Fioraldi <andreafioraldi@gmail.com>,
                     Dominik Maier <mail@dmnk.co>

   Copyright 2016, 2017 Google Inc. All rights reserved.
   Copyright 2019-2026 AFLplusplus Project. All rights reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at:

     https://www.apache.org/licenses/LICENSE-2.0

   SPDX-License-Identifier: Apache-2.0

 */

#ifndef _HAVE_TYPES_H
#define _HAVE_TYPES_H

#include <stdint.h>
#include <stdlib.h>
#include "config.h"

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
#ifdef WORD_SIZE_64
typedef unsigned __int128 uint128_t;
typedef uint128_t         u128;
#endif

/* Extended forkserver option values */

/* Reporting errors */
#define FS_OPT_ERROR 0xf800008f
#define FS_OPT_GET_ERROR(x) ((x & 0x00ffff00) >> 8)
#define FS_OPT_SET_ERROR(x) ((x & 0x0000ffff) << 8)
#define FS_ERROR_MAP_SIZE 1
#define FS_ERROR_MAP_ADDR 2
#define FS_ERROR_SHM_OPEN 4
#define FS_ERROR_SHMAT 8
#define FS_ERROR_MMAP 16
#define FS_ERROR_OLD_CMPLOG 32
#define FS_ERROR_OLD_CMPLOG_QEMU 64

/* New Forkserver */
#define FS_NEW_VERSION_MIN 1
#define FS_NEW_VERSION_MAX 1
#define FS_NEW_ERROR 0xeffe0000
#define FS_NEW_OPT_MAPSIZE 0x00000001           // parameter: 32 bit value
#define FS_NEW_OPT_SHDMEM_FUZZ 0x00000002       // parameter: none
#define FS_NEW_OPT_FUTEX 0x00000004             // parameter: none
#define FS_NEW_OPT_ALLOCSIZE_DERIVE 0x00000008  // parameter: none
/* Target appended a bug-pass map tail (MAP_SIZE_BUG_BYTES) to
 * __afl_set_map_size; the fuzzer subtracts it before treating the
 * region as coverage. parameter: none */
#define FS_NEW_OPT_BUG_MAP 0x00000010        // parameter: none
#define FS_NEW_OPT_VALUE_PROFILE 0x00000020  // parameter: none
/* Target spins on the sync word before it sleeps and marks the word with
 * AFL_CHILD_WAITING when it does sleep (AFL_SPIN_SYNC). parameter: none */
#define FS_NEW_OPT_SPIN 0x00000040
#define FS_NEW_OPT_AUTODICT 0x00000800  // autodictionary data

#if defined(__linux__) || defined(__APPLE__)
/* Protocol phases for the futex-based forkserver handshake.
   A single 32-bit shared-memory word (child_sync) carries these values so
   that afl-fuzz and the persistent target child can coordinate each execution
   cycle without going through the normal pipe path. The word is embedded in
   the last bytes of the trace_bits shared map (see afl_shm_init), so it needs
   no separate shared memory segment. */
typedef enum {

  AFL_CHILD_IDLE = 0,  /* child not started, or dead                        */
  AFL_CHILD_RUN = 1,   /* fuzzer → child: execute the next test case        */
  AFL_CHILD_DONE = 2,  /* child → fuzzer: this iteration is complete        */
  AFL_CHILD_EXITED = 3, /* child → fuzzer: child is exiting (crash/end)      */

} afl_child_state_t;

#endif                                            /* __linux__ || __APPLE__ */

/* With AFL_SPIN_SYNC a side that gives up spinning ORs this bit into the
   word before it sleeps. The other side then makes the wake syscall only
   when the bit is set, so two sides that both spin make no syscall at all. */
#define AFL_CHILD_WAITING 0x100u

/* Longest spin, and the longest wait for which spinning pays: a sleep and
   a wake cost a few microseconds, so a wait of hundreds of them gains
   nothing from the spinning. */
#define AFL_SPIN_MAX_US 1000u
#define AFL_SPIN_USEFUL_NS 200000

/* When spinning stops to pay. A wait that was not worth the spinning adds
   64 to a score and a useful one takes 1 off. At 512, which is eight in a
   row or more than one in 64 over time, the next 4096 waits sleep at once
   and then spinning is tried again. If that trips again before 4096 waits
   went well, the pause doubles, up to about a million waits: a target that
   never gains from the spinning pays next to nothing for it. */
typedef struct afl_spin_state {

  u32 score;                                 /* see above                   */
  u32 skip;                                  /* waits left not to spin for  */
  u32 level;                                 /* pauses in a row             */
  u32 since;                                 /* waits since the last pause  */

} afl_spin_state_t;

static inline void afl_spin_good(afl_spin_state_t *s) {

  if (s->score) { --s->score; }
  if (s->level && ++s->since >= 4096) { s->level = 0; }

}

static inline void afl_spin_bad(afl_spin_state_t *s) {

  s->score += 64;

  if (s->score >= 512) {

    s->score = 0;
    s->since = 0;
    s->skip = 4096u << s->level;
    if (s->level < 8) { ++s->level; }

  }

}

static inline void afl_cpu_relax(void) {

#if defined(__x86_64__) || defined(__i386__)
  __builtin_ia32_pause();
#elif defined(__aarch64__)
  __asm__ __volatile__("yield");
#endif

}

/* Reporting options */
#define FS_OPT_ENABLED 0x80000001
#define FS_OPT_MAPSIZE 0x40000000
#define FS_OPT_C11 0x20000000
#define FS_OPT_AUTODICT 0x10000000
#define FS_OPT_SHDMEM_FUZZ 0x01000000
#define FS_OPT_NEWCMPLOG 0x02000000
#define FS_OPT_IJON 0x04000000
#define FS_OPT_OLD_AFLPP_WORKAROUND 0x0f000000
// FS_OPT_MAX_MAPSIZE is 8388608 = 0x800000 = 2^23 = 1 << 23
#define FS_OPT_MAX_MAPSIZE ((0x00fffffeU >> 1) + 1)
#define FS_OPT_GET_MAPSIZE(x) (((x & 0x00fffffe) >> 1) + 1)
#define FS_OPT_SET_MAPSIZE(x) \
  (x <= 1 || x > FS_OPT_MAX_MAPSIZE ? 0 : ((x - 1) << 1))

typedef unsigned long long u64;

typedef int8_t  s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
#ifdef WORD_SIZE_64
typedef __int128 int128_t;
typedef int128_t s128;
#endif

#ifndef MIN
  #define MIN(a, b)           \
    ({                        \
                              \
      __typeof__(a) _a = (a); \
      __typeof__(b) _b = (b); \
      _a < _b ? _a : _b;      \
                              \
    })

  #define MAX(a, b)           \
    ({                        \
                              \
      __typeof__(a) _a = (a); \
      __typeof__(b) _b = (b); \
      _a > _b ? _a : _b;      \
                              \
    })

#endif                                                              /* !MIN */

#define SWAP16(_x)                    \
  ({                                  \
                                      \
    u16 _ret = (_x);                  \
    (u16)((_ret << 8) | (_ret >> 8)); \
                                      \
  })

#define SWAP32(_x)                                                   \
  ({                                                                 \
                                                                     \
    u32 _ret = (_x);                                                 \
    (u32)((_ret << 24) | (_ret >> 24) | ((_ret << 8) & 0x00FF0000) | \
          ((_ret >> 8) & 0x0000FF00));                               \
                                                                     \
  })

#define SWAP64(_x)                                                             \
  ({                                                                           \
                                                                               \
    u64 _ret = (_x);                                                           \
    _ret =                                                                     \
        (_ret & 0x00000000FFFFFFFF) << 32 | (_ret & 0xFFFFFFFF00000000) >> 32; \
    _ret =                                                                     \
        (_ret & 0x0000FFFF0000FFFF) << 16 | (_ret & 0xFFFF0000FFFF0000) >> 16; \
    _ret =                                                                     \
        (_ret & 0x00FF00FF00FF00FF) << 8 | (_ret & 0xFF00FF00FF00FF00) >> 8;   \
    _ret;                                                                      \
                                                                               \
  })

// It is impossible to define 128 bit constants, so ...
#ifdef WORD_SIZE_64
  #define SWAPN(_x, _l)                            \
    ({                                             \
                                                   \
      u128  _res = (_x), _ret;                     \
      char *d = (char *)&_ret, *s = (char *)&_res; \
      int   i;                                     \
      for (i = 0; i < 16; i++)                     \
        d[15 - i] = s[i];                          \
      u32 sr = 128U - ((_l) << 3U);                \
      (_ret >>= sr);                               \
      (u128) _ret;                                 \
                                                   \
    })
#endif

#define SWAPNN(_x, _y, _l)                     \
  ({                                           \
                                               \
    char *d = (char *)(_x), *s = (char *)(_y); \
    u32   i, l = (_l) - 1;                     \
    for (i = 0; i <= l; i++)                   \
      d[l - i] = s[i];                         \
                                               \
  })

#define EXTRACT16(_s, _o)      \
  ({                           \
                               \
    u8 *s = (u8 *)(_s) + (_o); \
    u16 _ret = s[1];           \
    _ret = (_ret << 8) | s[0]; \
    _ret;                      \
                               \
  })

#define EXTRACT32(_s, _o)      \
  ({                           \
                               \
    u8 *s = (u8 *)(_s) + (_o); \
    u32 _ret = s[3];           \
    _ret = (_ret << 8) | s[2]; \
    _ret = (_ret << 8) | s[1]; \
    _ret = (_ret << 8) | s[0]; \
    _ret;                      \
                               \
  })

#define INSERT16(_d, _o, _x)   \
  {                            \
                               \
    u8 *d = (u8 *)(_d) + (_o); \
    u16 x = _x;                \
    d[0] = x & 0xFF;           \
    x >>= 8;                   \
    d[1] = x & 0xFF;           \
                               \
  }

#define INSERT32(_d, _o, _x)   \
  {                            \
                               \
    u8 *d = (u8 *)(_d) + (_o); \
    u32 x = _x;                \
    d[0] = x & 0xFF;           \
    x >>= 8;                   \
    d[1] = x & 0xFF;           \
    x >>= 8;                   \
    d[2] = x & 0xFF;           \
    x >>= 8;                   \
    d[3] = x & 0xFF;           \
                               \
  }

#ifdef AFL_LLVM_PASS
  #if defined(__linux__) || !defined(__ANDROID__)
    #define AFL_SR(s) (srandom(s))
    #define AFL_R(x) (random() % (x))
  #else
    #define AFL_SR(s) ((void)s)
    #define AFL_R(x) (arc4random_uniform(x))
  #endif
#else
  #if defined(__linux__) || !defined(__ANDROID__)
    #define SR(s) (srandom(s))
    #define AFL_R(x) (random() % (x))
  #else
    #define SR(s) ((void)s)
    #define AFL_R(x) (arc4random_uniform(x))
  #endif
#endif                                                    /* ^AFL_LLVM_PASS */

#define STRINGIFY_INTERNAL(x) #x
#define STRINGIFY(x) STRINGIFY_INTERNAL(x)

#define MEM_BARRIER() __asm__ volatile("" ::: "memory")

#if __GNUC__ < 6
  #ifndef likely
    #define likely(_x) (_x)
  #endif
  #ifndef unlikely
    #define unlikely(_x) (_x)
  #endif
#else
  #ifndef likely
    #define likely(_x) __builtin_expect(!!(_x), 1)
  #endif
  #ifndef unlikely
    #define unlikely(_x) __builtin_expect(!!(_x), 0)
  #endif
#endif

/* Module map entry for tracking loaded modules and their edge ranges */
#ifdef __AFL_CODE_COVERAGE
  #define MAX_AFL_MODULES 256

typedef struct module_entry {

  char name[4096];                                    /* Module name (path) */
  u32  start_id;                                           /* First edge ID */
  u32  stop_id;                                             /* Last edge ID */
  u8   loaded;                                          /* Module is loaded */

} module_entry_t;

#endif                                               /* __AFL_CODE_COVERAGE */

#endif                                                   /* ! _HAVE_TYPES_H */

