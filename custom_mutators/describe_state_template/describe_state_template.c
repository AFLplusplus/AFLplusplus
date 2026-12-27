/*
   american fuzzy lop++ - describe_state template
   ----------------------------------------------

   Tells afl-fuzz how many operations an input performs, which is used for the
   deep-input shelf (-Jd) and shown as plugin_ops_* in fuzzer_stats.

   Change next_record() for your input format and check that the numbers are the
   same as in your harness, see README.md. There is no afl_custom_fuzz(), so
   afl-fuzz uses its normal mutations.

   Build:  make
   Use:    AFL_CUSTOM_MUTATOR_LIBRARY=./describe_state_template.so afl-fuzz \
             -Jdm -i in -o out -- ./target
*/

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEFAULT_MARKER0 0x5a
#define DEFAULT_MARKER1 0xa5
#define DEFAULT_HDR 8
#define DEFAULT_LENOFF 6
#define DEFAULT_MAX_OPS 4096

typedef struct {

  uint8_t marker[2];
  int     use_marker;
  size_t  hdr_len;
  int     len_off;                       /* < 0: no length field, scan only */
  size_t  max_ops;

} describe_state_t;

static size_t env_size(const char *name, size_t dflt) {

  const char *v = getenv(name);
  return v && *v ? (size_t)strtoul(v, NULL, 0) : dflt;

}

/* CHANGE THIS for your input format. Returns the first byte after the operation
   that starts at cur, or NULL if there is none.

   The default is for records with a two byte marker and a fixed size header
   with a 16 bit little endian length, see README.md for the environment
   variables. */

static const uint8_t *next_record(describe_state_t *st, const uint8_t *cur,
                                  const uint8_t *end) {

  const uint8_t *marker = cur, *body;
  size_t         avail, hint;

  if (st->use_marker) {

    for (marker = cur; marker + 2 <= end; marker++) {

      if (marker[0] == st->marker[0] && marker[1] == st->marker[1]) { break; }

    }

    if (marker + 2 > end) { return NULL; }

  }

  if ((size_t)(end - marker) < st->hdr_len) { return NULL; }

  body = marker + st->hdr_len;
  avail = (size_t)(end - body);

  if (st->len_off >= 0 && (size_t)st->len_off + 1 < st->hdr_len) {

    hint = (size_t)marker[st->len_off] | ((size_t)marker[st->len_off + 1] << 8);

    if (hint <= avail) {

      const uint8_t *at = body + hint;

      if (!st->use_marker || at == end ||
          (at + 2 <= end && at[0] == st->marker[0] && at[1] == st->marker[1])) {

        return at;

      }

    }

  }

  if (!st->use_marker) { return end; }

  for (const uint8_t *p = body; p + 2 <= end; p++) {

    if (p[0] == st->marker[0] && p[1] == st->marker[1]) { return p; }

  }

  return end;

}

void *afl_custom_init(void *afl, unsigned int seed) {

  describe_state_t *st = calloc(1, sizeof(*st));
  const char       *m = getenv("DESCRIBE_MARKER");

  (void)afl;
  (void)seed;
  if (!st) { return NULL; }

  st->marker[0] = DEFAULT_MARKER0;
  st->marker[1] = DEFAULT_MARKER1;
  st->use_marker = 1;

  if (m) {

    if (!*m || !strcmp(m, "none")) {

      st->use_marker = 0;

    } else {

      unsigned b0 = 0, b1 = 0;

      if (sscanf(m, "%2x%2x", &b0, &b1) == 2) {

        st->marker[0] = (uint8_t)b0;
        st->marker[1] = (uint8_t)b1;

      }

    }

  }

  st->hdr_len = env_size("DESCRIBE_HDR", DEFAULT_HDR);
  st->max_ops = env_size("DESCRIBE_MAXOPS", DEFAULT_MAX_OPS);

  {

    const char *lo = getenv("DESCRIBE_LENOFF");
    st->len_off = lo && *lo ? (int)strtol(lo, NULL, 0) : DEFAULT_LENOFF;

  }

  if (!st->hdr_len) { st->hdr_len = 1; }

  return st;

}

void afl_custom_deinit(void *data) {

  free(data);

}

unsigned char afl_custom_describe_state(void *data, const unsigned char *buf,
                                        size_t buf_size, unsigned int *ops,
                                        unsigned int *state_id) {

  describe_state_t *st = (describe_state_t *)data;
  const uint8_t    *cur = buf, *end = buf + buf_size;
  unsigned int      n = 0;

  if (!st || !buf || !ops) { return 0; }

  while (n < st->max_ops) {

    const uint8_t *next = next_record(st, cur, end);

    if (!next || next <= cur) { break; }
    cur = next;
    n++;

  }

  *ops = n;

  if (state_id) { *state_id = 0; }                  /* not used by afl-fuzz */

  return n > 0;

}

/* Optional, report where each operation starts. Remove this function if an
   input can not be cut between two operations, e.g. because of a checksum or a
   total length. */

unsigned int afl_custom_describe_state_ops(void *data, const unsigned char *buf,
                                           size_t        buf_size,
                                           unsigned int *offsets,
                                           unsigned int  max_ops) {

  describe_state_t *st = (describe_state_t *)data;
  const uint8_t    *cur = buf, *end = buf + buf_size;
  unsigned int      n = 0;

  if (!st || !buf || !offsets || !max_ops) { return 0; }

  while (n < st->max_ops) {

    const uint8_t *next = next_record(st, cur, end);

    if (!next || next <= cur) { break; }
    if (n < max_ops) { offsets[n] = (unsigned int)(cur - buf); }
    cur = next;
    n++;

  }

  /* end of the last operation */

  if (n && n + 1 <= max_ops) { offsets[n] = (unsigned int)(cur - buf); }

  return n;

}

