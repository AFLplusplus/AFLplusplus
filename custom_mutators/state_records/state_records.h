/*
   state_records - record format for stateful targets
   --------------------------------------------------

   An input is a sequence of records without a file header. The length of a
   record is only used if it ends at the next marker or the end of the input, so
   byte mutations damage one record and not the whole input. See README.md.

   This file has no dependency on AFL++, just include it in your harness.
 */

#ifndef _STATE_RECORDS_H
#define _STATE_RECORDS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A record:

     offset 0   0x5a         sync marker byte 0
     offset 1   0xa5         sync marker byte 1
     offset 2   opcode   u8
     offset 3   dst slot u8
     offset 4   src slot u8
     offset 5   flags    u8
     offset 6   len      u16 little endian
     offset 8   payload[len]
 */

#define STATE_REC_MARK0 0x5a
#define STATE_REC_MARK1 0xa5
#define STATE_REC_HDR 8
#define STATE_REC_MAX_PAYLOAD 0xffff

/* Number of slots, dst and src are taken modulo this. */

#define STATE_REC_SLOTS 8
#define STATE_REC_SLOT(x) ((x) & (STATE_REC_SLOTS - 1))

enum {

  STATE_OP_NOP = 0,
  STATE_OP_OPEN,                                              /* writes dst */
  STATE_OP_WRITE,                                  /* reads src, writes dst */
  STATE_OP_READ,                                               /* reads src */
  STATE_OP_DUP,                                    /* reads src, writes dst */
  STATE_OP_CLOSE,                                           /* releases dst */
  STATE_OP_COMMIT,                              /* depends on state reached */
  STATE_OP_RESET,                                    /* releases everything */
  STATE_OP_COUNT

};

typedef struct state_rec {

  uint8_t        opcode;
  uint8_t        dst;
  uint8_t        src;
  uint8_t        flags;
  uint16_t       len;
  const uint8_t *payload;

} state_rec_t;

/* Does the opcode write to dst? */

static inline int state_op_writes_dst(uint8_t opcode) {

  return opcode == STATE_OP_OPEN || opcode == STATE_OP_WRITE ||
         opcode == STATE_OP_DUP;

}

/* Does the opcode read src? */

static inline int state_op_reads_src(uint8_t opcode) {

  return opcode == STATE_OP_WRITE || opcode == STATE_OP_READ ||
         opcode == STATE_OP_DUP;

}

static inline const char *state_op_name(uint8_t opcode) {

  switch (opcode) {

    case STATE_OP_NOP:
      return "NOP";
    case STATE_OP_OPEN:
      return "OPEN";
    case STATE_OP_WRITE:
      return "WRITE";
    case STATE_OP_READ:
      return "READ";
    case STATE_OP_DUP:
      return "DUP";
    case STATE_OP_CLOSE:
      return "CLOSE";
    case STATE_OP_COMMIT:
      return "COMMIT";
    case STATE_OP_RESET:
      return "RESET";
    default:
      return "UNKNOWN";

  }

}

/* Fill in a record, the payload is not copied. */

static inline void state_rec_make(state_rec_t *rec, uint8_t opcode, uint8_t dst,
                                  uint8_t src, uint8_t flags,
                                  const uint8_t *payload, uint16_t len) {

  rec->opcode = opcode;
  rec->dst = dst;
  rec->src = src;
  rec->flags = flags;
  rec->len = len;
  rec->payload = payload;

}

/* Position of the next marker, len if there is none. */

static inline size_t state_rec_scan(const uint8_t *buf, size_t len,
                                    size_t from) {

  size_t i;

  if (!buf || len < 2 || from > len - 2) { return len; }

  for (i = from; i + 2 <= len; ++i) {

    if (buf[i] == STATE_REC_MARK0 && buf[i + 1] == STATE_REC_MARK1) {

      return i;

    }

  }

  return len;

}

/* Is there a marker at this position or does the buffer end here? */

static inline int state_rec_boundary_ok(const uint8_t *buf, size_t len,
                                        size_t end) {

  if (end == len) { return 1; }
  if (end + 2 > len) { return 0; }
  return buf[end] == STATE_REC_MARK0 && buf[end + 1] == STATE_REC_MARK1;

}

/* Decode up to max_recs records and return their number. Bytes before the first
   marker are skipped. If the length is wrong the payload ends at the next
   marker. out can be NULL to just count the records. */

static inline size_t state_rec_decode(const uint8_t *buf, size_t len,
                                      state_rec_t *out, size_t max_recs) {

  size_t n = 0, pos = 0;

  if (!buf || len < STATE_REC_HDR) { return 0; }

  while (n < max_recs) {

    size_t body, avail, hint, plen, next;

    pos = state_rec_scan(buf, len, pos);
    if (pos > len - STATE_REC_HDR) { break; }

    body = pos + STATE_REC_HDR;
    avail = len - body;
    hint = (size_t)buf[pos + 6] | ((size_t)buf[pos + 7] << 8);

    if (hint <= avail && state_rec_boundary_ok(buf, len, body + hint)) {

      plen = hint;

    } else {

      next = state_rec_scan(buf, len, body);
      plen = (next >= len) ? avail : next - body;
      if (plen > STATE_REC_MAX_PAYLOAD) { plen = STATE_REC_MAX_PAYLOAD; }

    }

    if (out) {

      out[n].opcode = buf[pos + 2];
      out[n].dst = buf[pos + 3];
      out[n].src = buf[pos + 4];
      out[n].flags = buf[pos + 5];
      out[n].len = (uint16_t)plen;
      out[n].payload = buf + body;

    }

    ++n;
    pos = body + plen;

  }

  return n;

}

/* Buffer size needed to encode n records. */

static inline size_t state_rec_encoded_len(const state_rec_t *recs, size_t n) {

  size_t i, total = 0;

  if (!recs) { return 0; }

  for (i = 0; i < n; ++i) {

    total += STATE_REC_HDR + (size_t)recs[i].len;

  }

  return total;

}

/* Encode the records and return the number of bytes written. Stops at the first
   record that does not fit into out_cap. */

static inline size_t state_rec_encode(const state_rec_t *recs, size_t n,
                                      uint8_t *out, size_t out_cap) {

  size_t i, used = 0;

  if (!recs || !out) { return 0; }

  for (i = 0; i < n; ++i) {

    size_t   need = STATE_REC_HDR + (size_t)recs[i].len;
    uint8_t *p;

    if (need > out_cap - used) { break; }

    p = out + used;
    p[0] = STATE_REC_MARK0;
    p[1] = STATE_REC_MARK1;
    p[2] = recs[i].opcode;
    p[3] = recs[i].dst;
    p[4] = recs[i].src;
    p[5] = recs[i].flags;
    p[6] = (uint8_t)(recs[i].len & 0xff);
    p[7] = (uint8_t)(recs[i].len >> 8);

    if (recs[i].len && recs[i].payload) {

      memcpy(p + STATE_REC_HDR, recs[i].payload, recs[i].len);

    } else if (recs[i].len) {

      memset(p + STATE_REC_HDR, 0, recs[i].len);

    }

    used += need;

  }

  return used;

}

#endif                                                 /* !_STATE_RECORDS_H */

