/*
   american fuzzy lop++ - HeXcite support
   --------------------------------------

   See include/hexcite.h for the overview. All HeXcite logic lives in this
   file; upstream files only carry small hooks guarded by
   afl->hexcite.enabled.

   Hooks:
     afl-fuzz.c          hexcite_init() / hexcite_deinit()
     afl-fuzz-run.c      common_fuzz_stuff() runs hexcite_run_target()
     afl-fuzz-bitmap.c   save_if_interesting() calls hexcite_on_new_coverage()
                         right before the new queue entry is calibrated
     afl-fuzz-stats.c    hexcite_write_stats()
 */

#include "afl-fuzz.h"
#include <elf.h>

/* ---- helpers ---------------------------------------------------------- */

static void hexcite_copy_file(const char *from, const char *to, mode_t mode) {

  s32 in = open(from, O_RDONLY);
  if (in < 0) { PFATAL("HeXcite: unable to open '%s'", from); }

  unlink(to);
  s32 out = open(to, O_WRONLY | O_CREAT | O_EXCL, mode);
  if (out < 0) { PFATAL("HeXcite: unable to create '%s'", to); }

  u8      buf[65536];
  ssize_t n;
  while ((n = read(in, buf, sizeof(buf))) > 0) {

    if (write(out, buf, n) != n) { PFATAL("HeXcite: short write to '%s'", to); }

  }

  if (n < 0) { PFATAL("HeXcite: read error on '%s'", from); }
  close(in);
  if (fchmod(out, mode) != 0) { PFATAL("HeXcite: chmod '%s'", to); }
  close(out);

}

/* Translate a virtual address into an offset in the oracle file using its
   ELF PT_LOAD segments. Modern Zipr output does not keep the old
   "file offset = VA - 0x400000" layout. Returns -1 if the address is not
   backed by the file. */

typedef struct {

  Elf64_Phdr *ph;
  int         n;

} hexcite_phdrs_t;

static void hexcite_load_phdrs(const char *path, hexcite_phdrs_t *p) {

  Elf64_Ehdr eh;
  p->ph = NULL;
  p->n = 0;

  FILE *f = fopen(path, "rb");
  if (!f) { PFATAL("HeXcite: unable to open '%s'", path); }

  if (fread(&eh, sizeof(eh), 1, f) != 1 || memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
      eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_phnum == 0) {

    FATAL("HeXcite: '%s' is not a 64-bit ELF executable", path);

  }

  p->ph = ck_alloc(sizeof(Elf64_Phdr) * eh.e_phnum);
  if (fseek(f, eh.e_phoff, SEEK_SET) != 0 ||
      fread(p->ph, sizeof(Elf64_Phdr), eh.e_phnum, f) != eh.e_phnum) {

    FATAL("HeXcite: unable to read program headers of '%s'", path);

  }

  p->n = eh.e_phnum;
  fclose(f);

}

static s64 hexcite_va_to_off(hexcite_phdrs_t *p, u64 va) {

  for (int i = 0; i < p->n; i++) {

    if (p->ph[i].p_type == PT_LOAD && va >= p->ph[i].p_vaddr &&
        va < p->ph[i].p_vaddr + p->ph[i].p_filesz) {

      return (s64)(p->ph[i].p_offset + (va - p->ph[i].p_vaddr));

    }

  }

  return -1;

}

/* Open the working oracle for writing. It cannot be opened while a process is
   still executing it (ETXTBSY), and the kernel may take a moment to release
   it after the forkserver is killed, so retry briefly. */

static s32 hexcite_open_oracle_rw(hexcite_state_t *h) {

  for (u32 i = 0; i < 10000; i++) {

    s32 fd = open(h->oracle_path, O_RDWR);
    if (fd >= 0) { return fd; }
    if (errno != ETXTBSY) { break; }
    usleep(1000);

  }

  PFATAL("HeXcite: unable to open '%s' for writing", h->oracle_path);
  return -1;

}

static void hexcite_stop_oracle(hexcite_state_t *h) {

  pid_t srv = h->oracle.fsrv_pid;

  afl_fsrv_kill(&h->oracle);
  if (srv > 0) { waitpid(srv, NULL, 0); }  /* make sure it is gone */
  h->oracle_running = 0;

}

static void hexcite_start_oracle(afl_state_t *afl) {

  hexcite_state_t *h = &afl->hexcite;

  /* The shared map is the tracer's; make sure we use the current one. */
  h->oracle.trace_bits = afl->fsrv.trace_bits;
  h->oracle.child_sync_offset = afl->fsrv.child_sync_offset;
  h->oracle.map_size = afl->fsrv.map_size;
  h->oracle.real_map_size = afl->fsrv.real_map_size;

  afl_fsrv_start(&h->oracle, afl->argv, &afl->stop_soon,
                 afl->afl_env.afl_debug_child);
  h->oracle_running = 1;

}

/* Restore the original bytes of every block the tracer just reported as
   covered (non-zero in the shared map) that is still patched. The oracle is
   restarted lazily on its next use. Returns the number of blocks restored. */

static u32 hexcite_unpatch_where(afl_state_t *afl, const u8 *seen, u8 is_virgin) {

  hexcite_state_t *h = &afl->hexcite;
  u32              todo = 0;

  for (u32 i = 1; i < h->map_size; i++) {

    if (h->file_off[i] >= 0 && !h->unpatched[i] &&
        (is_virgin ? seen[i] != 0xff : seen[i] != 0)) {

      ++todo;

    }

  }

  if (!todo) { return 0; }

  /* The file cannot be modified while the oracle is running it. */
  if (h->oracle_running) { hexcite_stop_oracle(h); }

  s32 vfd = open(h->oracle_orig_path, O_RDONLY);
  if (vfd < 0) { PFATAL("HeXcite: unable to open '%s'", h->oracle_orig_path); }
  s32 ofd = hexcite_open_oracle_rw(h);

  u32 done = 0;
  for (u32 i = 1; i < h->map_size; i++) {

    if (h->file_off[i] < 0 || h->unpatched[i] ||
        !(is_virgin ? seen[i] != 0xff : seen[i] != 0)) {

      continue;

    }

    u8 orig[HEXCITE_MAX_MOD_BYTES];
    u8 len = h->mod_len[i];

    if (pread(vfd, orig, len, h->file_off[i]) != len ||
        pwrite(ofd, orig, len, h->file_off[i]) != len) {

      PFATAL("HeXcite: unable to restore block %u", i);

    }

    h->unpatched[i] = 1;
    ++h->blocks_unpatched;
    ++done;

  }

  close(vfd);
  close(ofd);
  return done;

}

/* ---- public interface ------------------------------------------------- */

/* Called once, after the main forkserver is up and the map size is final. */

void hexcite_init(afl_state_t *afl) {

  hexcite_state_t *h = &afl->hexcite;
  char            *orc = getenv("AFL_HEXCITE_ORACLE");
  char            *bbm = getenv("AFL_HEXCITE_BBMAP");

  if (!orc) { return; }
  if (!bbm) {

    FATAL("AFL_HEXCITE_BBMAP (from hexcite-mapper.py) is required together "
          "with AFL_HEXCITE_ORACLE");

  }

  if (afl->non_instrumented_mode || afl->no_forkserver || afl->persistent_mode ||
      afl->fsrv.qemu_mode || afl->fsrv.frida_mode || afl->crash_mode) {

    FATAL("HeXcite needs a plain forkserver target (no -n, persistent, QEMU, "
          "Frida or crash mode)");

  }

  h->enabled = 1;
  h->oracle_orig_path = ck_strdup(orc);
  h->bbmap_path = ck_strdup(bbm);
  h->oracle_path = alloc_printf("%s/hexcite_oracle", afl->out_dir);
  h->map_size = afl->fsrv.map_size;

  ACTF("HeXcite: setting up oracle '%s'...", orc);
  hexcite_copy_file(orc, h->oracle_path, 0777);

  h->file_off = ck_alloc(sizeof(s64) * h->map_size);
  h->mod_len = ck_alloc(h->map_size);
  h->mod_bytes = ck_alloc((size_t)h->map_size * HEXCITE_MAX_MOD_BYTES);
  h->unpatched = ck_alloc(h->map_size);
  for (u32 i = 0; i < h->map_size; i++) { h->file_off[i] = -1; }

  hexcite_phdrs_t ph;
  hexcite_load_phdrs(orc, &ph);

  /* Block map lines: TRACE_ID, BLOCK_ADDR, MOD_ADDR, MOD_LEN, MOD_BYTES */
  FILE *f = fopen(bbm, "r");
  if (!f) { PFATAL("HeXcite: unable to open block map '%s'", bbm); }

  char line[512];
  u32  skipped = 0;
  while (fgets(line, sizeof(line), f)) {

    unsigned int id, modlen;
    unsigned long long block_addr, mod_addr;
    char bytes[256];

    if (line[0] == '#') { continue; }
    if (sscanf(line, "%u, %llx, %llx, %u, %255[^\n]", &id, &block_addr,
               &mod_addr, &modlen, bytes) != 5) {

      continue;

    }

    s64 off = hexcite_va_to_off(&ph, mod_addr);
    if (id == 0 || id >= h->map_size || off < 0 || modlen == 0 ||
        modlen > HEXCITE_MAX_MOD_BYTES) {

      ++skipped;
      continue;

    }

    u8   *dst = h->mod_bytes + (size_t)id * HEXCITE_MAX_MOD_BYTES;
    u32   n = 0;
    char *save = NULL;
    for (char *tok = strtok_r(bytes, " ", &save); tok && n < modlen;
         tok = strtok_r(NULL, " ", &save)) {

      dst[n++] = (u8)strtol(tok, NULL, 16);

    }

    if (n != modlen) { ++skipped; continue; }

    if (h->file_off[id] < 0) { ++h->blocks_total; }
    h->file_off[id] = off;
    h->mod_len[id] = modlen;

  }

  fclose(f);
  ck_free(ph.ph);

  if (!h->blocks_total) { FATAL("HeXcite: no usable blocks in '%s'", bbm); }
  if (skipped) {

    WARNF("HeXcite: skipped %u block map entries (out of range or unmapped)",
          skipped);

  }

  /* Write the interrupt bytes into the working oracle. */
  s32 ofd = hexcite_open_oracle_rw(h);
  for (u32 i = 1; i < h->map_size; i++) {

    if (h->file_off[i] < 0) { continue; }
    u8 len = h->mod_len[i];
    if (pwrite(ofd, h->mod_bytes + (size_t)i * HEXCITE_MAX_MOD_BYTES, len,
               h->file_off[i]) != len) {

      PFATAL("HeXcite: unable to patch block %u", i);

    }

  }

  close(ofd);

  /* The oracle gets its own forkserver, sharing the tracer's trace map. It is
     started lazily, after the seeds have been run on the tracer and the
     blocks they cover have been restored (otherwise it would trap in main()
     before its forkserver handshake). */
  afl_fsrv_init_dup(&h->oracle, &afl->fsrv);
  h->oracle.trace_bits = afl->fsrv.trace_bits;
  h->oracle.child_sync_offset = afl->fsrv.child_sync_offset;
  h->oracle.cs_mode = afl->fsrv.cs_mode;
  h->oracle.target_path = h->oracle_path;

  OKF("HeXcite: %u blocks patched in the oracle '%s'", h->blocks_total,
      h->oracle_path);

}

void hexcite_deinit(afl_state_t *afl) {

  hexcite_state_t *h = &afl->hexcite;
  if (!h->enabled) { return; }

  afl_fsrv_deinit(&h->oracle);
  ck_free(h->file_off);
  ck_free(h->mod_len);
  ck_free(h->mod_bytes);
  ck_free(h->unpatched);
  ck_free(h->oracle_orig_path);
  ck_free(h->oracle_path);
  ck_free(h->bbmap_path);
  h->enabled = 0;

}

/* Run one input. Replaces fuzz_run_target(&afl->fsrv) in common_fuzz_stuff().
   The input has already been written to the test case file. */

fsrv_run_result_t hexcite_run_target(afl_state_t *afl, u32 timeout) {

  hexcite_state_t *h = &afl->hexcite;

  if (unlikely(!h->oracle_running)) {

    /* Everything the seeds (and anything queued so far) covered no longer
       needs a breakpoint. */
    hexcite_unpatch_where(afl, afl->virgin_bits, 1);
    hexcite_start_oracle(afl);

  }

  fsrv_run_result_t fault = fuzz_run_target(afl, &h->oracle, timeout);

  if (afl->stop_soon) { return fault; }

  if (likely(fault != FSRV_RUN_CRASH)) {

    /* OK: nothing new. Timeout/errors: reported as they are. */
    if (fault == FSRV_RUN_OK || fault == FSRV_RUN_TMOUT) {

      ++afl->fsrv.total_execs;

    }

    return fault;

  }

  /* The oracle died. SIGTRAP means it reached an unseen block (a guaranteed
     new-coverage signal); any other signal is either a genuine crash or a
     side effect of patching. Either way the tracer decides. */
  u8 trap = (h->oracle.last_kill_signal == SIGTRAP);

  if (trap) {

    ++h->oracle_intrpts;

  } else {

    ++h->oracle_crashes;

  }

  /* The oracle and the tracer share one stdin file offset. */
  if (afl->fsrv.use_stdin && afl->fsrv.out_fd >= 0) {

    lseek(afl->fsrv.out_fd, 0, SEEK_SET);

  }

  fault = fuzz_run_target(afl, &afl->fsrv, timeout);
  ++h->trace_execs;
  if (fault == FSRV_RUN_TMOUT) { ++h->trace_tmouts; }

  if (trap && fault == FSRV_RUN_OK) {

    /* Diagnostic: the oracle said "new block" but the tracer saw nothing
       unseen (block id collisions, nondeterminism or a mapping error). */
    u8  fresh = 0;
    u8 *tb = afl->fsrv.trace_bits;
    for (u32 i = 1; i < h->map_size; i++) {

      if (tb[i] && afl->virgin_bits[i] == 0xff) { fresh = 1; break; }

    }

    if (!fresh) { ++h->trace_nnbits; }

  }

  return fault;

}

/* A test case with new coverage is about to be queued. The tracer's map is
   still in the shared buffer: restore the blocks it covered. */

void hexcite_on_new_coverage(afl_state_t *afl) {

  hexcite_state_t *h = &afl->hexcite;

  if (hexcite_unpatch_where(afl, afl->fsrv.trace_bits, 0)) {

    ++h->oracle_restarts;  /* the oracle was stopped; it restarts lazily */

  }

}

void hexcite_write_stats(afl_state_t *afl, FILE *f) {

  hexcite_state_t *h = &afl->hexcite;

  fprintf(f,
          "hexcite_blocks    : %u\n"
          "hexcite_unpatched : %u\n"
          "oracle_intrpts    : %llu\n"
          "oracle_execs      : %llu\n"
          "oracle_crashes    : %llu\n"
          "trace_execs       : %llu\n"
          "trace_tmouts      : %llu\n"
          "trace_nnbits      : %llu\n"
          "oracle_restarts   : %llu\n",
          h->blocks_total, h->blocks_unpatched,
          (unsigned long long)h->oracle_intrpts,
          (unsigned long long)h->oracle.total_execs,
          (unsigned long long)h->oracle_crashes,
          (unsigned long long)h->trace_execs,
          (unsigned long long)h->trace_tmouts,
          (unsigned long long)h->trace_nnbits,
          (unsigned long long)h->oracle_restarts);

}

