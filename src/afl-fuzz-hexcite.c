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

#if defined(__linux__) && defined(__x86_64__)

  #include <elf.h>
  #include <sys/shm.h>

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
  u16         type;

} hexcite_phdrs_t;

static void hexcite_load_phdrs(const char *path, hexcite_phdrs_t *p) {

  Elf64_Ehdr eh;
  p->ph = NULL;
  p->n = 0;

  FILE *f = fopen(path, "rb");
  if (!f) { PFATAL("HeXcite: unable to open '%s'", path); }

  if (fread(&eh, sizeof(eh), 1, f) != 1 ||
      memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
      eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_phnum == 0) {

    FATAL("HeXcite: '%s' is not a 64-bit ELF executable", path);

  }

  p->ph = ck_alloc(sizeof(Elf64_Phdr) * eh.e_phnum);
  if (fseek(f, eh.e_phoff, SEEK_SET) != 0 ||
      fread(p->ph, sizeof(Elf64_Phdr), eh.e_phnum, f) != eh.e_phnum) {

    FATAL("HeXcite: unable to read program headers of '%s'", path);

  }

  p->n = eh.e_phnum;
  p->type = eh.e_type;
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
  if (srv > 0) { waitpid(srv, NULL, 0); }           /* make sure it is gone */
  h->oracle_running = 0;

}

static void hexcite_start_oracle(afl_state_t *afl) {

  hexcite_state_t *h = &afl->hexcite;

  if (afl->stop_soon) { return; }

  /* The shared map is the tracer's; make sure we use the current one. */
  h->oracle.trace_bits = afl->fsrv.trace_bits;
  h->oracle.child_sync_offset = afl->fsrv.child_sync_offset;
  h->oracle.map_size = afl->fsrv.map_size;
  h->oracle.real_map_size = afl->fsrv.real_map_size;

  char *old_preload = NULL;

  if (h->trap_mode) {

    /* Only the oracle gets the library: set the environment around its start
       and put it back, so the tracer's forkservers never see it. */
    char *cur = getenv("LD_PRELOAD");
    old_preload = cur ? ck_strdup(cur) : NULL;
    char *both = cur ? alloc_printf("%s:%s", h->trap_lib, cur)
                     : alloc_printf("%s", h->trap_lib);
    char *shmid = alloc_printf("%d", h->hits_shmid);
    setenv("LD_PRELOAD", both, 1);
    setenv("AFL_HEXCITE_TRAP_HITS", shmid, 1);
    setenv("AFL_HEXCITE_TRAP_ORIG", h->oracle_orig_path, 1);
    ck_free(both);
    ck_free(shmid);

  }

  /* The oracle never writes coverage, so the map size it reports (the
     default, if it only has a forkserver) is irrelevant; do not reject it for
     being larger than the tracer's map. */
  h->oracle.map_size = 1U << 30;
  afl_fsrv_start(&h->oracle, afl->argv, &afl->stop_soon,
                 afl->afl_env.afl_debug_child);
  h->oracle.map_size = afl->fsrv.map_size;
  h->oracle.real_map_size = afl->fsrv.real_map_size;
  h->oracle_running = !afl->stop_soon;

  if (h->trap_mode) {

    if (old_preload) {

      setenv("LD_PRELOAD", old_preload, 1);
      ck_free(old_preload);

    } else {

      unsetenv("LD_PRELOAD");

    }

    unsetenv("AFL_HEXCITE_TRAP_HITS");
    unsetenv("AFL_HEXCITE_TRAP_ORIG");

  }

}

/* Restore the original bytes of every block the tracer just reported as
   covered (non-zero in the shared map) that is still patched. The oracle is
   restarted lazily on its next use. Returns the number of blocks restored. */

static u32 hexcite_unpatch_where(afl_state_t *afl, const u8 *seen,
                                 u8 is_virgin) {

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

/* ---- blocks that run before the forkserver ---------------------------- */

/* Code that runs before the oracle's forkserver is up (constructors, the
   start of main) cannot be allowed to trap: the oracle would die before its
   handshake. The tracer cannot tell us about those blocks: afl-fuzz clears the
   map before every run, and they run once, in the forkserver parent. So find
   them empirically. hexcite_probe_oracle() starts the oracle with just the
   forkserver handshake and says whether it came up; if the fully patched
   oracle does not, the patched set is bisected to find the blocks responsible
   and they are restored for good. */

/* Make the file hold interrupts exactly for the blocks in want[] (among those
   not already restored for good); only differences are written. */

static void hexcite_set_patched(hexcite_state_t *h, s32 fd, const u8 *want,
                                u8 *cur) {

  s32 vfd = open(h->oracle_orig_path, O_RDONLY);
  if (vfd < 0) { PFATAL("HeXcite: unable to open '%s'", h->oracle_orig_path); }

  for (u32 i = 1; i < h->map_size; i++) {

    if (h->file_off[i] < 0 || h->unpatched[i] || want[i] == cur[i]) {

      continue;

    }

    u8 buf[HEXCITE_MAX_MOD_BYTES];
    u8 len = h->mod_len[i];
    if (want[i]) {

      memcpy(buf, h->mod_bytes + (size_t)i * HEXCITE_MAX_MOD_BYTES, len);

    } else if (pread(vfd, buf, len, h->file_off[i]) != len) {

      PFATAL("HeXcite: unable to read original bytes of block %u", i);

    }

    if (pwrite(fd, buf, len, h->file_off[i]) != len) {

      PFATAL("HeXcite: unable to write block %u", i);

    }

    cur[i] = want[i];

  }

  close(vfd);

}

/* 1 = the oracle reached its forkserver handshake. */

static int hexcite_probe_oracle(afl_state_t *afl, s32 *wfd) {

  hexcite_state_t *h = &afl->hexcite;
  int              ctl[2], st[2], ok = 0;

  /* A file open for writing cannot be executed (ETXTBSY). */
  close(*wfd);

  if (pipe(ctl) || pipe(st)) { PFATAL("HeXcite: pipe() failed"); }

  pid_t pid = fork();
  if (pid < 0) { PFATAL("HeXcite: fork() failed"); }

  if (!pid) {

    s32 devnull = open("/dev/null", O_RDWR);
    dup2(devnull, 0);
    dup2(devnull, 1);
    dup2(devnull, 2);
    dup2(ctl[0], FORKSRV_FD);
    dup2(st[1], FORKSRV_FD + 1);
    for (int fd = FORKSRV_FD + 2; fd < 1024; fd++) {

      close(fd);

    }

    execv(h->oracle_path, afl->argv);
    _exit(127);

  }

  close(ctl[0]);
  close(st[1]);

  /* Wait up to 5s for the 4-byte hello, or for the child to die. */
  u32 hello = 0;
  for (u32 waited = 0; waited < 5000 && !ok; waited += 5) {

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(st[0], &rfds);
    struct timeval tv = {0, 5000};
    if (select(st[0] + 1, &rfds, NULL, NULL, &tv) > 0) {

      ok = (read(st[0], &hello, 4) == 4);
      break;

    }

  }

  kill(pid, SIGKILL);
  waitpid(pid, NULL, 0);
  close(ctl[1]);
  close(st[0]);

  *wfd = hexcite_open_oracle_rw(h);
  return ok;

}

static void hexcite_bisect_startup(afl_state_t *afl, s32 *fdp, u32 *ids, u32 n,
                                   u8 *want, u8 *cur) {

  hexcite_state_t *h = &afl->hexcite;
  if (!n) { return; }

  memset(want, 0, h->map_size);
  for (u32 k = 0; k < n; k++) {

    want[ids[k]] = 1;

  }

  hexcite_set_patched(h, *fdp, want, cur);

  if (hexcite_probe_oracle(afl, fdp)) { return; }

  if (n == 1) {

    /* this block runs before the forkserver: never patch it */
    h->unpatched[ids[0]] = 1;
    ++h->blocks_unpatched;
    ++h->blocks_startup;
    cur[ids[0]] = 0;
    s32 vfd = open(h->oracle_orig_path, O_RDONLY);
    u8  orig[HEXCITE_MAX_MOD_BYTES];
    if (vfd < 0 ||
        pread(vfd, orig, h->mod_len[ids[0]], h->file_off[ids[0]]) !=
            h->mod_len[ids[0]] ||
        pwrite(*fdp, orig, h->mod_len[ids[0]], h->file_off[ids[0]]) !=
            h->mod_len[ids[0]]) {

      PFATAL("HeXcite: unable to restore startup block %u", ids[0]);

    }

    close(vfd);
    return;

  }

  hexcite_bisect_startup(afl, fdp, ids, n / 2, want, cur);
  hexcite_bisect_startup(afl, fdp, ids + n / 2, n - n / 2, want, cur);

}

static void hexcite_find_startup_blocks(afl_state_t *afl) {

  hexcite_state_t *h = &afl->hexcite;
  u32              n = 0;
  u32             *ids = ck_alloc(sizeof(u32) * h->map_size);
  u8              *want = ck_alloc(h->map_size);
  u8              *cur = ck_alloc(h->map_size);

  /* the file currently holds an interrupt for every block not yet restored */
  for (u32 i = 1; i < h->map_size; i++) {

    if (h->file_off[i] < 0) { continue; }
    cur[i] = !h->unpatched[i];
    if (cur[i]) { ids[n++] = i; }

  }

  s32 fd = hexcite_open_oracle_rw(h);

  /* sanity: with nothing patched the oracle must start at all */
  memset(want, 0, h->map_size);
  hexcite_set_patched(h, fd, want, cur);
  if (!hexcite_probe_oracle(afl, &fd)) {

    FATAL(
        "HeXcite: the oracle '%s' does not reach its forkserver even with "
        "no blocks patched; it must be a zafl.sh -f build",
        h->oracle_orig_path);

  }

  hexcite_bisect_startup(afl, &fd, ids, n, want, cur);

  /* leave the file with every remaining candidate patched */
  memset(want, 0, h->map_size);
  for (u32 k = 0; k < n; k++) {

    want[ids[k]] = !h->unpatched[ids[k]];

  }

  hexcite_set_patched(h, fd, want, cur);

  close(fd);
  ck_free(ids);
  ck_free(want);
  ck_free(cur);

  if (h->blocks_startup) {

    OKF("HeXcite: %u blocks run before the oracle's forkserver and stay "
        "unpatched",
        h->blocks_startup);

  }

}

/* ---- trap mode -------------------------------------------------------- */

static int hexcite_addr_cmp(const void *a, const void *b) {

  u64 x = ((const struct hexcite_addr *)a)->addr;
  u64 y = ((const struct hexcite_addr *)b)->addr;
  return x < y ? -1 : x > y;

}

/* Read the hits logged by the oracle since the last call and mark the blocks
   they name as pending. The log only grows, so nothing needs resetting. */

static void hexcite_trap_collect(hexcite_state_t *h) {

  u32 cnt = __atomic_load_n(&h->hits->count, __ATOMIC_ACQUIRE);
  if (cnt > HEXCITE_HITS_CAP) { cnt = HEXCITE_HITS_CAP; }

  for (; h->hits_consumed < cnt; h->hits_consumed++) {

    u64 va =
        __atomic_load_n(&h->hits->addr[h->hits_consumed], __ATOMIC_ACQUIRE);
    if (!va) { continue; }          /* the process died before it stored it */

    struct hexcite_addr  key = {va, 0};
    struct hexcite_addr *e = bsearch(&key, h->by_addr, h->blocks_total,
                                     sizeof(key), hexcite_addr_cmp);

    if (!e) {

      ++h->trap_stray;
      continue;

    }

    if (!h->unpatched[e->idx] && !h->pending[e->idx]) {

      h->pending[e->idx] = 1;
      ++h->pending_count;

    }

  }

}

/* Restore the original bytes of every pending block in the oracle file. The
   oracle is stopped (restarted lazily). Returns the number of blocks. */

static u32 hexcite_trap_apply(hexcite_state_t *h) {

  u32 done = 0;
  if (!h->pending_count) { return 0; }

  if (h->oracle_running) { hexcite_stop_oracle(h); }

  s32 vfd = open(h->oracle_orig_path, O_RDONLY);
  if (vfd < 0) { PFATAL("HeXcite: unable to open '%s'", h->oracle_orig_path); }
  s32 ofd = hexcite_open_oracle_rw(h);

  for (u32 i = 1; i < h->nidx; i++) {

    if (!h->pending[i]) { continue; }

    u8 orig[HEXCITE_MAX_MOD_BYTES];
    u8 len = h->mod_len[i];

    if (pread(vfd, orig, len, h->file_off[i]) != len ||
        pwrite(ofd, orig, len, h->file_off[i]) != len) {

      PFATAL("HeXcite: unable to restore block %u", i);

    }

    h->pending[i] = 0;
    h->unpatched[i] = 1;
    ++h->blocks_unpatched;
    ++done;

  }

  close(vfd);
  close(ofd);
  h->pending_count = 0;
  h->trap_hits += done;
  ++h->oracle_restarts;
  return done;

}

/* Start the oracle. Blocks reached before its forkserver handshake (startup
   code) are logged by the parent; restore them and start again until a start
   is quiet, so they cost nothing later. */

static void hexcite_trap_start(afl_state_t *afl) {

  hexcite_state_t *h = &afl->hexcite;

  for (u32 tries = 0; tries < 16; tries++) {

    hexcite_start_oracle(afl);
    if (afl->stop_soon) { return; }
    hexcite_trap_collect(h);
    if (!h->pending_count) { return; }
    hexcite_trap_apply(h);

  }

  hexcite_start_oracle(afl);

}

/* The seeds (and anything else already queued) are not new. Run each of them
   once through the oracle so the blocks they reach are restored before the
   first mutated input is judged, then put the current input back. */

static void hexcite_trap_warmup(afl_state_t *afl, u8 *cur_buf, u32 cur_len,
                                u32 timeout) {

  hexcite_state_t *h = &afl->hexcite;

  hexcite_trap_start(afl);

  for (u32 i = 0; i < afl->queued_items && !afl->stop_soon; i++) {

    struct queue_entry *q = afl->queue_buf[i];
    if (q->disabled) { continue; }

    u8 *buf = queue_testcase_get(afl, q);
    if (write_to_testcase(afl, (void **)&buf, q->len, 0) == 0) { continue; }
    fuzz_run_target(afl, &h->oracle, timeout);
    hexcite_trap_collect(h);

  }

  hexcite_trap_apply(h);
  h->trap_hits = 0;        /* not discoveries; they are the seeds' coverage */
  hexcite_trap_start(afl);

  write_to_testcase(afl, (void **)&cur_buf, cur_len, 0);

}

/* ---- public interface ------------------------------------------------- */

/* Called once, after the main forkserver is up and the map size is final. */

/* Block map straight from the oracle ELF. clang emits the address of every
   basic block in an SHT_LLVM_BB_ADDR_MAP section when it is run with
   -fbasic-block-address-map. The section is not loaded, so it costs nothing at
   runtime. Only the layout written by clang 21 (version 3, with or without the
   call-site offsets feature) is understood; anything else is rejected rather
   than guessed at.
   Writes rows in the hexcite-mapper.py format so the regular loader is used:
   index, block address, patched address, 1, the interrupt byte. */

  #define HEXCITE_BB_ADDR_MAP_VERSION 3
  #define HEXCITE_BBAM_CALLSITES 0x20   /* "CallsiteEndOffsets" feature bit */

static u64 hexcite_uleb(const u8 *d, u64 len, u64 *pos) {

  u64 v = 0;
  u32 shift = 0;
  while (*pos < len) {

    u8 b = d[(*pos)++];
    if (shift < 64) { v |= (u64)(b & 0x7f) << shift; }
    shift += 7;
    if (!(b & 0x80)) { return v; }

  }

  FATAL("HeXcite: truncated .llvm_bb_addr_map");
  return 0;

}

static u32 hexcite_bbmap_from_elf(const char *orc, const char *out_path) {

  Elf64_Ehdr eh;
  FILE      *f = fopen(orc, "rb");
  if (!f) { PFATAL("HeXcite: unable to open '%s'", orc); }
  if (fread(&eh, sizeof(eh), 1, f) != 1 ||
      memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
      eh.e_ident[EI_CLASS] != ELFCLASS64 || !eh.e_shnum ||
      eh.e_shstrndx >= eh.e_shnum) {

    FATAL("HeXcite: '%s' is not a 64-bit ELF with section headers", orc);

  }

  Elf64_Shdr *sh = ck_alloc(sizeof(Elf64_Shdr) * eh.e_shnum);
  if (fseek(f, eh.e_shoff, SEEK_SET) != 0 ||
      fread(sh, sizeof(Elf64_Shdr), eh.e_shnum, f) != eh.e_shnum) {

    FATAL("HeXcite: unable to read section headers of '%s'", orc);

  }

  Elf64_Shdr *strs = &sh[eh.e_shstrndx];
  char       *names = ck_alloc(strs->sh_size + 1);
  if (fseek(f, strs->sh_offset, SEEK_SET) != 0 ||
      fread(names, 1, strs->sh_size, f) != strs->sh_size) {

    FATAL("HeXcite: unable to read section names of '%s'", orc);

  }

  Elf64_Shdr *map = NULL;
  for (int i = 0; i < eh.e_shnum; i++) {

    if (sh[i].sh_name < strs->sh_size &&
        !strcmp(names + sh[i].sh_name, ".llvm_bb_addr_map")) {

      map = &sh[i];
      break;

    }

  }

  if (!map) {

    FATAL(
        "HeXcite: '%s' has no .llvm_bb_addr_map section. Build the oracle with "
        "clang -fbasic-block-address-map (clang 19 or newer), or pass "
        "AFL_HEXCITE_BBMAP.",
        orc);

  }

  u8 *d = ck_alloc(map->sh_size + 1);
  if (fseek(f, map->sh_offset, SEEK_SET) != 0 ||
      fread(d, 1, map->sh_size, f) != map->sh_size) {

    FATAL("HeXcite: unable to read .llvm_bb_addr_map of '%s'", orc);

  }

  fclose(f);

  hexcite_phdrs_t ph;
  hexcite_load_phdrs(orc, &ph);
  if (ph.type != ET_EXEC) {

    FATAL(
        "HeXcite needs a non-PIE oracle (ET_EXEC); '%s' is not. Link it with "
        "-no-pie.",
        orc);

  }

  FILE *out = fopen(out_path, "w");
  if (!out) { PFATAL("HeXcite: unable to create '%s'", out_path); }

  u64 pos = 0, len = map->sh_size;
  u32 rows = 0, skipped = 0;
  while (pos < len) {

    if (len - pos < 10) { FATAL("HeXcite: truncated .llvm_bb_addr_map"); }
    u8 version = d[pos++];
    u8 feature = d[pos++];
    if (version != HEXCITE_BB_ADDR_MAP_VERSION ||
        (feature & ~HEXCITE_BBAM_CALLSITES)) {

      FATAL(
          "HeXcite: unsupported .llvm_bb_addr_map (version %u, features 0x%x). "
          "Only version %u, as written by clang 21 with plain "
          "-fbasic-block-address-map (no PGO or basic-block-sections), is "
          "understood; or pass AFL_HEXCITE_BBMAP.",
          version, feature, HEXCITE_BB_ADDR_MAP_VERSION);

    }

    u64 func;
    memcpy(&func, d + pos, 8);
    pos += 8;
    u64 nbb = hexcite_uleb(d, len, &pos);
    u64 prev_end = 0;
    for (u64 i = 0; i < nbb; i++) {

      hexcite_uleb(d, len, &pos);                                     /* id */
      u64 off = prev_end + hexcite_uleb(d, len, &pos);
      u64 size = 0;
      if (feature & HEXCITE_BBAM_CALLSITES) {

        /* the block is split at its calls: the size is the sum of the
           call-end deltas plus the remainder that follows */
        u64 ncs = hexcite_uleb(d, len, &pos);
        for (u64 c = 0; c < ncs; c++) {

          size += hexcite_uleb(d, len, &pos);

        }

      }

      size += hexcite_uleb(d, len, &pos);
      hexcite_uleb(d, len, &pos);                               /* metadata */
      prev_end = off + size;
      if (!size) { continue; }                    /* empty: no code to trap */

      u64 va = func + off;
      if (hexcite_va_to_off(&ph, va) < 0) {

        ++skipped;
        continue;

      }

      /* the byte written is an interrupt; the original is restored from the
         pristine oracle */
      fprintf(out, "%u, %llx, %llx, 1, cc\n", ++rows, (unsigned long long)va,
              (unsigned long long)va);

    }

  }

  fclose(out);
  ck_free(ph.ph);
  ck_free(d);
  ck_free(names);
  ck_free(sh);
  if (skipped) {

    WARNF("HeXcite: %u basic blocks are not backed by the oracle file",
          skipped);

  }

  return rows;

}

void hexcite_init(afl_state_t *afl) {

  hexcite_state_t *h = &afl->hexcite;
  char            *orc = getenv("AFL_HEXCITE_ORACLE");
  char            *bbm = getenv("AFL_HEXCITE_BBMAP");

  if (!orc) { return; }

  if (afl->non_instrumented_mode || afl->no_forkserver ||
      afl->persistent_mode || afl->fsrv.qemu_mode || afl->fsrv.frida_mode ||
      afl->crash_mode) {

    FATAL(
        "HeXcite needs a plain forkserver target (no -n, persistent, QEMU, "
        "Frida or crash mode)");

  }

  char *mode = getenv("AFL_HEXCITE_MODE");
  if (mode && !strcmp(mode, "trap")) {

    h->trap_mode = 1;

  } else if (mode && strcmp(mode, "id")) {

    FATAL("AFL_HEXCITE_MODE must be 'id' (default) or 'trap'");

  }

  if (!bbm) {

    /* No block map given: take the blocks from the clang-built oracle */
    if (!h->trap_mode) {

      FATAL(
          "id mode needs AFL_HEXCITE_BBMAP (from hexcite-mapper.py). Without "
          "a block map, use AFL_HEXCITE_MODE=trap with an oracle built by "
          "clang -fbasic-block-address-map.");

    }

    bbm = alloc_printf("%s/hexcite_bbmap", afl->out_dir);
    u32 n = hexcite_bbmap_from_elf(orc, bbm);
    OKF("HeXcite: %u basic blocks read from the oracle's .llvm_bb_addr_map", n);

  }

  h->enabled = 1;
  h->oracle_orig_path = ck_strdup(orc);
  h->bbmap_path = ck_strdup(bbm);
  h->oracle_path = alloc_printf("%s/hexcite_oracle", afl->out_dir);
  h->map_size = afl->fsrv.map_size;

  ACTF("HeXcite: setting up oracle '%s' (%s mode)...", orc,
       h->trap_mode ? "trap" : "id");
  hexcite_copy_file(orc, h->oracle_path, 0777);

  /* Block map lines: TRACE_ID, BLOCK_ADDR, MOD_ADDR, MOD_LEN, MOD_BYTES */
  FILE *f = fopen(bbm, "r");
  if (!f) { PFATAL("HeXcite: unable to open block map '%s'", bbm); }

  char line[512];

  /* The per-block arrays are indexed by trace-map id in id mode. In trap mode
     the id is not used, so a block's index is its row in the map. */
  h->nidx = h->map_size;
  if (h->trap_mode) {

    u32 rows = 0;
    while (fgets(line, sizeof(line), f)) {

      rows += (line[0] != '#');

    }

    rewind(f);
    h->nidx = rows + 1;

  }

  h->file_off = ck_alloc(sizeof(s64) * h->nidx);
  h->mod_len = ck_alloc(h->nidx);
  h->mod_bytes = ck_alloc((size_t)h->nidx * HEXCITE_MAX_MOD_BYTES);
  h->unpatched = ck_alloc(h->nidx);
  if (h->trap_mode) { h->block_va = ck_alloc(sizeof(u64) * h->nidx); }
  for (u32 i = 0; i < h->nidx; i++) {

    h->file_off[i] = -1;

  }

  hexcite_phdrs_t ph;
  hexcite_load_phdrs(orc, &ph);

  if (h->trap_mode && ph.type != ET_EXEC) {

    FATAL("HeXcite trap mode needs a non-PIE oracle (ET_EXEC); '%s' is not",
          orc);

  }

  u32 skipped = 0, shared_ids = 0, next_idx = 1;
  while (fgets(line, sizeof(line), f)) {

    unsigned int       id, modlen;
    unsigned long long block_addr, mod_addr;
    char               bytes[256];

    if (line[0] == '#') { continue; }
    if (sscanf(line, "%u, %llx, %llx, %u, %255[^\n]", &id, &block_addr,
               &mod_addr, &modlen, bytes) != 5) {

      continue;

    }

    s64 off = hexcite_va_to_off(&ph, mod_addr);
    if (h->trap_mode) { id = next_idx; }
    if (id == 0 || id >= h->nidx || off < 0 || modlen == 0 ||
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

    if (n != modlen) {

      ++skipped;
      continue;

    }

    if (h->file_off[id] < 0) {

      ++h->blocks_total;

    } else {

      ++shared_ids;          /* id mode: another block already owns this id */

    }

    h->file_off[id] = off;
    h->mod_len[id] = modlen;
    if (h->trap_mode) { h->block_va[id] = mod_addr; }
    if (h->trap_mode) { ++next_idx; }

  }

  fclose(f);
  ck_free(ph.ph);

  if (!h->blocks_total) { FATAL("HeXcite: no usable blocks in '%s'", bbm); }
  if (shared_ids) {

    FATAL(
        "HeXcite: %u blocks in '%s' share a trace-map id with another "
        "block, so id mode would patch the wrong blocks. Rewrite with a "
        "larger zafl.sh -Z (and AFL_MAP_SIZE), or use AFL_HEXCITE_MODE=trap.",
        shared_ids, bbm);

  }

  if (skipped) {

    WARNF("HeXcite: skipped %u block map entries (out of range or unmapped)",
          skipped);

  }

  /* Write the interrupt bytes into the working oracle. */
  s32 ofd = hexcite_open_oracle_rw(h);
  for (u32 i = 1; i < h->nidx; i++) {

    if (h->file_off[i] < 0) { continue; }
    u8 len = h->mod_len[i];
    if (pwrite(ofd, h->mod_bytes + (size_t)i * HEXCITE_MAX_MOD_BYTES, len,
               h->file_off[i]) != len) {

      PFATAL("HeXcite: unable to patch block %u", i);

    }

  }

  close(ofd);

  if (h->trap_mode) {

    h->pending = ck_alloc(h->nidx);
    h->by_addr = ck_alloc(sizeof(struct hexcite_addr) * h->blocks_total);

    /* sorted block addresses, for finding which block a logged hit is */
    u32 n = 0;
    for (u32 i = 1; i < h->nidx; i++) {

      if (h->file_off[i] < 0) { continue; }
      h->by_addr[n].addr = h->block_va[i];
      h->by_addr[n].idx = i;
      ++n;

    }

    qsort(h->by_addr, n, sizeof(struct hexcite_addr), hexcite_addr_cmp);

    h->hits_shmid = shmget(IPC_PRIVATE, sizeof(struct hexcite_hits),
                           IPC_CREAT | IPC_EXCL | 0600);
    if (h->hits_shmid < 0) { PFATAL("HeXcite: shmget() failed"); }
    h->hits = shmat(h->hits_shmid, NULL, 0);
    if (h->hits == (void *)-1) { PFATAL("HeXcite: shmat() failed"); }

    char *lib = getenv("AFL_HEXCITE_TRAP_LIB");
    if (lib) {

      h->trap_lib = ck_strdup(lib);

    } else {

      char    self[4096];
      ssize_t l = readlink("/proc/self/exe", self, sizeof(self) - 1);
      if (l <= 0) { FATAL("HeXcite: set AFL_HEXCITE_TRAP_LIB"); }
      self[l] = 0;
      char *slash = strrchr(self, '/');
      if (slash) { *slash = 0; }
      h->trap_lib = alloc_printf("%s/libhexcite_trap.so", self);

    }

    if (access(h->trap_lib, R_OK)) {

      FATAL(
          "HeXcite trap mode: cannot read '%s' (build it with make, or set "
          "AFL_HEXCITE_TRAP_LIB)",
          h->trap_lib);

    }

  }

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
  if (h->trap_mode) {

    shmdt(h->hits);
    shmctl(h->hits_shmid, IPC_RMID, NULL);
    ck_free(h->by_addr);
    ck_free(h->block_va);
    ck_free(h->pending);
    ck_free(h->trap_lib);

  }

  ck_free(h->oracle_orig_path);
  ck_free(h->oracle_path);
  ck_free(h->bbmap_path);
  h->enabled = 0;

}

/* Run one input. Replaces fuzz_run_target(&afl->fsrv) in common_fuzz_stuff().
   The input has already been written to the test case file. */

fsrv_run_result_t hexcite_run_target(afl_state_t *afl, u8 *buf, u32 len,
                                     u32 timeout) {

  hexcite_state_t *h = &afl->hexcite;
  u32              new_blocks = 0;

  h->force_save = 0;

  if (h->trap_mode) {

    if (unlikely(!h->warmed)) {

      h->warmed = 1;
      hexcite_trap_warmup(afl, buf, len, timeout);

    }

    if (unlikely(!h->oracle_running)) { hexcite_trap_start(afl); }

  } else if (unlikely(!h->oracle_running)) {

    /* Everything the seeds (and anything queued so far) covered no longer
       needs a breakpoint. */
    hexcite_unpatch_where(afl, afl->virgin_bits, 1);

    if (!h->startup_checked) {

      h->startup_checked = 1;
      hexcite_find_startup_blocks(afl);

    }

    hexcite_start_oracle(afl);

  }

  if (afl->stop_soon) { return FSRV_RUN_OK; }

  fsrv_run_result_t fault = fuzz_run_target(afl, &h->oracle, timeout);

  if (afl->stop_soon) { return fault; }

  if (h->trap_mode) {

    /* The oracle logged the blocks it reached for the first time; the run
       itself went on to a normal end. Restore them now, so nothing else
       re-reaches them, and keep this input whatever the tracer says. */
    hexcite_trap_collect(h);
    new_blocks = hexcite_trap_apply(h);
    if (new_blocks) { ++h->oracle_intrpts; }
    h->force_save = new_blocks != 0;

  }

  if (unlikely(h->trap_mode && fault == FSRV_RUN_CRASH &&
               h->oracle.last_kill_signal == SIGTRAP)) {

    /* The library could not take the trap (the program replaced the handler
       or the signal was blocked another way). The block stays patched. */
    if (!h->trap_unhandled++) {

      WARNF(
          "HeXcite trap mode: the oracle died of an unhandled SIGTRAP; "
          "that block cannot be restored");

    }

  }

  if (likely(fault != FSRV_RUN_CRASH && !new_blocks)) {

    /* OK: nothing new. Timeout/errors: reported as they are. */
    if (fault == FSRV_RUN_OK || fault == FSRV_RUN_TMOUT) {

      ++afl->fsrv.total_execs;

    }

    return fault;

  }

  /* Id mode: the oracle died; SIGTRAP means it reached an unseen block (a
     guaranteed new-coverage signal); any other signal is either a genuine
     crash or a side effect of patching. Either way the tracer decides.
     Trap mode: it ran to the end; the tracer is only needed for the map. */
  u8 trap = !h->trap_mode && (h->oracle.last_kill_signal == SIGTRAP);

  if (trap) {

    ++h->oracle_intrpts;

  } else if (fault == FSRV_RUN_CRASH) {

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

      if (tb[i] && afl->virgin_bits[i] == 0xff) {

        fresh = 1;
        break;

      }

    }

    if (!fresh) { ++h->trace_nnbits; }

  }

  return fault;

}

/* A test case with new coverage is about to be queued. The tracer's map is
   still in the shared buffer: restore the blocks it covered. */

void hexcite_on_new_coverage(afl_state_t *afl) {

  hexcite_state_t *h = &afl->hexcite;

  if (h->trap_mode) { return; }      /* already restored when they were hit */

  if (hexcite_unpatch_where(afl, afl->fsrv.trace_bits, 0)) {

    ++h->oracle_restarts;     /* the oracle was stopped; it restarts lazily */

  }

}

void hexcite_write_stats(afl_state_t *afl, FILE *f) {

  hexcite_state_t *h = &afl->hexcite;

  fprintf(
      f,
      "hexcite_blocks    : %u\n"
      "hexcite_unpatched : %u\n"
      "hexcite_startup   : %u\n"
      "oracle_intrpts    : %llu\n"
      "oracle_execs      : %llu\n"
      "oracle_crashes    : %llu\n"
      "trace_execs       : %llu\n"
      "trace_tmouts      : %llu\n"
      "trace_nnbits      : %llu\n"
      "oracle_restarts   : %llu\n"
      "hexcite_mode      : %s\n"
      "trap_hits         : %llu\n"
      "trap_stray        : %llu\n"
      "trap_unhandled    : %llu\n",
      h->blocks_total, h->blocks_unpatched, h->blocks_startup,
      (unsigned long long)h->oracle_intrpts,
      (unsigned long long)h->oracle.total_execs,
      (unsigned long long)h->oracle_crashes, (unsigned long long)h->trace_execs,
      (unsigned long long)h->trace_tmouts, (unsigned long long)h->trace_nnbits,
      (unsigned long long)h->oracle_restarts, h->trap_mode ? "trap" : "id",
      (unsigned long long)h->trap_hits, (unsigned long long)h->trap_stray,
      (unsigned long long)h->trap_unhandled);

}

#else

/* HeXcite needs ELF, x86-64 int3 patching and the Linux ucontext layout. */

void hexcite_init(afl_state_t *afl) {

  if (getenv("AFL_HEXCITE_ORACLE")) {

    FATAL("HeXcite is only supported on Linux x86_64");

  }

}

void hexcite_deinit(afl_state_t *afl) {

  (void)afl;

}

fsrv_run_result_t hexcite_run_target(afl_state_t *afl, u8 *mem, u32 len,
                                     u32 tmout) {

  (void)afl;
  (void)mem;
  (void)len;
  (void)tmout;
  return FSRV_RUN_ERROR;

}

void hexcite_on_new_coverage(afl_state_t *afl) {

  (void)afl;

}

void hexcite_write_stats(afl_state_t *afl, FILE *f) {

  (void)afl;
  (void)f;

}

#endif

