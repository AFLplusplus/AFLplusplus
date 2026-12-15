/*
   american fuzzy lop++ - HeXcite trap mode oracle helper
   ------------------------------------------------------

   LD_PRELOAD library for the HeXcite oracle (see README.hexcite, trap mode).
   Every basic block of the oracle starts with an interrupt (0xCC). Instead of
   letting the process die at the first one, this library handles SIGTRAP:

     1. work out which block trapped (RIP - 1),
     2. put the original byte back, in this process only,
     3. append the block's address to the hit log shared with afl-fuzz,
     4. resume at the block, so the run carries on and finishes normally.

   afl-fuzz then knows exactly which blocks were reached for the first time
   and restores them in the oracle file. This needs no block id, so it does
   not matter whether several blocks share a trace-map id.

   Environment (set by afl-fuzz):
     AFL_HEXCITE_TRAP_HITS  SysV shared memory id of a struct hexcite_hits
     AFL_HEXCITE_TRAP_ORIG  path of the pristine (unpatched) oracle

   Only static (ET_EXEC) oracles are supported: addresses are the link-time
   virtual addresses. Only async-signal-safe calls are made in the handler.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <ucontext.h>
#include <unistd.h>

#include "hexcite-hits.h"

#define MAX_PH 64

static struct hexcite_hits *hits;
static const uint8_t       *orig;      /* pristine oracle, mapped read-only */
static size_t               orig_len;
static Elf64_Phdr           ph[MAX_PH];
static int                  nph;

/* Which PT_LOAD segment holds this address, or NULL. */
static const Elf64_Phdr *segment_of(uint64_t va) {

  for (int i = 0; i < nph; i++) {

    if (ph[i].p_type == PT_LOAD && va >= ph[i].p_vaddr &&
        va < ph[i].p_vaddr + ph[i].p_filesz) {

      return &ph[i];

    }

  }

  return NULL;

}

static void on_trap(int sig, siginfo_t *si, void *vctx) {

  ucontext_t *uc = (ucontext_t *)vctx;
  uint64_t    addr = (uint64_t)uc->uc_mcontext.gregs[REG_RIP] - 1;
  (void)si;

  const Elf64_Phdr *seg = segment_of(addr);
  uint64_t          off = seg ? seg->p_offset + (addr - seg->p_vaddr) : 0;

  /* Not one of ours (no such block, or the original byte is an int3 too):
     behave as if nobody was listening. */
  if (!seg || off >= orig_len || orig[off] == 0xCC) {

    signal(sig, SIG_DFL);
    raise(sig);
    return;

  }

  volatile uint8_t *p = (volatile uint8_t *)addr;

  if (*p == 0xCC) {

    /* The segment is mapped read+execute: open it for writing briefly. */
    long      pg = sysconf(_SC_PAGESIZE);
    uintptr_t page = (uintptr_t)addr & ~((uintptr_t)pg - 1);
    int       prot = ((seg->p_flags & PF_R) ? PROT_READ : 0) |
                     ((seg->p_flags & PF_X) ? PROT_EXEC : 0);

    if (mprotect((void *)page, pg, prot | PROT_WRITE) != 0) { _exit(70); }
    *p = orig[off];
    mprotect((void *)page, pg, prot);

    uint32_t idx = __atomic_fetch_add(&hits->count, 1, __ATOMIC_RELAXED);
    if (idx < HEXCITE_HITS_CAP) {

      __atomic_store_n(&hits->addr[idx], addr, __ATOMIC_RELEASE);

    }

  }

  /* else: another thread restored it a moment ago; just retry */

  uc->uc_mcontext.gregs[REG_RIP] = (greg_t)addr;

}

/* A thread that has SIGTRAP blocked cannot be rescued: for a synchronous
   signal the kernel then applies the default action and kills the process.
   Some programs block every signal in their worker threads (liblzma does),
   so never let SIGTRAP be blocked. */

static int (*real_pthread_sigmask)(int, const sigset_t *, sigset_t *);
static int (*real_sigprocmask)(int, const sigset_t *, sigset_t *);

int pthread_sigmask(int how, const sigset_t *set, sigset_t *old) {

  sigset_t copy;
  if (!real_pthread_sigmask) {

    real_pthread_sigmask = dlsym(RTLD_NEXT, "pthread_sigmask");

  }

  if (set && (how == SIG_BLOCK || how == SIG_SETMASK)) {

    copy = *set;
    sigdelset(&copy, SIGTRAP);
    set = &copy;

  }

  return real_pthread_sigmask(how, set, old);

}

int sigprocmask(int how, const sigset_t *set, sigset_t *old) {

  sigset_t copy;
  if (!real_sigprocmask) { real_sigprocmask = dlsym(RTLD_NEXT, "sigprocmask"); }

  if (set && (how == SIG_BLOCK || how == SIG_SETMASK)) {

    copy = *set;
    sigdelset(&copy, SIGTRAP);
    set = &copy;

  }

  return real_sigprocmask(how, set, old);

}

__attribute__((constructor(101))) static void hexcite_trap_init(void) {

  const char *shm = getenv("AFL_HEXCITE_TRAP_HITS");
  const char *path = getenv("AFL_HEXCITE_TRAP_ORIG");
  if (!shm || !path) { return; }

  void *m = shmat(atoi(shm), NULL, 0);
  if (m == (void *)-1) { return; }
  hits = (struct hexcite_hits *)m;

  int fd = open(path, O_RDONLY);
  if (fd < 0) { return; }

  struct stat st;
  Elf64_Ehdr  eh;
  if (fstat(fd, &st) != 0 || pread(fd, &eh, sizeof(eh), 0) != sizeof(eh) ||
      memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_type != ET_EXEC ||
      eh.e_phnum == 0 || eh.e_phnum > MAX_PH ||
      pread(fd, ph, sizeof(Elf64_Phdr) * eh.e_phnum, eh.e_phoff) !=
          (ssize_t)(sizeof(Elf64_Phdr) * eh.e_phnum)) {

    close(fd);
    return;

  }

  nph = eh.e_phnum;
  void *o = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (o == MAP_FAILED) { return; }
  orig = (const uint8_t *)o;
  orig_len = st.st_size;

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = on_trap;
  sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_NODEFER;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTRAP, &sa, NULL);

}
