# HeXcite support

[HeXcite](https://github.com/FoRTE-Research/HeXcite) (Nagy et al., ACM CCS 2021,
*Same Coverage, Less Bloat*) accelerates binary-only fuzzing with
*coverage-preserving coverage-guided tracing*. Two [ZAFL](https://git.zephyr-software.com/opensrc/zafl)
rewrites of the target are used:

* **oracle** (`zafl.sh -f`): forkserver only. The first byte of every basic block
  is overwritten with `0xCC`, so an input only stops it (SIGTRAP) when it reaches
  a block that has not been seen before. This is the fast path.
* **tracer** (`zafl.sh -u`): block-coverage instrumentation. Inputs that trap the
  oracle are re-run on the tracer, and if they are interesting the blocks they
  reached are un-patched in the oracle (which is restarted).

The tracer is the normal afl-fuzz target (the binary on the command line).

## Usage

```
zafl.sh target oracle.zafl -t oracleDir -f
zafl.sh target tracer.zafl -t tracerDir -u
hexcite-mapper.py oracleDir tracerDir bbmap mapLog     # from the HeXcite repo

AFL_HEXCITE_ORACLE=oracleDir/c.out AFL_HEXCITE_BBMAP=bbmap \
  afl-fuzz -i in -o out -- tracerDir/c.out @@
```

* `AFL_HEXCITE_ORACLE` - the oracle binary (a patched copy is made in the output directory).
* `AFL_HEXCITE_BBMAP` - the block map written by `hexcite-mapper.py`.

Requirements: 64-bit non-PIE x86-64 ELF, a plain forkserver target (no persistent mode,
QEMU, Frida or `-n`), and `core_pattern` set to `core` (an external core handler makes
every oracle SIGTRAP look like a timeout). Use a map large enough for the target's block count.

## Statistics

`fuzzer_stats` gains `hexcite_blocks`, `hexcite_unpatched`, `oracle_intrpts`,
`oracle_execs`, `oracle_crashes`, `trace_execs`, `trace_tmouts`, `trace_nnbits` and
`oracle_restarts`. `trace_nnbits` counts oracle traps for which the tracer saw no unseen
block; it should be very small relative to `oracle_intrpts`.

## Implementation

All logic is in `src/afl-fuzz-hexcite.c` and `include/hexcite.h`; upstream files only
carry hooks guarded by `afl->hexcite.enabled` (`afl-fuzz.c`, `afl-fuzz-run.c`,
`afl-fuzz-bitmap.c`, `afl-fuzz-stats.c`).
