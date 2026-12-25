# Fuzzing stateful targets

For a protocol server, a database or a filesystem, what an operation does depends
on what was sent before it. A good input for such a target is a sequence of
operations, and these inputs are longer and slower than others. AFL++ prefers
short and fast inputs, so these are fuzzed less.

The state fuzzing mode `-J` changes that. It is off by default.

## Quick start

```bash
afl-fuzz -J -i seeds -o out -- ./target @@
```

`-J` can be followed by letters to select what you want. There must not be a space
in between: `-Jdm` and not `-J dm`. Without letters it is the same as `-Jdcbm`.

| Letter | Function | Default |
|---|---|---|
| `d` | deep-input shelf: keep long and slow inputs in the race | yes |
| `m` | high-water marks: save inputs that raise the hit count of an edge | yes |
| `c` | check at startup if the harness resets its state | yes |
| `b` | benchmark at startup: fork vs. process start | yes |
| `w` | watchdog in the target, has to be enabled at compile time | no |

`d` and `m` change how the target is fuzzed, `c` and `b` just run once at startup.

What we recommend:

1. Use persistent mode if you can reset the target, and check that the self-check
   (`c`) passes.
2. Start with `-Jdm`. In our tests with nginx, libssh, Samba, Mbed TLS and
   lwext4 this was the best or close to the best setting. `-Jm` without `d` is
   not recommended.
3. If the target has a state variable, add `IJON_STATE()` or compile with
   `AFL_LLVM_AUTOSTATE=1`, see [IJON.md](IJON.md).
4. Use a custom mutator that knows the operations, see
   [below](#inputs-as-a-list-of-operations).

If your target has only few edges and all of them are found quickly then `-Jd`
can cost you a bit of coverage, because more time is spent on long inputs.

## The options

### Deep-input shelf (`d`)

Usually the preferred input for an edge is the one with the lowest
`exec_us * len`, and the weight of a queue entry is based on how it compares to
the average of the whole queue. Inputs with many operations lose both ways.

With `-Jd` the queue entries are sorted into 64 cells: 8 steps for the number of
operations and 8 steps for the execution time.

* Execution time and length are compared to the average of the same cell and not
  of the whole queue (if the cell has at least two entries).
* In each cell the shortest, the fastest, the one with the most coverage and the
  one with the most operations are marked as favored, in addition to the normal
  favored entries.

The number of operations has to come from a custom mutator
(`afl_custom_describe_state`, see [custom_mutators.md](custom_mutators.md)). If
there is none then the input length is used.

Statistics: `shelf_cells_used`, `shelf_members`.

### High-water marks (`m`)

AFL++ puts hit counts into buckets, so it does not see if a loop runs 40 instead
of 33 times. `-Jm` stores the highest hit count of every edge and saves an input
if it reaches at least 8 hits (`AFL_HW_MIN_COUNT`) and is 25% higher than the old
maximum (`AFL_HW_GROWTH_PCT`).

This can fill the queue. Once 25% of the queue (`AFL_STATE_ADMIT_PCT`) was saved
only because of this, and fewer than 10% of these entries (`AFL_STATE_YIELD_PCT`)
led to new coverage, no more inputs are saved this way.

These entries have `+hw` in their filename. They do not count as new finds, so
`last_find`, `cycles_wo_finds` and `AFL_EXIT_ON_TIME` work as before.

Statistics: `hw_only_saves`, `hw_only_paid`, `hw_credits`, `hw_slots`,
`hw_admit_off`.

### Harness self-check (`c`)

If a persistent mode harness does not reset everything between two inputs you
will get crashes that cannot be reproduced. `-Jc` runs the first queue entry
twice in the same (new) process and compares the coverage. If it is different, a
warning is shown. Look for static variables, open files, global contexts and
leaked allocations in the harness.

Only one input is tested, so passing the check does not mean that there is no
problem. If the target is not in persistent mode then this just shows if the
target is deterministic.

Statistics: `contract_check` (`pass`, `fail` or `skipped`), `contract_diff`.

### Benchmark (`b`)

`-Jb` measures how long a fork + run and a full process start take, and shows if
a snapshot or persistent mode could help. In persistent mode it also shows the
time for one loop iteration. Nothing is changed by this.

It uses one input, with 200 runs in the forkserver (20 in persistent mode, as
every run needs a new process) and up to 20 process starts. The timeout for a
process start is 10 times the exec or hang timeout, whichever is larger, and at
least one second. If the target does not terminate without the forkserver the
benchmark is skipped.

If a custom mutator has `afl_custom_describe_state_ops` then the first half of the
operations is measured as well (`cost_prefix_us`, `cost_prefix_pct`). This is what
a snapshot in the middle of the input could save. Note that this includes the
fixed cost of an execution, so the real gain is lower, and that it depends on the
length of the input.

Statistics: `cost_fork_us`, `cost_setup_us`, `cost_prefix_us`, `cost_prefix_pct`.

### Watchdog (`w`)

Some targets hang in a way that the afl-fuzz timeout does not end them. With
`-Jw` the target sets a timer for every execution and calls `abort()` when it
expires. This gives you a crash that you can reproduce without afl-fuzz, just set
the same `AFL_WATCHDOG_MS`.

To use it uncomment `AFL_TARGET_WATCHDOG` in `include/config.h` and recompile
AFL++ and the target. Otherwise `-Jw` prints a warning and does nothing.

The default is twice the exec or hang timeout, whichever is larger, and at least
one second. Set `AFL_WATCHDOG_MS` to change it, but stay above the afl-fuzz
timeout or slow inputs will become crashes.

This does not work if the target uses `SIGALRM` or `setitimer(ITIMER_REAL)`. The
timer is wall clock time, so waiting for I/O counts too.

### Time accounting

This is independent of `-J`. With `AFL_TIME_ACCOUNTING=1` afl-fuzz measures how
much time is spent in the target. If `target_time_pct` is low then most of the
time is lost outside of the target, and this should be fixed first.

Statistics: `target_time_us`, `target_time_pct`, `us_per_exec_target`,
`us_per_exec_total`.

## Notes

* `slow_path_execs` and `slow_path_pct` show how many executions were used for
  `c` and `b`. This is about 220 at startup, or 260 in persistent mode.
* `-J` does not use the fast resume file, so the queue is calibrated again when a
  campaign is resumed.
* There is an additional line in the UI, so the terminal needs 25 rows.
* All statistics are explained in [afl-fuzz_approach.md](afl-fuzz_approach.md).
* Do not turn off trimming, it does not help to get deeper.

### Comparing results

`edges_found` and `stability` can not be compared between a normal and an IJON
build:

* `IJON_STATE()` changes which map entry belongs to an edge, so one edge can be
  counted several times.
* The map includes the 64 KB of `IJON_SET` and `IJON_INC`. `cov_edges_found` does
  not count these.

To compare them, run both queues through the same coverage build. But note that
state annotations are not there to reach more lines, they are there to reach more
states. If you want to know if they help, let the harness print the state after
each operation and count how many different ones are in each queue.

`utils/state_fuzzing/` has scripts that run such a comparison, see the
[README](../utils/state_fuzzing/README.md).

## Inputs as a list of operations

Havoc mutations on a sequence of operations mostly break it. If the harness reads
the input as a list of records then a custom mutator can insert, remove and
reorder whole operations.

[custom_mutators/state_records](../custom_mutators/state_records/README.md) is
such a mutator, with a record format and an example harness. If you design your
own format:

* Do not put a length or number of records at the beginning. If one byte is
  inserted anywhere, the whole input is broken.
* Do not rely only on the length field of a record. Use a marker as well, so that
  the parser finds the next record if the length is wrong.

Do not set `AFL_CUSTOM_MUTATOR_ONLY`, the normal mutations are needed to find bugs
in the parser.

## Finding more than crashes

State bugs often do not crash. `utils/state_oracles/` has some helpers for the
harness:

* save, load and save again, and check that the result is the same
* let one allocation fail, to test the error handling
* find uninitialized memory in the output
* buffers with a guard page directly behind them

See the [README](../utils/state_oracles/README.md).

## Things that did not work

We tried these and they made it worse, or did not help:

* Starting every input from a saved deep state. Coverage is better at first but
  worse after an hour because of the lower speed.
* Not resetting the target between inputs, also with a small persistent loop
  count. The stability drops and crashes cannot be reproduced.
* Threads for the other side of a protocol. It is slower and less stable than
  calling both sides in turn.
* Mutating data that is protected by a MAC or signature. The target drops it
  before it is parsed. Disable the check in the target.
* Complex algorithms to select the next state. They were not better than random
  selection.

## Environment variables

| Variable | Effect |
|---|---|
| `AFL_TIME_ACCOUNTING` | measure the time spent in the target |
| `AFL_HW_MIN_COUNT` | `-Jm`: minimum hit count (default 8) |
| `AFL_HW_GROWTH_PCT` | `-Jm`: minimum increase in percent (default 25) |
| `AFL_STATE_ADMIT_PCT` | `-Jm`: maximum percentage of the queue (default 25, 0 = no limit) |
| `AFL_STATE_YIELD_PCT` | `-Jm`: no limit if this percentage led to new coverage (default 10) |
| `AFL_IJON_ADMIT_PCT` | `IJON_SET`/`IJON_INC`: maximum percentage of the queue (default 0 = no limit) |
| `AFL_IJON_REPLAY_INTERVAL` | replay an `IJON_MAX` input every N turns (default 16, 0 = never) |
| `AFL_WATCHDOG_MS` | timeout for `-Jw` |

See [env_variables.md](env_variables.md) for details.
