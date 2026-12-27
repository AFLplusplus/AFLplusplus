# pool_probe

Tools to find out if a snapshot pool could speed up fuzzing of a target. The idea
is to keep several stopped processes that already executed the first operations of
an input, so that only the remaining ones have to be run. afl-fuzz does not have
this (yet), see `TODO.md`.

```sh
make
```

## pool-hit-rate

```sh
./pool-hit-rate <out_dir>/<instance>/queue
```

Reads a queue with inputs in the
[state_records](../../custom_mutators/state_records/README.md) format and
simulates a pool with 1, 4, 16 and 64 processes. For every queue entry that has a
parent it checks if the pool has

* `append`: a complete other input that this one starts with
* `prefix`: an input with at least the same first record

The real hit rate would be somewhere in between. Note that these are numbers for
the queue entries and not for all executions.

## fork-cost.sh

```sh
./fork-cost.sh <harness> <input> [depths...]
```

Measures how much slower a fork gets when the process has already executed some
operations and uses more memory. The harness has to support
`AFL_POOL_FORK_PROBE`, see `custom_mutators/state_records/example_harness.c`. Use
a harness that is not compiled with afl-clang-fast.

If `delta_us_vs_0` is higher than `cost_prefix_us` from `afl-fuzz -Jb` then a pool
is slower than running the whole input. The numbers vary, so run it several times.

## prefix-share.sh

```sh
./prefix-share.sh <afl-fuzz> <seed-file> <core> -- <target...>
```

For targets without a custom mutator that supports
`afl_custom_describe_state_ops`. Runs `afl-fuzz -Jb` with the complete input and
with the first 50%, 25% and 10% of it. If the time stays the same then most of it
is not spent on the operations and a pool does not help.

This only works if the target accepts a truncated input. If all truncated inputs
need the same very short time then it probably does not.

## cpu-split.sh

```sh
./cpu-split.sh [output-dir prefix]
```

Shows for the running afl-fuzz instances how much CPU time is used by afl-fuzz
itself and how much by the target. Use the prefix to select instances by their
output directory.

## free-cores.sh

```sh
./free-cores.sh <host> [host ...]
```

Shows which CPU cores of a remote host are not used by a fuzzer. Uses ssh.
