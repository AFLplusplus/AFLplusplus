# Comparing state fuzzing setups

`run_ablation.sh` fuzzes a target with up to five different setups and
`analyze_ablation.py` compares the results, so you can see which part helps for
your target:

```
A  normal afl-fuzz
B  afl-fuzz -J
C  afl-fuzz -J + record mutator
D  afl-fuzz -J + target with state annotations
E  afl-fuzz -J + both
```

## Usage

```bash
./run_ablation.sh -t ./target -T ./target.records \
  -S ./target.state -R ./target.records.state \
  -i ./seeds -o ./ablation -V 3600 -n 5 \
  -c ./target.cov -C ./target.records.cov -s ./src -- @@
./analyze_ablation.py ./ablation
```

If you do not have all of the targets, select the setups with `-a`, e.g.
`-a "A B"`.

* C and E need a target that reads the
  [state_records](../../custom_mutators/state_records/README.md) format (`-T`).
  If your target already does, `-T` is not needed.
* D and E need the same targets compiled with `IJON_STATE()` annotations or
  `AFL_LLVM_AUTOSTATE=1` (`-S` and `-R`).
* `-c` and `-C` are coverage builds, compiled with
  `-fprofile-instr-generate -fcoverage-mapping` and not with afl-clang-fast. They
  must accept input files as arguments. `-s` is the source directory to look at,
  `-x` is a regex for files to ignore, e.g. the harness.

Fuzzing results vary a lot, so do at least five runs of each (`-n 5`, the default
is 3). The runs are done one after the other. `-p` runs them in parallel, only use
this if all your CPU cores have the same speed.

## Results

The queues are compared by source code coverage. For this `replay_coverage.sh`
runs every queue through the coverage build. Inputs that crash or time out there
are skipped and listed.

`edges_found` cannot be used, because the setups use different binaries and
`IJON_STATE()` changes the number of map entries for an edge. It is only used if
there is no coverage build, and then a warning is shown.

The results are also shown per second, per million executions, and per million
operations. For the last one the harness has to append the number of operations it
has executed to the file in `AFL_OPS_COUNTER_FILE`:

```c
static unsigned long long ops_total;
/* ... ops_total += n_ops; per execution ... */
/* at exit: */
const char *p = getenv("AFL_OPS_COUNTER_FILE");
if (p) { FILE *f = fopen(p, "a"); if (f) { fprintf(f, "%llu\n", ops_total); fclose(f); } }
```

This is not written if the process crashes or is killed, so do not use a high
`__AFL_LOOP()` count for this.

If a difference is smaller than the variation between the runs this is noted.

See [../../docs/fuzzing_stateful_targets.md](../../docs/fuzzing_stateful_targets.md).
