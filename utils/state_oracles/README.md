# Bug detection helpers

Helpers for harnesses to find bugs that do not crash. They work without AFL++ as
well.

| File | Purpose |
|---|---|
| `afl-oracles.h` | save/load/save check, buffers with a guard page |
| `afl_allocfail.c` | library for `LD_PRELOAD` that lets an allocation fail |
| `afl-perturb-check.sh` | finds uninitialized memory in the output |
| `tests/` | a good and a bad example for each of them |

```sh
make            # builds afl_allocfail.so
make tests      # builds the examples
make selftest   # builds everything and runs the examples
```

## Save/load/save

`AFL_ORACLE_ROUNDTRIP()` saves an object, loads it and saves it again. If the two
results are different, or the loader accepts data that the saver would never
write, `abort()` is called.

You need two functions:

```c
long save(const OBJ *obj, unsigned char *out, size_t cap);
     /* number of bytes written, negative if the object can not be saved */

int  load(const unsigned char *in, size_t len, OBJ *out);
     /* 0 on success, anything else if the input is invalid */
```

and one that makes the saved data invalid. `AFL_ORACLE_MANGLE_FLIP` inverts the
first byte. If this does not work for your format write your own
`mangle(buf, len)`, which returns the new length, or 0 to skip this check.

```c
#include "afl-oracles.h"

record_t obj = parse_from_fuzzer_input(data, size), tmp;

AFL_ORACLE_ROUNDTRIP(save, load, &obj, &tmp, AFL_ORACLE_MANGLE_FLIP);
```

## Buffers with a guard page

`afl_exact_alloc(n)` returns a buffer of `n` bytes that ends directly at a
`PROT_NONE` page, so an overflow of one byte crashes.

```c
unsigned char *buf = afl_exact_alloc(len);
...
afl_exact_free(buf, len);
```

The buffer is only aligned if `n` is, so use this for byte buffers.

## Failing allocations

`afl_allocfail.so` lets the allocation number `AFL_ALLOCFAIL_N` (`malloc`,
`calloc`, `realloc` or `strdup`) fail. All others work, so a crash belongs to this
one allocation and can be reproduced with the same input and number.

```sh
AFL_ALLOCFAIL_N=7 LD_PRELOAD=./afl_allocfail.so ./target input             # Linux, *BSD
AFL_ALLOCFAIL_N=7 DYLD_INSERT_LIBRARIES=./afl_allocfail.so ./target input  # macOS
```

Try different numbers, the first allocations are usually from the libc and not
from the target. With `AFL_ALLOCFAIL_VERBOSE=1` a message is printed when the
allocation fails.

## Uninitialized memory

`afl-perturb-check.sh <target> <input> [args ...]` runs the target four times with
different `MALLOC_PERTURB_` values (0, 42, 170 and 255) and compares the output.
If it is not the same then it contains uninitialized heap memory. On macOS
`MallocScribble` and `MallocPreScribble` are used instead.

```sh
./afl-perturb-check.sh ./target input          # input on stdin
./afl-perturb-check.sh ./target input -f @@    # input as a file
```

The exit code is 0 if the output is the same and 1 if not.

## Tests

`make selftest` checks that the bad examples in `tests/` are found and the good
ones are not. They are compiled with `-O0 -fno-builtin` so that the compiler does
not remove the bugs.
