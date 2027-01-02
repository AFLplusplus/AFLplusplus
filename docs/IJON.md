# IJON – Guided Fuzzing with Annotations

IJON is an **annotation mechanism** for AFL++ fuzzers that lets analysts guide fuzzing by exposing *state information* or *progress indicators* directly to the fuzzer.  
With small code annotations (often a single line), you can help AFL++ explore deep program states that are otherwise unreachable.

IJON makes it possible to:
- Guide fuzzers through complex state machines.
- Explore large state spaces (e.g., games, protocol handlers).
- Solve "unsolvable" fuzzing challenges such as:
  - Completing Super Mario Bros. levels automatically.
  - Handling structured input formats (PNG, WAV, TPM messages).
  - Resolving complex hash map lookups.

This is a complete implementation of all IJON features for source code instrumentation in AFL++.
Based on the research paper: [IJON: Exploring Deep State Spaces via Fuzzing](https://nyx-fuzz.com/papers/ijon.pdf)
Test data and benchmarks available at: [IJON Data Repository](https://github.com/RUB-SysSec/ijon-data/tree/master/ijon-data)

**NOTE** There is also an IJON implemenation for qemu_mode, see [qemu_mode/README.md](../qemu_mode/README.md)

## IMPORTANT: Linker parameters

If your compiler does not use ld.bfd or lld or the linker is called directly by your build environment then linking the target binary will fail:

```
/usr/bin/ld: b.o:(.data+0x0): multiple definition of `__afl_ijon_enabled'; a.o:(.data+0x0): first defined here
```

For lld and ld.bfd this can be usually solved with defining the necessary linking parameter:
```
export LD_FLAGS=--allow-multiple-definition
```

If you use a different linker than find out what the necessary linker flag is to allow multiple strong definitions, e.g.
`-z muldefs` for gold, and then set the build environment up accordingly, e.g.:
```
export C_FLAGS="-Wl,-z,muldefs"
export CXX_FLAGS="-Wl,-z,muldefs"
export CPP_FLAGS="-Wl,-z,muldefs"
export LD_FLAGS="-z muldefs"
```

## IJON API Reference

### Core Value Tracking Macros

#### `IJON_MAX(x)`
Tell the fuzzer to **maximize** the value `x`.  
Useful when the state space is too large to enumerate and you want to guide exploration toward progress.  
Example: in Super Mario Bros., `IJON_MAX(player_x)` makes the fuzzer try to push Mario as far right as possible.

#### `IJON_MIN(x)`
Tell the fuzzer to **minimize** the value `x`.  
Implemented by maximizing the negated value.  
Example: `IJON_MIN(latency)` rewards inputs that reduce latency.

#### `IJON_SET(x)`
Mark the value `x` as a new coverage event.  
Each distinct value of `x` will be treated like a new branch by AFL.  
Example: `IJON_SET(hash_int(x, y))` rewards visiting new (x,y) positions in a maze.

#### `IJON_INC(x)`
Increment the coverage map entry for value `x`.  
Unlike `IJON_SET`, this rewards **how often** different values occur.  
Example: `IJON_INC(packet_type)` makes AFL explore many different packet types.

### State Management Macros

#### `IJON_STATE(n)`
Extend AFL’s edge coverage with a **virtual state component**.  
The same code paths will count as different coverage depending on the value of `n`.  
Use sparingly—too many states may cause state explosion.  
Example: `IJON_STATE(has_hello + has_login)` distinguishes protocol states.

Note that

- the value is XORed into the current state, it does not replace it. If you want
  the coverage to depend on the current state only, and not on how the target got
  there, pass the difference to the last call:
  `IJON_STATE(prev ^ cur); prev = cur;`. Reset `prev` at the start of every
  execution.
- only the lower 16 bits are used. If you need more, fold them first:
  `n = ((n >> 16) ^ n) & 0xffff;`.

Compile with `AFL_LLVM_IJON_STATE_MAX` if you do not want this.

#### `AFL_LLVM_IJON_STATE_MAX=N`

If you know the number of states, compile with `AFL_LLVM_IJON_STATE_MAX=N`. Then
every state from 0 to `N` has its own copy of the coverage map and there are no
collisions. `IJON_STATE(n)` sets the state to `n`, there is no XOR. If `n` is
larger than `N` the target aborts.

Use this for the progress in a protocol, e.g. connected, keys exchanged,
authenticated, channel open. Do not use it for configuration values, counters or
bitmasks, `IJON_SET` or `IJON_INC` are better for these.

The map is `N + 1` times as large, so keep `N` low. The maximum is 255. As an
example, with `N=6` for the Samba SMB2 server the map grew from 400 KB to 2.9 MB
and the speed went down by 4%.

Compile all files with this variable and not only the ones that use
`IJON_STATE()`. It only works with afl-clang-fast in PCGUARD mode (the default),
otherwise a warning is shown and it is ignored.

With `AFL_NO_IJON` or `AFL_DISABLE_LLVM_INSTRUMENTATION`, and in constructors that
run before the map is set up, the state is always 0.

If you just want to reward progress and do not need separate coverage for each
state, try `IJON_MAX_AT(slot + state, work_done)` first. It does not need a larger
map and worked better for us on nginx.

#### Automatic state detection

Compile with `AFL_LLVM_AUTOSTATE=1` and afl-clang-fast finds the state variables
itself and uses their values like `IJON_STATE()` would. You do not have to change
the target or set `AFL_LLVM_IJON`.

A state variable is a global integer or an integer in a struct (also a bitfield)
that is compared to at least three different constants in the same source file,
with `if` or `switch`. Whenever the file writes to it, the state is updated.

Limitations:

* Files that write to the variable but do not compare it are not instrumented.
* A struct member has one state for all objects of that type. If there are two
  sessions, the last write counts.
* Local variables, arrays and pointers are ignored.
* Bitfields in the first member of a struct are only found if the struct is a
  global variable.
* It only works with afl-clang-fast in PCGUARD mode (the default), otherwise a
  warning is shown and it is ignored.

In larger targets this also finds variables that are not a state, e.g. in crypto
code, and the stability can become very low. Use `AFL_AUTOSTATE_SCOPE` to select
source files (comma separated list of strings that are searched in the path) and
`AFL_AUTOSTATE_MIN_STORES` to only use variables that are also set to constants
(this excludes all bitfields):

```sh
AFL_LLVM_AUTOSTATE=1 AFL_AUTOSTATE_VERBOSE=1 AFL_AUTOSTATE_SCOPE=ssl/statem \
  AFL_AUTOSTATE_MIN_STORES=2 make CC=afl-clang-fast
```

`AFL_AUTOSTATE_VERBOSE=1` shows which variables were selected. Check this list,
and `stability` in `fuzzer_stats` when fuzzing.

The state is reset for every `__AFL_LOOP()` iteration. With
`AFL_LLVM_IJON_STATE_MAX=N` the values are mapped to the `N + 1` states, so
different values can end up in the same one.

#### `IJON_CTX(x)`
Scoped state hashing: temporarily incorporates variable `x` into the state hash.  
Useful for distinguishing behavior based on execution context.  
Example: `IJON_CTX(function_id)` makes AFL track the same code differently depending on the active function.

### Distance and Comparison Macros

#### `IJON_STRDIST(x, y)`
Reward inputs that increase the **common prefix length** of two strings.  
Example: `IJON_STRDIST(input, "bootloader")` helps AFL solve string comparisons inside hash maps.

#### `IJON_DIST(x, y)`
Reward fuzzing inputs that share the most beginning bytes.
(note that this changed to original IJON behaviour, it is not the absolute distance anymore.)
Max length is defined in instrumentation/afl-compiler-rt.o.c and is set to 1024.
Example: `IJON_DIST(buf, expected)` guides the fuzzer toward the expected byte values.

#### `IJON_CMP(x, y)`
Reward closeness of two integers by counting differing bits.  
Example: `IJON_CMP(input_val, magic_val)` helps the fuzzer solve integer equality checks.

#### `IJON_BITS(x)`
Return the number of leading zero bits in `x`.  
Can be used to measure how “close” a value is to zero or a power of two.  
Example: `IJON_BITS(mask)` for inputs where alignment matters.

### Stack-Aware Macros

#### `IJON_STACK_MAX(x)`
Like `IJON_MAX(x)`, but the maximization is **scoped to the current call stack**.  
This allows maximizing the same value differently in different call contexts.  
Example: `IJON_STACK_MAX(buffer_len)` rewards progress in different parsing functions independently.

#### `IJON_STACK_MIN(x)`
Like `IJON_MIN(x)`, but scoped to the current call stack.  
Example: `IJON_STACK_MIN(depth)` rewards reaching shallower recursion in one context, deeper in another.

## Example Usage

### Maze example

In a maze we want to trigger coverage on new locations in the maze, we can simply use `IJON_SET`:

```c
while (true) {
    ox = x; oy = y;
    switch (input[i]) {
        case 'w': y--; break;
        case 's': y++; break;
        case 'a': x--; break;
        case 'd': x++; break;
    }
    IJON_SET(hash_int(x, y)); // new position = new coverage
}
```

### Protocol example

When we fuzz a protocol, we want to reward different message types and states:

```c
msg = parse_msg();
state_log = (state_log << 8) + msg.type;
IJON_STATE(state_log); // reward new message sequences
```

### Retiring completed max targets

Use `IJON_MAX_UNTIL(x, limit)` when an IJON max objective has a known upper
bound and continuing to schedule its seed after that point is no longer useful:

```c
IJON_MAX_UNTIL(depth, 100);
IJON_MAX_UNTIL_AT(0x1234, score, target_score);
```

The fuzzer keeps guiding `x` upward while `x < limit`. When `x >= limit`, the
slot writes the terminal value `UINT64_MAX`. If `AFL_IJON_RETIRE_MAX` is set
during fuzzing, AFL++ removes that IJON max input from the IJON scheduling pool.

Stored maximum-reaching inputs are validated and loaded again when AFL++ starts.
The scheduler replays them round-robin after every 15 normal scheduler turns,
so IJON replay occupies at most one of every 16 scheduling opportunities. New
coverage found during replay enters the queue as an independent root entry.
`AFL_IJON_REPLAY_INTERVAL=N` changes that to every N-th turn, 0 disables the
replay. `ijon_max_vars` and `ijon_max_updates` in `fuzzer_stats` show how many
slots are used and how often they improved.

If you use `IJON_MAX` together with `IJON_SET` or `IJON_INC`, check that the queue
does not grow too much. The latter can create so many queue entries that there is
not enough time left for the inputs that increase the maximum. Either limit them
with `AFL_IJON_ADMIT_PCT` or set `AFL_IJON_REPLAY_INTERVAL` to a lower value.

## Usage Instructions

### Building AFL++ with IJON

```bash
make clean
make LLVM_CONFIG=llvm-config-18 source-only
```

### IJON mode debug build for afl-fuzz

Note that this does not affect any ijon functionality, it just creates an extra file.

```bash
make clean
CFLAGS="-DDUMP_IJON_STATE" make afl-fuzz
```

This will output non-zero values to the default/ijon_max/cur_state file whenever 
the ijon max bitmap is updated. By looking at this file, you can see the maximum values
of your max/min annotations so far, which can help you understand the current fuzzing progress. 

For example, you can check Mario's current maximum y-axis position.

### Compiling Target Programs

When using IJON instrumentation in AFL++, it is required to invoke `__AFL_INIT()` at the beginning of your target program’s `main()` function:
```c
int main(int argc, char **argv) {
    __AFL_INIT();
    // Your code here
}
```
Adding `__AFL_INIT()` ensures:
- Proper initialization of the AFL++ runtime environment
- Correct setup of the coverage bitmap and IJON feedback regions
- Improved compatibility across targets

Set the environment variables during compilation:
```bash
AFL_LLVM_IJON=1 CC=afl-clang-fast CXX=afl-clang-fast++ make
```

### Fuzzing Configuration

#### Basic Fuzzing
```bash
AFL_IJON_HISTORY_LIMIT=1000 afl-fuzz -i input_dir -o output_dir -- ./target
```

#### For Large Targets (bitmap > 65k)
```bash
echo test > test_input.txt && AFL_DUMP_MAP_SIZE=1 ./target

AFL_IJON_HISTORY_LIMIT=1000 afl-fuzz -S worker -i input_dir -o output_dir -- ./target
```

### Map size and coverage

The map of an IJON build has three parts:

```
[ coverage | IJON_MAP (64 KB) | IJON_BYTES (4 KB) ]
   edges     IJON_SET/_INC      IJON_MAX/_MIN slots
```

The first two are the coverage map of afl-fuzz, as a new value for `IJON_SET` has
to look like new coverage. Because of this the numbers are different from a normal
build:

* `AFL_DUMP_MAP_SIZE` and `Target map size:` in the afl-fuzz output are the size of
  all three parts. This is the value to use for `AFL_MAP_SIZE`. `AFL_DUMP_MAP_SIZE`
  also prints the individual sizes to stderr.
* `total_edges` and `edges_found` in `fuzzer_stats` include the `IJON_SET` part.
* `cov_edges_found` in `fuzzer_stats` are only the real edges. Use this to compare
  to a normal build.

With `AFL_LLVM_IJON_STATE_MAX=N` the coverage part is there `N + 1` times, once
for each state, and the edges of all states are counted in `cov_edges_found`. To compare this to a different build, run both queues through
the same coverage build.

### Limiting the queue size

`IJON_SET` and `IJON_INC` can create a lot of queue entries. With
`AFL_IJON_ADMIT_PCT=N` afl-fuzz stops saving inputs that are only interesting
because of them when these are N% of the queue (and the queue has at least 200
entries). The default is no limit.

`IJON_MAX` and `IJON_MIN` have one input per slot and do not need a limit. See
`AFL_IJON_RETIRE_MAX` above for how to drop finished ones.

These entries in `fuzzer_stats` show what IJON is doing:

- `ijon_max_vars` - number of `IJON_MAX`/`IJON_MIN` slots that have an input
- `ijon_max_updates` - how often a slot improved
- `ijon_only_saves` - queue entries saved only because of `IJON_SET`/`IJON_INC`
- `ijon_only_paid` - how many of these led to new coverage
- `ijon_admit_off` - 1 if the limit was reached
- `ijon_replay_int` - value of `AFL_IJON_REPLAY_INTERVAL`

To check if a binary was compiled with IJON:

```sh
nm ./target | grep __afl_ijon_enabled     # "D" = IJON, "V" = no IJON
```

### Environment Variables

- **`AFL_LLVM_IJON=1`**: Enables IJON instrumentation during compilation
- **`AFL_LLVM_IJON_STATE_MAX=N`**: Use a separate coverage map for each of the `N + 1` states during compilation, see [above](#afl_llvm_ijon_state_maxn). Requires `AFL_LLVM_IJON=1`
- **`AFL_LLVM_AUTOSTATE=1`**: Find state variables automatically during compilation, see [above](#automatic-state-detection)
- **`AFL_IJON_RETIRE_MAX=1`**: Treats `UINT64_MAX` IJON max values as completed targets and stops scheduling their stored IJON input
- **`AFL_IJON_ADMIT_PCT=N`**: Maximum percentage of the queue for inputs that are only saved because of `IJON_SET`/`IJON_INC` (default: 0, no limit)
- **`AFL_IJON_REPLAY_INTERVAL=N`**: Replay an `IJON_MAX` input every N turns (default: 16, 0 disables this)
- **`AFL_IJON_HISTORY_LIMIT=N`**: Maximum number of `finding_*.dat` files in `<out>/ijon_max/` (default: 0, none)

The `finding_*.dat` files are just a history of all improvements, afl-fuzz does not
use them. When the limit is reached the oldest one is overwritten. Set it to at
least the number of your `IJON_MAX`/`IJON_MIN` annotations, otherwise a warning is
shown.

## Performance (Super Mario Bros. Level 1.1, ijon_max(pos_y/16, world_pos))

Test environment: Ubuntu 20.04, 16 GB RAM, 8 cores

| Run | IJON AFL | IJON AFL++ |
| ---- | -------- | ---------- |
| 1 | 1 h 19 min | 30 min |
| 2 | 50 min | 34 min |
| 3 | 31 min | 36 min |
| 4 | 1 h 22 min | 28 min |
| 5 | 2 h 14 min | 28 min |
| AVG | 1 h 16 min | 31.2 min |

Overall, IJON AFL++ is ~2.4x faster on average (76.0 min -> 31.2 min).

## Performance (Maze, IJON_SET(ijon_hashint(x, y)))

Test environment: Ubuntu 20.04, 16 GB RAM, 8 cores

| Run | Easy Small (AFL ijon) | Easy Small (AFL++ ijon) | Easy Big (AFL ijon) | Easy Big (AFL++ ijon) | Hard Small (AFL ijon) | Hard Small (AFL++ ijon) | Hard Big (AFL ijon) | Hard Big (AFL++ ijon) |
| --- | ------------------------ | -------------------------- | ---------------------- | ------------------------ | ----------------------- | ------------------------- | --------------------- | ----------------------- |
| 1 | 1 min 56 s |  2 min 24 s | 15 min 32 s |  5 min 30 s | 40 s       | 16 s  | 22 s       |  1 min 40 s |
| 2 | 1 min 21 s |  1 min 30 s | 10 min 56 s |  6 min 40 s | 25 s       | 18 s  | 11 min 6 s |  1 min 30 s |
| 3 | 1 min 53 s |  2 min 10 s | 18 min 18 s |  9 min 44 s | 5 min 8 s  | 40 s  | 10 min 33 s|  59 s |
| 4 | 3 min 25 s |  1 min 1 s  | 29 min 32 s |  6 min 3 s  | 1 min 12 s | 23 s  | 2 min 11 s |  1 min 5 s |
| 5 | 2 min 28 s |  1 min 3 s  | 10 min 34 s |  11 min 6 s | 19 s       | 15 s  | 4 min 29 s |  2 min 23 s |
| 6 | 2 min 30 s |  1 min 51 s | 11 min 49 s |  5 min 27 s | 2 min 37 s | 22 s  | 11 min 16 s|  1 min 32 s |
| 7 | 1 min 5 s  |  1 min 49 s | 12 min 18 s |  6 min 10 s | 38 s       | 17 s  | 10 min 9 s |  1 min 12 s |
| 8 | 42 s       |  1 min 12 s | 11 min 41 s |  6 min 30 s | 52 s       | 24 s  | 5 min 47 s |  2 min 28 s |
| 9 | 12 min 18 s|  1 min 49 s | 9 min 36 s  |  8 min 36 s | 56 s       | 20 s  | 5 min 24 s |  1 min 57 s |
| 10 | 1 min 32 s|  2 min 32 s | 12 min 7 s  |  11 min 50 s| 1 min 5 s  | 24 s  | 17 min 10 s|  1 min 42 s |
| AVG| 2 min 55 s| 1 min 44 s (1.68x) | 14 min 14 s | 7 min 46 s (1.83x) | 1 min 23 s | 21.9 s (3.8x) | 7 min 51 s | 1 min 39 s (4.75x) |

## Implementation Details

### Memory Layout

This implementation uses a unified dynamic shared memory layout that works for all map sizes.
With `AFL_LLVM_IJON_STATE_MAX=N`, `coverage_size` is the size of all `N + 1` coverage maps:

```
Dynamic Shared Memory Layout (All Map Sizes):

Base Address    ┌─────────────────────────────────────┐
                │ AFL++ Shared Memory Region          │
                │ (Total: variable size)              │
                │                                     │
+0              ├─────────────────────────────────────┤ <- __afl_area_ptr
                │ Coverage Bitmap                     │   (fuzzer: trace_bits)
                │ Size: coverage_size bytes           │   (target: __afl_area_ptr)
                │ Type: u8[coverage_size]             │   (variable: 65536, 262144, etc.)
                │                                     │
                │ [0x0000] = edge_hits[0]             │
                │ [0x0001] = edge_hits[1]             │
                │ ...                                 │
                │ [coverage_size-1] = edge_hits[N]    │
                │                                     │
+coverage_size  ├─────────────────────────────────────┤
                │ IJON Set/Inc/State Area             │
                │ Size: 65,536 bytes                  │
                │ Type: u8[65536]                     │
                │                                     │
                │                                     │
+coverage_size  ├─────────────────────────────────────┤ <- __afl_ijon_bits
+65536          │ IJON Max Values                     │   (fuzzer: ijon_bits)
                │ Size: 4,096 bytes (512 × 8)         │   (target: __afl_ijon_bits)
                │ Type: u64[512]                      │   Dynamic Offset: calculated
                │                                     │
                │ [0] = max_value_slot_0              │
                │ [1] = max_value_slot_1              │
                │ ...                                 │
                │ [25] = 15240170669                  │ <- Tracked value
                │ ...                                 │
                │ [351] = 520011065792645             │ <- Tracked value  
                │ ...                                 │
                │ [458] = 964077327750                │ <- Tracked value
                │ ...                                 │
                │ [511] = max_value_slot_511          │
                │                                     │
+coverage_size  └─────────────────────────────────────┘
+69632
```

**Key Features:**
- **Unified Design**: Works for all map sizes (65k, 256k, 1M+)
- **Dynamic Offsets**: IJON offset calculated at runtime based on actual coverage size
- **Consistent Layout**: Same memory organization regardless of target size
- **Fastresume Support**: IJON offsets preserved across fuzzing sessions

### Other tools

`afl-showmap`, `afl-cmin`, `afl-tmin` and `afl-analyze` use the coverage and the
`IJON_SET`/`IJON_INC` part of the map, but not the `IJON_MAX` slots. So `afl-cmin`
keeps two inputs that only differ in an `IJON_SET` value.
