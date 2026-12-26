# describe_state template

A template for a custom mutator that does not mutate anything, but tells afl-fuzz
how many operations an input performs. This is for targets where an input is a
sequence of operations, e.g. protocol messages.

The number is used by

* the deep-input shelf (`-Jd`), which uses the input length if there is no such
  mutator
* `fuzzer_stats`: `plugin_described`, `plugin_ops_avg` and `plugin_ops_max`

## Usage

```sh
make
AFL_CUSTOM_MUTATOR_LIBRARY=$PWD/describe_state_template.so \
  afl-fuzz -Jdm -i in -o out -- ./target
```

If there is no `plugin_ops_avg` and `plugin_ops_max` in `fuzzer_stats` then no
operation was found in any input.

As there is no `afl_custom_fuzz` function, afl-fuzz will print a warning and use
its normal mutations.

By default the template looks for records with a two byte marker and a fixed
size header that has a 16 bit little endian length field. The length is only used
if it ends at the next marker or at the end of the input. If your format looks
like this you just have to set these variables:

| variable | default | meaning |
|---|---|---|
| `DESCRIBE_MARKER` | `5aa5` | record marker, two hex bytes, or `none` |
| `DESCRIBE_HDR` | `8` | size of the header in bytes |
| `DESCRIBE_LENOFF` | `6` | offset of the length field in the header, `-1` if there is none |
| `DESCRIBE_MAXOPS` | `4096` | maximum number of operations to count |

The defaults work for the libssh `ssh_loopback_fuzzer`.

## Changing it for your target

Replace `next_record()`. It gets the current position and the end of the buffer
and returns the first byte after the operation that starts there, or `NULL` if
there is none. It has to advance by at least one byte. If your harness has a
decoder, use that one.

Then check that the numbers are correct, wrong ones will hurt the scheduling:

1. Let the harness print a line for every operation it executes, e.g. if an
   environment variable is set.
2. Run some queue entries through it (about 100) and count the lines. If the
   harness always does some operations first, run it with an empty input to see
   how many and subtract them.
3. Compare this to what `afl_custom_describe_state` returns for the same files.

If the numbers differ then usually the harness stops early, e.g. because of a
maximum number of operations or a failed session. What should be counted are the
operations that are executed.

`state_id` is currently not used by afl-fuzz, leave it at 0.

## Building

Do not compile this with afl-clang-fast, afl-fuzz cannot load an instrumented
library. That is why the Makefile uses `SO_CC` and not `CC`.

See [docs/custom_mutators.md](../../docs/custom_mutators.md) for the API and
[state_records](../state_records) for a complete mutator that uses it.
