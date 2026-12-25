# state_records

A custom mutator for stateful targets, together with the record format it works
on.

An input is a list of operations that work on a small set of slots: `OPEN` puts
data into a slot, `WRITE` copies one slot to another, `DUP` duplicates a slot,
`CLOSE` releases it, `COMMIT` does something with all open slots. Bugs in
stateful code usually need the right sequence of operations, and this mutator
inserts, removes, reorders and rewires them.

Note that the mutator only works with this format! The marker, the header and
the opcodes are hardcoded. If your harness uses a different encoding then
`afl_custom_describe_state` will report 0 operations and `afl_custom_fuzz` will
generate inputs that your harness cannot parse. In that case either let the
harness read this format (just include `state_records.h`), or copy the mutator
and change the encoder and decoder in `state_records.h`.

## Files

| File | Contents |
|---|---|
| `state_records.h` | format, encoder and decoder, has no dependency on AFL++ |
| `state_records.c` | the custom mutator |
| `example_harness.c` | example target with two bugs |
| `depth_probe.c` | shows how deep an input gets in the example target |

The tests are `test/unittests/unit_state_records.c` (`make unit_state_records`)
and `test/test-state-records.sh`.

## The format

An input is a sequence of records, without a file header:

```
offset 0   0x5a          sync marker byte 0
offset 1   0xa5          sync marker byte 1
offset 2   opcode   u8
offset 3   dst slot u8
offset 4   src slot u8
offset 5   flags    u8
offset 6   len      u16 little endian
offset 8   payload[len]
```

`dst` and `src` are taken modulo the number of slots (8), so all values are
valid. Targets should ignore opcodes they do not know.

The format is made to survive the normal AFL++ byte mutations:

* There is no header, total length or record count. These would have to be fixed
  whenever the size of the input changes, and havoc does not do that. If a byte
  is inserted in front of the first record, the decoder just skips to the next
  marker.
* `len` is only used if the payload is followed by another marker or the end of
  the input. Otherwise the payload ends at the next marker. So if a byte is
  inserted or removed somewhere, only that record is damaged and all later ones
  stay as they are.

A payload can contain `5a a5` as long as `len` is correct. If it is not, the
record is cut at that position. There are no parse errors, every input decodes
to a list of records (which can be empty).

## The mutator

`afl_custom_fuzz` decodes the input, applies one to eight of these operators and
encodes the result:

| Operator | Effect |
|---|---|
| `insert` | insert a new random record |
| `delete` | remove a record |
| `duplicate` | copy a record in place |
| `swap` | exchange two records |
| `move` | move a record to a different position |
| `opcode` | change the opcode of a record |
| `flags` | change the flags of a record |
| `rewire` | change `src` or `dst` of a record |
| `payload` | flip, replace, add to or subtract from payload bytes |
| `grow` | extend a payload |
| `shrink` | cut a payload |
| `generate` | create new records if the input has none |
| `splice` | first part of this input plus the last part of another one |

`rewire` and new records prefer a `src` slot that an earlier record has written
to. `splice` cuts between records and prefers a position where the records on
both sides use the same slot.

Trimming removes whole records.

The operator is part of the filename of new queue entries, e.g. `rec_splice`, so
you can see which ones find something.

Set `STATE_RECORDS_CREDIT=1` to use operators and opcodes that led to new queue
entries more often.

## Usage

`make` in the AFL++ directory builds `state_records.so`. To build only the
mutator:

```sh
make -C custom_mutators/state_records

AFL_CUSTOM_MUTATOR_LIBRARY=custom_mutators/state_records/state_records.so \
  afl-fuzz -i in -o out -- ./your_target @@
```

To try it on the example target, build that with instrumentation. Run `make
clean` first, as `make` in the AFL++ directory already built an uninstrumented
one:

```sh
cd custom_mutators/state_records
make clean
make CC=../../afl-clang-fast
mkdir -p seeds
printf '\132\245\001\000\000\000\004\000abcd' > seeds/open
AFL_CUSTOM_MUTATOR_LIBRARY=$PWD/state_records.so \
  ../../afl-fuzz -i seeds -o out -- ./example_harness @@
```

The example has two memory bugs, use `AFL_USE_ASAN=1` when compiling to see
them:

* `DUP` checks the pointer of the source slot and not if the slot is open, so
  `OPEN s`, `CLOSE s`, `DUP d,s` is a use-after-free.
* `COMMIT` writes one byte behind its buffer if the open slots contain exactly
  64 bytes in total.

Do not set `AFL_CUSTOM_MUTATOR_ONLY=1`. The mutator only generates valid
records, so you need the normal AFL++ mutations to test the parser of your
target.

## afl_custom_describe_state

The mutator also reports the number of records in an input to afl-fuzz. The
deep-input shelf (`-Jd`) uses this instead of the input length.

The hook has a second output parameter, `state_id`, which afl-fuzz currently
does not use. What the mutator calculates for it can be selected with
`STATE_RECORDS_DIGEST`: `0` disables the hook, `1` are the open slots (default),
`2` additionally if there was a commit and how much data is stored, `3` is a hash
of all opcodes.
