#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Regression test for -Q: afl-qemu-trace-<cpu> builds, as kept by
# qemu_mode/build_qemu_support.sh, must be picked by the architecture of the
# target, so that 32-bit and 64-bit targets can be fuzzed side by side. The
# qemu binaries are stubs and the targets only carry an ELF header, so this
# does not need qemu_mode to be built.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AFL_DIR="$SCRIPT_DIR/.."
TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

if ! [ -x "$AFL_DIR/afl-showmap" ]; then

  echo "SKIP: afl-showmap not built"
  exit 0

fi

# elf_target <file> <EI_CLASS> <EI_DATA> <e_machine>, the last three as octal
# escapes for printf. Little endian, only the start of an ELF header is needed.
elf_target() {

  printf "\\177ELF$2$3\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\002\\000$4\\001\\000\\000\\000" > "$1"
  chmod +x "$1"

}

# afl-showmap looks next to itself for the qemu binary, so use a private copy
# to keep the afl-qemu-trace* builds of the source tree out of the picture.
STUBS="$TEMP_DIR/stubs"
mkdir "$STUBS"
cp "$AFL_DIR/afl-showmap" "$STUBS/afl-showmap"
for name in afl-qemu-trace afl-qemu-trace-i386 afl-qemu-trace-aarch64; do

  printf '#!/bin/sh\nexit 1\n' > "$STUBS/$name"
  chmod +x "$STUBS/$name"

done

elf_target "$TEMP_DIR/t-i386" '\001' '\001' '\003\000'
elf_target "$TEMP_DIR/t-x86_64" '\002' '\001' '\076\000'
elf_target "$TEMP_DIR/t-aarch64" '\002' '\001' '\267\000'
elf_target "$TEMP_DIR/t-mipsel" '\001' '\001' '\010\000'
printf '#!/bin/sh\nexit 0\n' > "$TEMP_DIR/t-script"
chmod +x "$TEMP_DIR/t-script"

CODE=0

# check <target> <expected qemu binary> [VAR=value]
check() {

  local target="$1" expected="$2" got

  shift 2
  got=$(echo x | env AFL_PATH="$STUBS" "$@" timeout 20 "$STUBS/afl-showmap" \
          -Q -o /dev/null -- "$TEMP_DIR/$target" 2>&1 |
        sed -n 's/.*Using QEMU binary: //p' | head -1)
  got="${got%%$'\033'*}"
  got="${got##*/}"
  if [ "$got" = "$expected" ]; then

    echo "OK: $target ($*) runs under $expected"

  else

    echo "FAIL: $target ($*) runs under '$got', expected $expected"
    CODE=1

  fi

}

check t-i386 afl-qemu-trace-i386 A=1
check t-aarch64 afl-qemu-trace-aarch64 A=1
check t-i386 afl-qemu-trace-i386 AFL_QEMU_MODE=trace
# no afl-qemu-trace-x86_64 and no afl-qemu-trace-mipsel: use afl-qemu-trace
check t-x86_64 afl-qemu-trace A=1
check t-mipsel afl-qemu-trace A=1
# not an ELF file
check t-script afl-qemu-trace A=1

exit $CODE
