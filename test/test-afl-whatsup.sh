#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AFL_DIR="$SCRIPT_DIR/.."
TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT

fail() {
  echo "[-] $1"
  if [ -n "${2:-}" ] && [ -f "$2" ]; then
    sed -n '1,60p' "$2"
  fi
  exit 1
}

make_campaign() {
  dir="$1"
  banner="$2"
  mkdir -p "$dir/default/queue" "$dir/default/crashes" "$dir/default/hangs" || return 1
  : > "$dir/default/fuzzer_setup"
  {
    cat <<'EOF'
start_time        : 1700000000
last_update       : 1700000100
run_time          : 100
fuzzer_pid        : 999999
cycles_done       : 0
cycles_wo_finds   : 0
execs_done        : 1000
execs_per_sec     : 50.00
execs_ps_last_min : 40.00
corpus_count      : 10
cur_item          : 1
pending_favs      : 2
pending_total     : 3
stability         : 100.00%
bitmap_cvg        : 1.00%
saved_crashes     : 0
saved_hangs       : 0
last_find         : 1700000050
last_crash        : 0
last_hang         : 0
exec_timeout      : 1000
afl_version       : ++5.06a
target_mode       : non_instrumented
EOF
    printf 'afl_banner        : %s\n' "$banner"
    printf 'command_line      : /usr/local/bin/afl-fuzz -i in -o out -- %s @@\n' "$banner"
  } > "$dir/default/fuzzer_stats"
}

banner_exec='/tmp/$(touch '"$TMP"'/pwned_dollar)/`touch '"$TMP"'/pwned_tick`/x'
make_campaign "$TMP/out1" "$banner_exec"
"$AFL_DIR/afl-whatsup" -d -n "$TMP/out1" >"$TMP/out1.txt" 2>&1 || fail "afl-whatsup failed with command substitutions in afl_banner" "$TMP/out1.txt"
if [ -e "$TMP/pwned_dollar" ] || [ -e "$TMP/pwned_tick" ]; then
  fail "afl-whatsup executed a command substitution from afl_banner"
fi
grep -qF -- "$banner_exec" "$TMP/out1.txt" || fail "afl-whatsup did not print the banner literally" "$TMP/out1.txt"

banner_meta='/tmp/a"b$HOME\z/target'
make_campaign "$TMP/out2" "$banner_meta"
"$AFL_DIR/afl-whatsup" -d -n "$TMP/out2" >"$TMP/out2.txt" 2>&1 || fail "afl-whatsup failed with quotes and dollar signs in afl_banner" "$TMP/out2.txt"
grep -qF -- "$banner_meta" "$TMP/out2.txt" || fail "afl-whatsup mangled a banner with quotes and dollar signs" "$TMP/out2.txt"

echo "[+] afl-whatsup keeps fuzzer_stats values literal"
exit 0
