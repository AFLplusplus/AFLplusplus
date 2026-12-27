#!/bin/bash
#
# Run a target with different state fuzzing setups to compare them:
#
#   A  normal afl-fuzz
#   B  afl-fuzz -J
#   C  afl-fuzz -J + record mutator
#   D  afl-fuzz -J + target with state annotations
#   E  afl-fuzz -J + both
#
# Use analyze_ablation.py for the results, and see README.md.

set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"

AFL_FUZZ="${AFL_FUZZ:-${ROOT_DIR}/afl-fuzz}"

TARGET=""
TARGET_RECORDS=""
TARGET_STATE=""
TARGET_STATE_RECORDS=""
SEEDS=""
OUTDIR="./ablation"
DURATION=3600
REPS=3
ARMS="A B C D E"
MUTATOR=""
PARALLEL=0
COVBIN=""
COVBIN_RECORDS=""
COVSRC=""
COVIGNORE=""

usage() {

  cat <<EOF
usage: $0 -t TARGET -i SEEDS [options] [-- target args]

  -t BIN        target binary, built with afl-clang-fast (required)
  -T BIN        target for the record format, for C (default: -t)
  -S BIN        the -t target with state annotations, for D
  -R BIN        the -T target with state annotations, for E
                (default: -S if there is no -T)
  -i DIR        seed corpus (required)
  -o DIR        output directory (default: ${OUTDIR})
  -V SECONDS    duration of one run (default: ${DURATION})
  -n REPS       number of runs for each setup (default: ${REPS})
  -a "A B ..."  setups to run (default: ${ARMS})
  -m SO         record mutator for C and E
                (default: ${ROOT_DIR}/custom_mutators/state_records/state_records.so)
  -c BIN        coverage build of the -t target
  -C BIN        coverage build of the -T target (default: -c)
  -s DIR        source directory of the target, for llvm-cov
  -x RE         ignore source files that match this regex, for llvm-cov
  -p            run everything in parallel

Target arguments after -- are passed through; use @@ for a file argument.

C and E need a target that reads the format of custom_mutators/state_records/.
D and E need a target compiled with IJON_STATE() or AFL_LLVM_AUTOSTATE=1.

Without -c and -s only edges_found is available, which can not be compared between
different binaries.

Only use -p if all CPU cores have the same speed.

EOF

}

while getopts "t:T:S:R:i:o:V:n:a:m:c:C:s:x:ph" opt; do

  case "$opt" in
    t) TARGET="$OPTARG" ;;
    T) TARGET_RECORDS="$OPTARG" ;;
    S) TARGET_STATE="$OPTARG" ;;
    R) TARGET_STATE_RECORDS="$OPTARG" ;;
    i) SEEDS="$OPTARG" ;;
    o) OUTDIR="$OPTARG" ;;
    V) DURATION="$OPTARG" ;;
    n) REPS="$OPTARG" ;;
    a) ARMS="$OPTARG" ;;
    m) MUTATOR="$OPTARG" ;;
    c) COVBIN="$OPTARG" ;;
    C) COVBIN_RECORDS="$OPTARG" ;;
    s) COVSRC="$OPTARG" ;;
    x) COVIGNORE="$OPTARG" ;;
    p) PARALLEL=1 ;;
    h) usage; exit 0 ;;
    *) usage; exit 1 ;;
  esac

done

shift $((OPTIND - 1))
TARGET_ARGS=("$@")

if [ -z "$TARGET" ] || [ -z "$SEEDS" ]; then usage; exit 1; fi
if [ ! -x "$AFL_FUZZ" ]; then echo "[-] $AFL_FUZZ not found, run make"; exit 1; fi
if [ ! -x "$TARGET" ]; then echo "[-] target $TARGET not executable"; exit 1; fi
if [ ! -d "$SEEDS" ]; then echo "[-] seed dir $SEEDS not found"; exit 1; fi

if [ -z "$TARGET_RECORDS" ]; then

  TARGET_RECORDS="$TARGET"
  [ -z "$TARGET_STATE_RECORDS" ] && TARGET_STATE_RECORDS="$TARGET_STATE"

fi

need_state_target() {

  local arm="$1" opt="$2" bin="$3" twin="$4"

  if [ -z "$bin" ]; then

    echo "[-] $arm needs $opt: a target with state annotations"
    exit 1

  fi

  if [ ! -x "$bin" ]; then

    echo "[-] $bin not executable"
    exit 1

  fi

  if [ "$bin" -ef "$twin" ]; then

    echo "[-] $opt is the same binary as $twin"
    exit 1

  fi

}

for arm in $ARMS; do

  case "$arm" in
    D) need_state_target D -S "$TARGET_STATE" "$TARGET" ;;
    E) need_state_target E -R "$TARGET_STATE_RECORDS" "$TARGET_RECORDS" ;;
  esac

done

[ -z "$COVBIN_RECORDS" ] && COVBIN_RECORDS="$COVBIN"

if [ -n "$COVBIN" ] && [ -z "$COVSRC" ]; then

  echo "[-] -c needs -s"
  exit 1

fi

if [ -z "$COVBIN" ]; then

  echo "[!] no -c given, edges_found can not be compared between different"
  echo "    binaries, see README.md"

fi
[ -z "$MUTATOR" ] && \
  MUTATOR="${ROOT_DIR}/custom_mutators/state_records/state_records.so"

mkdir -p "$OUTDIR" || exit 1

arm_flags() {

  case "$1" in
    A) echo "" ;;
    B) echo "-Jdmcw" ;;
    C) echo "-Jdmcw" ;;
    D) echo "-Jdmcw" ;;
    E) echo "-Jdmcw" ;;
    *) echo "__invalid__" ;;
  esac

}

arm_uses_records() {

  case "$1" in
    C|E) return 0 ;;
    *)   return 1 ;;
  esac

}

arm_target() {

  case "$1" in
    C) echo "$TARGET_RECORDS" ;;
    D) echo "$TARGET_STATE" ;;
    E) echo "$TARGET_STATE_RECORDS" ;;
    *) echo "$TARGET" ;;
  esac

}

arm_desc() {

  case "$1" in
    A) echo "normal afl-fuzz" ;;
    B) echo "afl-fuzz -J" ;;
    C) echo "afl-fuzz -J + record mutator" ;;
    D) echo "afl-fuzz -J + state annotations" ;;
    E) echo "afl-fuzz -J + record mutator + state annotations" ;;
  esac

}

run_one() {

  local arm="$1" rep="$2"
  local dir="${OUTDIR}/${arm}/rep${rep}"
  local flags bin

  flags="$(arm_flags "$arm")"
  if [ "$flags" = "__invalid__" ]; then

    echo "[-] unknown setup '$arm'"
    return 1

  fi

  bin="$(arm_target "$arm")"

  rm -rf "$dir"
  mkdir -p "$dir" || return 1

  (

    export AFL_NO_UI=1
    export AFL_NO_AFFINITY=1
    export AFL_TIME_ACCOUNTING=1
    export AFL_OPS_COUNTER_FILE="${dir}/ops_count"

    if arm_uses_records "$arm"; then

      if [ ! -r "$MUTATOR" ]; then

        echo "[-] $arm needs $MUTATOR, build it first" >&2
        exit 1

      fi

      export AFL_CUSTOM_MUTATOR_LIBRARY="$MUTATOR"

    fi

    # shellcheck disable=SC2086
    "$AFL_FUZZ" $flags -V "$DURATION" -i "$SEEDS" -o "$dir" \
      -- "$bin" "${TARGET_ARGS[@]}" > "${dir}/afl.log" 2>&1

  )

  local rc=$?
  if [ $rc -ne 0 ]; then

    echo "[!] $arm run $rep: afl-fuzz exited with $rc, see ${dir}/afl.log"

  fi

  if [ -n "$COVBIN" ]; then

    local covbin="$COVBIN"
    if arm_uses_records "$arm"; then covbin="$COVBIN_RECORDS"; fi

    if [ -x "$covbin" ]; then

      IGNORE_RE="$COVIGNORE" "${SCRIPT_DIR}/replay_coverage.sh" \
        "$covbin" "$COVSRC" "${dir}/cov" "${dir}/default/queue" \
        > "${dir}/cov.log" 2>&1 ||
        echo "[!] $arm run $rep: coverage failed, see ${dir}/cov.log"

    else

      echo "[!] $arm run $rep: $covbin not executable"

    fi

  fi

  return 0

}

echo "[*] output   : $OUTDIR"
echo "[*] duration : ${DURATION}s x ${REPS} runs x [${ARMS}]"
echo "[*] parallel : $PARALLEL"
echo

total=0
for arm in $ARMS; do

  echo "[*] $arm - $(arm_desc "$arm")"

  for rep in $(seq 1 "$REPS"); do

    total=$((total + 1))
    if [ "$PARALLEL" = "1" ]; then

      run_one "$arm" "$rep" &

    else

      echo "    run $rep ..."
      run_one "$arm" "$rep"

    fi

  done

done

if [ "$PARALLEL" = "1" ]; then wait; fi

echo
echo "[+] $total runs done."
echo "[*] now run: ${SCRIPT_DIR}/analyze_ablation.py $OUTDIR"
