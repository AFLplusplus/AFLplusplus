#!/bin/bash

set -o pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
ABLATION="${ROOT_DIR}/utils/state_fuzzing"

GREY="\033[1;90m"
GREEN="\033[0;32m"
RED="\033[0;31m"
YELLOW="\033[1;93m"
RESET="\033[0m"

CODE=0
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/afl-state-ablation.XXXXXX")"

say() {

  printf "%b\n" "$*"

}

ok() {

  say "${GREEN}[+] $*${RESET}"

}

fail() {

  say "${RED}[!] $*${RESET}"
  CODE=1

}

cleanup() {

  rm -rf "${WORKDIR}"

}

trap cleanup EXIT

say "${GREY}[*] testing utils/state_fuzzing${RESET}"

if ! command -v python3 > /dev/null; then

  say "${YELLOW}[-] skipped: python3 not found${RESET}"
  exit 0

fi

cat > "${WORKDIR}/afl-fuzz" <<'EOF'
#!/bin/sh
for arg in "$@"; do last="$arg"; done
echo "target=${last##*/}"
EOF

for bin in afl-fuzz plain records state state_records; do

  [ -e "${WORKDIR}/${bin}" ] || printf '#!/bin/sh\n' > "${WORKDIR}/${bin}"
  chmod +x "${WORKDIR}/${bin}"

done

mkdir -p "${WORKDIR}/in"
echo x > "${WORKDIR}/in/a"
touch "${WORKDIR}/mutator.so"

ablate() {

  local out="$1"
  shift

  AFL_FUZZ="${WORKDIR}/afl-fuzz" "${ABLATION}/run_ablation.sh" \
    -t "${WORKDIR}/plain" -i "${WORKDIR}/in" -o "${WORKDIR}/${out}" \
    -m "${WORKDIR}/mutator.so" -n 1 -V 1 "$@" > "${WORKDIR}/${out}.log" 2>&1

}

target_of() {

  sed -n 's/^target=//p' "${WORKDIR}/$1/$2/rep1/afl.log" 2>/dev/null

}

if ablate full -T "${WORKDIR}/records" -S "${WORKDIR}/state" \
     -R "${WORKDIR}/state_records"; then

  GOT=""
  for arm in A B C D E; do GOT="${GOT} $(target_of full "${arm}")"; done

  if [ "${GOT}" = " plain plain records state state_records" ]; then

    ok "setups A to E run the right targets"

  else

    fail "setups A to E ran:${GOT}"

  fi

else

  fail "run_ablation.sh failed with all targets"
  tail -5 "${WORKDIR}/full.log"

fi

if ablate no_state -a "B D"; then

  fail "setup D runs without -S"

else

  ok "setup D needs -S"

fi

if ablate same_state -a "B D" -S "${WORKDIR}/plain"; then

  fail "setup D runs with the same target as B"

else

  ok "setup D needs a different target than B"

fi

if ablate no_state_records -a "C E" -T "${WORKDIR}/records"; then

  fail "setup E runs without -R"

else

  ok "setup E needs -R"

fi

if ablate plain_only -a "A B"; then

  ok "setups A and B only need -t"

else

  fail "setups A and B do not run with only -t"
  tail -5 "${WORKDIR}/plain_only.log"

fi

if ${CC:-cc} -w -o "${WORKDIR}/machine" "${SCRIPT_DIR}/test-state-machine.c" \
     2> "${WORKDIR}/machine.log"; then

  printf 'SESS%60s\020\000\000\020\000\000' '' > "${WORKDIR}/input"

  for out in ops_one ops_two ops_two; do

    AFL_OPS_COUNTER_FILE="${WORKDIR}/${out}" "${WORKDIR}/machine" \
      "${WORKDIR}/input" > /dev/null 2>&1

  done

  if PYTHONDONTWRITEBYTECODE=1 python3 - "${ABLATION}" "${WORKDIR}" <<'EOF'
import sys

sys.path.insert(0, sys.argv[1])
from analyze_ablation import read_ops

one = read_ops(sys.argv[2] + "/ops_one")
two = read_ops(sys.argv[2] + "/ops_two")
print("one process: %s, two processes: %s" % (one, two))
sys.exit(not (one and two == 2 * one))
EOF
  then

    ok "analyze_ablation.py adds up the operations of all processes"

  else

    fail "analyze_ablation.py does not add up the operations of all processes"

  fi

else

  fail "could not build test-state-machine.c"
  cat "${WORKDIR}/machine.log"

fi

if [ ${CODE} -eq 0 ]; then

  say "${GREEN}[+] state fuzzing ablation tests passed${RESET}"

else

  say "${RED}[!] state fuzzing ablation tests failed${RESET}"

fi

exit ${CODE}
