#!/usr/bin/env bash
# Build and verify inside the Cloudflare container (run through scripts/cf_run.sh).
#   scripts/ci.sh [unit] [eest] [eest-all-tiers] [parity-quick] [parity]
# Needs NEED_EEST=1 for the EEST steps and NEED_BENCH=1 for the parity steps.
set -uo pipefail
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release > /dev/null || exit 1
if ! ninja -C build > /tmp/build.log 2>&1; then
  grep -E "error|FAILED|undefined" /tmp/build.log | head -40
  exit 1
fi
grep -E "warning" /tmp/build.log | sort | uniq -c | head -10
status=0
for step in "$@"; do
  case "$step" in
    unit) ./build/guillotine_cpp_tests 2>&1 | tail -12 || status=1 ;;
    eest) ./build/guillotine-cpp-eest --dir "$EEST_DIR" --threads 4 --max-failures 6 2>&1 | tail -24 || status=1 ;;
    eest-all-tiers)
      for mode in "" "--tier0" "--tier1" "--tier1 --no-fusion"; do
        echo "== eest mode [${mode:-adaptive}]"
        # shellcheck disable=SC2086
        ./build/guillotine-cpp-eest --dir "$EEST_DIR" --threads 4 --max-failures 4 $mode 2>&1 | tail -16 || status=1
      done ;;
    parity-quick)
      node scripts/parity.mjs /tmp/workloads ./build/guillotine-cpp-bench /tmp/bins/guillotine-compare --quick 2>&1 | tail -96 || status=1 ;;
    parity)
      node scripts/parity.mjs /tmp/workloads ./build/guillotine-cpp-bench /tmp/bins/guillotine-compare \
        --rounds "${ROUNDS:-3}" --out /tmp/parity.json --md /tmp/parity.md 2>&1 | tail -96 || status=1 ;;
    *) echo "unknown step: $step"; status=1 ;;
  esac
done
exit $status
