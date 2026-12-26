#!/usr/bin/env bash
# Build and verify inside the Cloudflare container (run through scripts/cf_run.sh).
#   scripts/ci.sh [unit] [trace] [tools] [eest] [eest-all-tiers] [parity-quick] [parity]
# Needs NEED_EEST=1 for the EEST steps and NEED_BENCH=1 for the parity steps.
set -uo pipefail
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release > /dev/null || exit 1
if ! ninja -C build > /tmp/build.log 2>&1; then
  grep -E "error|FAILED|undefined" /tmp/build.log | head -40
  exit 1
fi
grep -E "warning" /tmp/build.log | sort | uniq -c | head -10
run_eest() {
  local report
  report=$(mktemp)
  ./build/guillotine-cpp-eest --dir "$EEST_DIR" --threads 4 --max-failures 6 "$@" > "$report" 2>&1
  local result=$?
  tail -24 "$report"
  grep -Fxq 'EEST SUMMARY: passed=66652 failed=0 total=66652' "$report" || result=1
  rm -f "$report"
  return "$result"
}
status=0
for step in "$@"; do
  case "$step" in
    unit) ./build/guillotine_cpp_tests 2>&1 | tail -12 || status=1 ;;
    trace) node scripts/check_trace.mjs || status=1 ;;
    tools)
      bash scripts/check_cache.sh || status=1
      cmake -B build-stats -G Ninja -DCMAKE_BUILD_TYPE=Release -DGUILLOTINE_OPSTATS=ON &&
        ninja -C build-stats guillotine-cpp-bench &&
        node scripts/check_tools.mjs ./build-stats/guillotine-cpp-bench || status=1 ;;
    eest) run_eest || status=1 ;;
    eest-all-tiers)
      for mode in "" "--tier0" "--tier1" "--tier1 --no-fusion"; do
        echo "== eest mode [${mode:-adaptive}]"
        # shellcheck disable=SC2086
        run_eest $mode || status=1
      done ;;
    parity-quick)
      node scripts/parity.mjs /tmp/workloads ./build/guillotine-cpp-bench /tmp/bins/guillotine-compare --expect-pairs 90 --quick 2>&1 | tail -96 || status=1 ;;
    parity)
      node scripts/parity.mjs /tmp/workloads ./build/guillotine-cpp-bench /tmp/bins/guillotine-compare \
        --expect-pairs 90 --rounds "${ROUNDS:-3}" --out /tmp/parity.json --md /tmp/parity.md 2>&1 | tail -96 || status=1 ;;
    *) echo "unknown step: $step"; status=1 ;;
  esac
done
exit $status
