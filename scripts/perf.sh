#!/usr/bin/env bash
# Profiles benchmark workloads with perf inside the Cloudflare container.
#   scripts/perf.sh <mode> <workload> [<workload> ...]
set -uo pipefail
mode="$1"; shift
command -v perf > /dev/null || apt-get install -y -qq linux-perf > /dev/null 2>&1
for w in "$@"; do
  echo "=== PERF $mode $w"
  perf record -q -o /tmp/perf.data -F 5000 ./build/guillotine-cpp-bench --workload "/tmp/workloads/$w.json" \
    --mode "$mode" --min-samples 40 --max-samples 2000 --target-ms 1500 > /dev/null 2>&1
  perf report -i /tmp/perf.data --stdio --no-children 2> /dev/null | grep -v "^#" | grep -v "^$" \
    | sed -e 's/guillotine::(anonymous namespace):://g' -e 's/guillotine-cpp-  guillotine-cpp-bench  //' | head -"${TOP:-16}"
done
# Optional: ANNOTATE="sym1 sym2" prints the hottest instructions of those symbols from the last profile.
if [[ -n "${ANNOTATE:-}" ]]; then
  command -v objdump > /dev/null || apt-get install -y -qq binutils > /dev/null 2>&1
  for sym in $ANNOTATE; do
    echo "=== ANNOTATE $sym"
    perf annotate -i /tmp/perf.data --stdio -s "$sym" 2> /dev/null | awk '$1+0 >= 1.2' | cut -c1-150 | head -45
  done
fi
