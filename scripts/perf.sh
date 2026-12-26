#!/usr/bin/env bash
# Profiles benchmark workloads with perf inside the Cloudflare container.
#   scripts/perf.sh <mode> <workload> [<workload> ...]
set -euo pipefail
if (( $# < 2 )); then echo "usage: perf.sh <mode> <workload> ..." >&2; exit 2; fi
mode="$1"; shift
command -v perf >/dev/null || apt-get install -y -qq linux-perf >/dev/null
command -v perf >/dev/null || { echo "perf is required" >&2; exit 1; }
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
index=0
for w in "$@"; do
  echo "=== PERF $mode $w"
  data="$scratch/record-$((++index)).data"
  perf record -q -o "$data" -F 5000 ./build/guillotine-cpp-bench --workload "/tmp/workloads/$w.json" \
    --mode "$mode" --min-samples 40 --max-samples 2000 --target-ms 1500 > /dev/null
  [[ -s "$data" ]] || { echo "empty recording for $w" >&2; exit 1; }
  perf report -i "$data" --stdio --no-children > "$scratch/report"
  # Consume the entire report so pipefail cannot mistake a closed pipe for a failure.
  awk -v top="${TOP:-16}" '/^[[:space:]]*[0-9.]+%/ {if (++n <= top) print} END {exit !n}' "$scratch/report" \
    | sed -e 's/guillotine::(anonymous namespace):://g' -e 's/guillotine-cpp-  guillotine-cpp-bench  //'
done
if [[ -n "${ANNOTATE:-}" ]]; then
  command -v objdump >/dev/null || apt-get install -y -qq binutils >/dev/null
  command -v objdump >/dev/null || { echo "objdump is required" >&2; exit 1; }
  for sym in $ANNOTATE; do
    echo "=== ANNOTATE $sym"
    perf annotate -i "$data" --stdio -s "$sym" > "$scratch/annotation"
    awk '$1+0 >= 1.2 && ++n <= 45 {print substr($0,1,150)} END {exit !n}' "$scratch/annotation"
  done
fi
