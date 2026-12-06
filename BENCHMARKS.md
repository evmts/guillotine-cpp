# Benchmarks

Guillotine C++ measured **1.600× Zig warm and 1.602× cold** on the 214-workload fleet benchmark. The previous C++ implementation, rebuilt from `010f1504` and interleaved in the same container, measured 1.554× and 1.424×. The fleet composite rose **3.0% warm and 12.5% cold** against that control.

## 214-workload fleet

Cloudflare job `52876288887718c940da0aa9` ran all three engines on four AMD EPYC vCPUs. The runner rotated engine order per workload and used two warmups, 5–15 samples, and a 25 ms target. All 214 workloads agreed on success, gas used, and output bytes in both modes. The composite is the fleet runner’s clipped, category-weighted score. The flat column gives equal weight to every workload. All speed ratios in this table use Zig Guillotine as the reference.

| Mode | C++ build | Fleet composite | Micro | Combo | Realistic | Flat | Wins vs Zig |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Warm | Previous | 1.554× | 1.620× | 1.590× | 1.463× | 1.545× | 154/214 |
| Warm | This sprint | **1.600×** | 1.609× | 1.724× | 1.492× | 1.538× | 150/214 |
| Cold | Previous | 1.424× | 1.491× | 1.534× | 1.276× | 1.440× | 137/214 |
| Cold | This sprint | **1.602×** | 1.726× | 1.883× | 1.294× | 1.712× | 156/214 |

The previous fleet board recorded 1.584× warm and 1.369× cold in a different job. In this run, cold combos improved from 1.534× to 1.883× Zig. The warm fleet composite improved even as the flat score and win count fell slightly. Warm `sto_sload_warm_set_256` took 33.55 µs versus 23.50 µs in the C++ control. Warm `log_topics_0_to_4_sweep` fell from 15.55 µs to 10.17 µs.

## 45-workload cross-EVM suite

Cloudflare job `5f8e75c1f9f604f5b9ff2278` measured **1.389× warm and 1.290× cold** relative to Zig. All **270/270** paired rounds matched on success, gas, and output. The companion control job `0eb2cdf6585017e2ac62c734` measured **1.108× warm and 1.033× cold** relative to `010f1504` with the same sampling rules.

On the cold path, `fiat_token` reached 1.71× Zig (520 ns versus 890 ns). `curve_stableswap` improved 1.13× against the previous C++ build and remained at 0.90× Zig (51.14 µs versus 46.23 µs). Cold `uniswap_v3_pool` regressed to 0.44× the previous C++ speed in the control job.

Each benchmark uses three rounds per workload and mode, alternating which engine runs first. Round medians use 15–200 samples with a 1.5 s target and up to 20 warmups (capped for slow workloads). Each reported time is the middle of three medians. Each workload contributes equally to the suite geometric mean.

Warm samples use the production adaptive policy on a long-lived EVM. Cold samples construct a fresh EVM on prepared genesis. Both include execution, result capture and rollback. Genesis decoding, result comparison and cold destruction sit outside the timer. The new implementation reuses a thread-local stack allocation across samples, including cold samples. Each cold EVM starts with an empty logical stack, fresh frame memory, cold code, and fresh storage tables.

| Workload | Gas | Warm C++ | Warm vs Zig | Warm vs previous C++ | Cold C++ | Cold vs Zig | Cold vs previous C++ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| snailtracer | 205,087,902 | 34.29 ms | 1.07× | 1.03× | 32.64 ms | 1.36× | 0.95× |
| erc20_transfer | 13,529,850 | 5.21 ms | 1.13× | 1.01× | 6.59 ms | 1.00× | 1.05× |
| hash_10k | 2,572,907 | 3.38 ms | 0.96× | 1.01× | 3.16 ms | 1.14× | 0.98× |
| fibonacci | 84,203 | 10.84 µs | 1.62× | 1.18× | 8.95 µs | 1.78× | 1.62× |
| factorial | 87,203 | 9.03 µs | 1.99× | 0.96× | 9.29 µs | 1.47× | 1.12× |
| bswap64 | 21,986 | 460 ns | 1.72× | 0.74× | 1.10 µs | 1.02× | 1.31× |
| counter | 43,363 | 210 ns | 3.24× | 1.41× | 390 ns | 2.56× | 1.57× |
| weth | 51,318 | 1.66 µs | 1.20× | 1.30× | 1.71 µs | 1.46× | 1.03× |
| usdc_proxy | 25,644 | 240 ns | 2.58× | 0.85× | 750 ns | 1.53× | 1.10× |
| fiat_token | 23,445 | 200 ns | 2.85× | 1.23× | 520 ns | 1.71× | 2.79× |
| uniswap_v2_pair | 23,568 | 400 ns | 1.57× | 1.41× | 651 ns | 1.71× | 1.25× |
| uniswap_v3_pool | 79,765 | 7.32 µs | 1.08× | 1.33× | 16.09 µs | 0.87× | 0.44× |
| seaport | 24,051 | 780 ns | 1.19× | 1.15× | 750 ns | 1.57× | 1.23× |
| curve_stableswap | 157,780 | 31.66 µs | 1.11× | 0.99× | 51.13 µs | 0.90× | 1.13× |
| burntpix | 92,399,448 | 22.75 ms | 1.26× | 1.07× | 26.48 ms | 1.16× | 0.98× |
| push0_proxy | 23,652 | 180 ns | 2.61× | 0.88× | 260 ns | 2.27× | 2.41× |
| precompile_ecrecover | 25,676 | 37.17 µs | 0.82× | 1.00× | 37.09 µs | 0.77× | 1.01× |
| precompile_sha256 | 61,900 | 791 ns | 1.40× | 0.98× | 840 ns | 1.39× | 1.16× |
| precompile_modexp | 3,699,628 | 1.35 ms | 0.93× | 0.99× | 1.35 ms | 0.97× | 1.03× |
| precompile_bn254_pairing | 140,120 | 846.68 µs | 0.68× | 1.01× | 880.01 µs | 0.65× | 1.01× |
| precompile_bls12_381 | 29,320 | 3.80 µs | 0.88× | 0.99× | 4.96 µs | 0.89× | 1.04× |
| precompile_kzg | 73,988 | 1.37 ms | 0.69× | 1.02× | 1.32 ms | 0.69× | 1.04× |
| precompile_p256verify | 30,460 | 59.24 µs | 0.92× | 1.08× | 60.35 µs | 0.85× | 1.09× |
| onchain_lm_v2 | 456,640,284 | 142.74 ms | 1.15× | 0.88× | 138.22 ms | 1.27× | 0.89× |
| aggregation_router_v6 | 321,324 | 92.52 µs | 1.26× | 1.01× | 496.64 µs | 0.63× | 0.34× |
| universal_router | 116,932 | 23.16 µs | 1.39× | 1.21× | 48.54 µs | 1.47× | 0.86× |
| entry_point_v0_7 | 251,245 | 147.62 µs | 0.97× | 1.08× | 220.93 µs | 0.98× | 0.88× |
| curve_tricrypto2 | 100,307 | 22.51 µs | 0.87× | 0.98× | 79.01 µs | 0.92× | 0.54× |
| balancer_vault | 77,348 | 23.00 µs | 1.16× | 1.54× | 72.34 µs | 0.91× | 0.81× |
| succinct_staking | 49,735 | 4.74 µs | 0.96× | 1.35× | 8.92 µs | 1.88× | 0.72× |
| uniswap_v4_pool_manager | 100,521 | 3.79 µs | 1.88× | 1.30× | 8.16 µs | 1.03× | 1.04× |
| curve_3pool | 55,057 | 8.89 µs | 0.96× | 1.63× | 25.75 µs | 0.63× | 0.52× |
| usdt | 41,285 | 2.03 µs | 1.50× | 1.32× | 3.04 µs | 1.27× | 1.03× |
| univ2_router | 22,601 | 400 ns | 2.65× | 1.78× | 3.52 µs | 0.71× | 0.52× |
| airdrop | 23,435 | 210 ns | 2.67× | 1.06× | 630 ns | 1.68× | 1.12× |
| bswap64_opt | 21,836 | 540 ns | 1.37× | 1.71× | 1.09 µs | 1.03× | 1.41× |
| loop_arithmetic | 154,141 | 52.82 µs | 1.03× | 1.01× | 54.48 µs | 0.99× | 1.02× |
| loop_memory | 143,910 | 34.03 µs | 1.17× | 1.07× | 31.10 µs | 1.31× | 1.06× |
| loop_storage | 427,409 | 18.35 µs | 1.37× | 1.43× | 23.84 µs | 1.41× | 1.41× |
| loop_staticcall | 68,576 | 16.40 µs | 1.45× | 1.02× | 27.05 µs | 1.42× | 1.06× |
| cold_large_contract | 21,036 | 230 ns | 1.83× | 0.82× | 270 ns | 3.30× | 1.70× |
| loop_keccak_unique | 199,200 | 561.03 µs | 1.05× | 0.99× | 551.95 µs | 1.02× | 1.05× |
| loop_transient_storage | 540,116 | 33.12 µs | 2.68× | 0.97× | 34.47 µs | 2.39× | 1.07× |
| deep_call_revert | 745,513 | 4.64 µs | 3.09× | 1.13× | 8.23 µs | 13.45× | 1.53× |
| loop_create2_deploy | 1,103,743 | 25.38 µs | 2.46× | 0.93× | 28.46 µs | 2.29× | 0.96× |

The times shown were measured alongside Zig. Each “vs previous C++” ratio uses both timings from the separate control job. The earlier audit contains the complete measurements from the prior sprint. [Previous benchmark report](https://github.com/evmts/guillotine-cpp/blob/010f1504fdb652aacc570a36db090158e5ac7dc5/BENCHMARKS.md)

## Consensus and tracing

Cloudflare job `a3aa48c3fc48525403cee5e9` passed 48 unit cases (655,552 checks), canonical trace/profile validation, and **66,652/66,652 EEST v21.0.3** cases in each of adaptive, Tier 0, eager Tier 1, and eager Tier 1 without fusion.

The C++ and C ports produced matching PCs, opcodes, names, remaining gas, depths, complete stacks, memory sizes, refunds, tiers and transaction summaries across **43,504 steps** from six workloads. These included `fiat_token`, `curve_stableswap`, and `deep_call_revert`. C++ reports the static gas cost available before each instruction. C reports zero for some dynamic-cost instructions. The fleet format permits both. Cloudflare jobs `041640bc48b02dd18ad18892` (C++) and `fbcdd6bdb86c7aeabd978b95` (C) produced the traces.

Cloudflare job `aae6b70ecead2ccdd8b417c3` validated all 90 warm/cold profiles against Zig and checked that the ordinary core archive has zero trace symbols. On `onchain_lm_v2`, the warm profile counted 133,832,441 logical opcodes and 86,295,513 dispatches, including 6,640,047 executions of `DUP_ADD_MLOAD`. Cold `fiat_token` stayed entirely in Tier 0 for 76 opcodes. Cold `curve_stableswap` compiled 60 blocks and executed 22,255 of 24,248 logical opcodes in Tier 1.

## Reproduction

```sh
NEED_EEST=1 ./scripts/cf_run.sh './scripts/ci.sh unit trace eest-all-tiers'
NEED_BENCH=1 ./scripts/cf_run.sh './scripts/ci.sh parity && cat /tmp/parity.md'
NEED_BENCH=1 NEED_HILLCLIMB=1 ./scripts/cf_run.sh './scripts/ci.sh unit &&
  ln -s /work/build/guillotine-cpp-bench /tmp/bins/guillotine-cpp-bench &&
  python3 /tmp/hillclimb/runner/hillclimb.py --workloads-dir /tmp/hillclimb/workloads/dev \
    --bins-dir /tmp/bins --engines guillotine,guillotine-cpp --tier full \
    --warmup 2 --min-samples 5 --max-samples 15 --target-ms 25'
```

The fleet workload manifest SHA-256 was `f04d48f78dbfee9baf7881117969792cdf8f583614efcc915ecc86caf2ca28ce`. The Zig runner’s SHA-256 was `03074a2cd7a456aa766641785727d2aef053c341b911460c911e990c6f019ca7`.

## Earlier optimization runs

Each row is one change set, measured in its own container job with the quick sampler
(3 to 5 samples). Jobs differ by 20 to 40 percent in absolute speed, so read the trend, not the
decimals. The final row records the historical fastest-of-three run.

| Step | Change | Warm geomean | Cold geomean |
| --- | --- | ---: | ---: |
| 0 | First complete build: two tiers, 16 superinstructions | 1.20x | 0.30x |
| 1 | Row-wise Keccak with rolling column parity; pooled depth slots; size-scaled tier promotion; scratch-buffer analyzer; warm mode pre-analyzes | 1.40x | 1.00x |
| 2 | Local 32-byte JUMPDEST proof in Tier 0; 20 more superinstructions chosen from opcode n-gram counts | 1.51x | 1.16x |
| 3 | Backward-boundary fallback for JUMPDEST proof | 1.45x | 1.38x |
| 4 | Reciprocal division for single-limb divisors and constant-divisor `PUSH; SWAP1; DIV`; inline warm `SLOAD`/`TLOAD`/`TSTORE`; one-multiply slot hash; inline journal push | 1.54x | 1.51x |
| 5 | Register-only shifts; wide spill before slow paths and scalar reloads to stop store-forwarding stalls; reciprocal Knuth digits; SIMD JUMPDEST proof | 1.54x | 1.37x |
| 6 | Column-wise multiply; single-compare block stack check; scalar small loops in division | **1.42x** (3 rounds) | **1.49x** (3 rounds) |

Profile-backed findings behind steps 4 to 6 (`scripts/perf.sh`):

| Workload | Before | Finding | After |
| --- | --- | --- | --- |
| `onchain_lm_v2` | 60% of time in `SHL`/`SAR` | shift went through a stack buffer read back with a wider load | 24% |
| `loop_arithmetic` | 45% in `udivrem` | four hardware divisions per 256-by-64 division | reciprocal computed once at analysis time |
| `loop_transient_storage` | 84% in `TLOAD`/`TSTORE` wrappers | value re-read with a 32-byte load right after four 8-byte stores | 0.75x to 2.7x vs Zig |
| `fiat_token` cold | 8.0 us | full JUMPDEST scan on first jump | about 1.4 us |
