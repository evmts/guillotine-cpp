# Benchmarks

Across 45 workloads, guillotine-cpp ran at **1.352× the speed of Zig Guillotine warm and 1.315× cold**. All 270 paired comparisons agreed on success, gas and output bytes. With identical lifecycle and sampling rules on both C++ builds, the interpreter changes yielded **1.031× warm and 1.006× cold**.

## Measurement

Cloudflare job `f3bb3212000735d115a48084` ran on 4 AMD EPYC vCPUs, Linux 6.18.66 and Debian Clang 20.1.8 with `-O3 -march=native -flto=thin`. A clean build passed 39 unit cases (647,291 checks) and all 66,652 Frontier–Osaka EEST v21.0.3 cases in each of four modes before the timers ran.

Each round uses 20 requested warmups (capped using preflight time, with a minimum of two), 15–200 samples and a 1.5 s target. Engines take turns running first. Each table entry is the middle of three round medians. Every individual sample is checked against preflight and every round is checked across engines. Each workload has equal weight in the geometric mean.

Warm samples use a long-lived EVM with normal adaptive promotion. Cold samples time initialization on prepared genesis state and use fresh EVM stacks, frame memory, jump bitmaps and schedules. Both modes time execution, result capture and rollback. Both runners exclude result comparison and cold teardown. Process initialization, crypto setup and parsing genesis sit outside the measurement.

The Zig reference was the bundled `guillotine-compare` interpreter, engine `guillotine`, SHA-256 `03074a2cd7a456aa766641785727d2aef053c341b911460c911e990c6f019ca7`. The workload manifest SHA-256 was `0bb700b051bf3b6d05fcfcced330101c568aaa651075f130260d9ba9f46845f6`.

The control comparison ran separately in the same container. Both C++ binaries used the corrected benchmark, EVM-scoped frame storage, compact analyzer allocation and fork-aware precompile warmth. The control retained the arithmetic, dispatch handlers, fusion patterns, JUMPDEST search and ECRECOVER wrapper from `7f5be743`. “C++ vs Zig” and “C++ vs control” each use the optimized time measured in their own pair. Absolute times can drift even within a single job.

The previous report published 1.42× warm and 1.49× cold (its detailed cold table said 1.48×). It selected each engine’s fastest round independently, forced eager warm C++ preflight and reused cold allocations. The control below isolates interpreter changes under the current method. [Audit and profiles](PERF_REVIEW.md)

```sh
NEED_EEST=1 NEED_BENCH=1 ./scripts/cf_run.sh './scripts/ci.sh unit eest-all-tiers parity && cat /tmp/parity.md'
```

## Warm results

C++ beat Zig on 36 of 45 workloads. The geometric means were 1.352× against Zig and 1.031× against the C++ control.

| Workload | Gas | Zig | Optimized (Zig run) | Speed vs Zig | C++ control | Optimized (control run) | Speed vs control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| snailtracer | 205,087,902 | 37.56 ms | 32.64 ms | 1.15× | 34.20 ms | 32.73 ms | 1.04× |
| erc20_transfer | 13,529,850 | 5.93 ms | 5.53 ms | 1.07× | 5.70 ms | 5.66 ms | 1.01× |
| hash_10k | 2,572,907 | 3.32 ms | 3.32 ms | 1.00× | 3.36 ms | 3.16 ms | 1.07× |
| fibonacci | 84,203 | 15.14 µs | 8.28 µs | 1.83× | 8.33 µs | 8.29 µs | 1.00× |
| factorial | 87,203 | 13.86 µs | 9.59 µs | 1.44× | 14.22 µs | 11.36 µs | 1.25× |
| bswap64 | 21,986 | 780 ns | 480 ns | 1.62× | 529 ns | 590 ns | 0.90× |
| counter | 43,363 | 1.11 µs | 311 ns | 3.57× | 350 ns | 240 ns | 1.46× |
| weth | 51,318 | 2.02 µs | 1.26 µs | 1.60× | 1.24 µs | 1.29 µs | 0.96× |
| usdc_proxy | 25,644 | 640 ns | 375 ns | 1.71× | 355 ns | 271 ns | 1.31× |
| fiat_token | 23,445 | 580 ns | 305 ns | 1.90× | 420 ns | 320 ns | 1.31× |
| uniswap_v2_pair | 23,568 | 670 ns | 370 ns | 1.81× | 389 ns | 390 ns | 1.00× |
| uniswap_v3_pool | 79,765 | 10.13 µs | 9.51 µs | 1.07× | 11.84 µs | 11.48 µs | 1.03× |
| seaport | 24,051 | 1.48 µs | 610 ns | 2.43× | 814.5 ns | 600 ns | 1.36× |
| curve_stableswap | 157,780 | 31.77 µs | 31.27 µs | 1.02× | 30.45 µs | 30.42 µs | 1.00× |
| burntpix | 92,399,448 | 28.83 ms | 22.06 ms | 1.31× | 23.08 ms | 22.22 ms | 1.04× |
| push0_proxy | 23,652 | 500 ns | 190 ns | 2.63× | 200 ns | 210 ns | 0.95× |
| precompile_ecrecover | 25,676 | 28.74 µs | 37.04 µs | 0.78× | 39.46 µs | 37.08 µs | 1.06× |
| precompile_sha256 | 61,900 | 1.20 µs | 820 ns | 1.46× | 790 ns | 790 ns | 1.00× |
| precompile_modexp | 3,699,628 | 1.33 ms | 1.37 ms | 0.97× | 1.35 ms | 1.38 ms | 0.98× |
| precompile_bn254_pairing | 140,120 | 571.88 µs | 850.99 µs | 0.67× | 893.47 µs | 834.21 µs | 1.07× |
| precompile_bls12_381 | 29,320 | 3.90 µs | 4.31 µs | 0.90× | 4.30 µs | 4.50 µs | 0.96× |
| precompile_kzg | 73,988 | 993.07 µs | 1.37 ms | 0.73× | 1.38 ms | 1.37 ms | 1.01× |
| precompile_p256verify | 30,460 | 50.84 µs | 73.16 µs | 0.69× | 66.69 µs | 69.92 µs | 0.95× |
| onchain_lm_v2 | 456,640,284 | 170.80 ms | 131.81 ms | 1.30× | 191.51 ms | 137.76 ms | 1.39× |
| aggregation_router_v6 | 321,324 | 131.84 µs | 108.53 µs | 1.21× | 96.78 µs | 109.95 µs | 0.88× |
| universal_router | 116,932 | 29.61 µs | 27.82 µs | 1.06× | 30.07 µs | 29.92 µs | 1.01× |
| entry_point_v0_7 | 251,245 | 153.73 µs | 159.37 µs | 0.96× | 184.71 µs | 172.31 µs | 1.07× |
| curve_tricrypto2 | 100,307 | 24.72 µs | 23.55 µs | 1.05× | 22.59 µs | 24.26 µs | 0.93× |
| balancer_vault | 77,348 | 23.68 µs | 34.73 µs | 0.68× | 34.46 µs | 37.10 µs | 0.93× |
| succinct_staking | 49,735 | 4.24 µs | 3.75 µs | 1.13× | 4.91 µs | 3.51 µs | 1.40× |
| uniswap_v4_pool_manager | 100,521 | 7.20 µs | 4.70 µs | 1.53× | 4.67 µs | 5.43 µs | 0.86× |
| curve_3pool | 55,057 | 8.61 µs | 13.19 µs | 0.65× | 13.05 µs | 12.85 µs | 1.02× |
| usdt | 41,285 | 3.04 µs | 2.67 µs | 1.14× | 2.64 µs | 2.64 µs | 1.00× |
| univ2_router | 22,601 | 760 ns | 660 ns | 1.15× | 600 ns | 640 ns | 0.94× |
| airdrop | 23,435 | 930 ns | 330 ns | 2.82× | 250 ns | 250 ns | 1.00× |
| bswap64_opt | 21,836 | 740 ns | 430 ns | 1.72× | 440 ns | 565 ns | 0.78× |
| loop_arithmetic | 154,141 | 58.30 µs | 50.95 µs | 1.14× | 51.63 µs | 51.49 µs | 1.00× |
| loop_memory | 143,910 | 39.75 µs | 30.77 µs | 1.29× | 30.84 µs | 30.95 µs | 1.00× |
| loop_storage | 427,409 | 24.02 µs | 19.34 µs | 1.24× | 20.28 µs | 20.78 µs | 0.98× |
| loop_staticcall | 68,576 | 25.72 µs | 16.20 µs | 1.59× | 16.67 µs | 19.41 µs | 0.86× |
| cold_large_contract | 21,036 | 410 ns | 170 ns | 2.41× | 230 ns | 250 ns | 0.92× |
| loop_keccak_unique | 199,200 | 610.91 µs | 569.90 µs | 1.07× | 613.79 µs | 576.38 µs | 1.06× |
| loop_transient_storage | 540,116 | 81.42 µs | 36.08 µs | 2.26× | 34.55 µs | 32.46 µs | 1.06× |
| deep_call_revert | 745,513 | 19.46 µs | 4.59 µs | 4.24× | 7.38 µs | 6.83 µs | 1.08× |
| loop_create2_deploy | 1,103,743 | 66.01 µs | 27.42 µs | 2.41× | 24.29 µs | 25.09 µs | 0.97× |

## Cold results

C++ beat Zig on 35 of 45 workloads. The geometric means were 1.315× against Zig and 1.006× against the C++ control.

| Workload | Gas | Zig | Optimized (Zig run) | Speed vs Zig | C++ control | Optimized (control run) | Speed vs control |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| snailtracer | 205,087,902 | 44.59 ms | 32.85 ms | 1.36× | 33.59 ms | 32.73 ms | 1.03× |
| erc20_transfer | 13,529,850 | 6.71 ms | 7.08 ms | 0.95× | 7.12 ms | 7.15 ms | 1.00× |
| hash_10k | 2,572,907 | 3.79 ms | 3.32 ms | 1.14× | 3.26 ms | 3.27 ms | 1.00× |
| fibonacci | 84,203 | 18.96 µs | 9.85 µs | 1.93× | 10.62 µs | 9.30 µs | 1.14× |
| factorial | 87,203 | 13.98 µs | 9.36 µs | 1.49× | 11.73 µs | 9.33 µs | 1.26× |
| bswap64 | 21,986 | 1.17 µs | 840 ns | 1.39× | 1.26 µs | 1.16 µs | 1.09× |
| counter | 43,363 | 1.01 µs | 491 ns | 2.06× | 490 ns | 870 ns | 0.56× |
| weth | 51,318 | 2.53 µs | 1.75 µs | 1.45× | 1.75 µs | 1.74 µs | 1.01× |
| usdc_proxy | 25,644 | 1.16 µs | 829 ns | 1.40× | 900 ns | 835 ns | 1.08× |
| fiat_token | 23,445 | 871 ns | 1.31 µs | 0.66× | 1.38 µs | 1.33 µs | 1.03× |
| uniswap_v2_pair | 23,568 | 1.06 µs | 715.5 ns | 1.48× | 710 ns | 710 ns | 1.00× |
| uniswap_v3_pool | 79,765 | 17.59 µs | 14.88 µs | 1.18× | 12.10 µs | 12.39 µs | 0.98× |
| seaport | 24,051 | 1.24 µs | 1.01 µs | 1.23× | 960 ns | 1.37 µs | 0.70× |
| curve_stableswap | 157,780 | 51.57 µs | 61.70 µs | 0.84× | 64.88 µs | 60.70 µs | 1.07× |
| burntpix | 92,399,448 | 30.92 ms | 24.49 ms | 1.26× | 27.15 ms | 25.32 ms | 1.07× |
| push0_proxy | 23,652 | 640 ns | 615.5 ns | 1.04× | 370 ns | 380 ns | 0.97× |
| precompile_ecrecover | 25,676 | 28.55 µs | 39.20 µs | 0.73× | 37.32 µs | 39.52 µs | 0.94× |
| precompile_sha256 | 61,900 | 1.38 µs | 970 ns | 1.42× | 970 ns | 960 ns | 1.01× |
| precompile_modexp | 3,699,628 | 1.33 ms | 1.35 ms | 0.98× | 1.34 ms | 1.34 ms | 1.00× |
| precompile_bn254_pairing | 140,120 | 652.93 µs | 862.99 µs | 0.76× | 842.53 µs | 821.67 µs | 1.03× |
| precompile_bls12_381 | 29,320 | 4.22 µs | 5.10 µs | 0.83× | 4.00 µs | 4.86 µs | 0.82× |
| precompile_kzg | 73,988 | 970.69 µs | 1.34 ms | 0.72× | 1.37 ms | 1.34 ms | 1.02× |
| precompile_p256verify | 30,460 | 55.63 µs | 76.45 µs | 0.73× | 66.58 µs | 70.52 µs | 0.94× |
| onchain_lm_v2 | 456,640,284 | 192.10 ms | 130.86 ms | 1.47× | 182.55 ms | 128.68 ms | 1.42× |
| aggregation_router_v6 | 321,324 | 304.50 µs | 156.28 µs | 1.95× | 143.10 µs | 160.22 µs | 0.89× |
| universal_router | 116,932 | 75.77 µs | 44.06 µs | 1.72× | 46.41 µs | 47.74 µs | 0.97× |
| entry_point_v0_7 | 251,245 | 221.31 µs | 198.09 µs | 1.12× | 201.75 µs | 209.63 µs | 0.96× |
| curve_tricrypto2 | 100,307 | 70.03 µs | 41.13 µs | 1.70× | 39.07 µs | 39.15 µs | 1.00× |
| balancer_vault | 77,348 | 64.02 µs | 47.15 µs | 1.36× | 43.48 µs | 45.35 µs | 0.96× |
| succinct_staking | 49,735 | 17.98 µs | 6.86 µs | 2.62× | 6.84 µs | 6.87 µs | 1.00× |
| uniswap_v4_pool_manager | 100,521 | 9.39 µs | 5.81 µs | 1.62× | 5.84 µs | 5.80 µs | 1.01× |
| curve_3pool | 55,057 | 15.43 µs | 15.04 µs | 1.03× | 15.91 µs | 15.28 µs | 1.04× |
| usdt | 41,285 | 3.84 µs | 3.34 µs | 1.15× | 3.24 µs | 3.32 µs | 0.98× |
| univ2_router | 22,601 | 1.53 µs | 1.19 µs | 1.29× | 1.57 µs | 1.23 µs | 1.28× |
| airdrop | 23,435 | 1.04 µs | 805 ns | 1.29× | 815 ns | 760 ns | 1.07× |
| bswap64_opt | 21,836 | 1.11 µs | 800 ns | 1.39× | 880 ns | 830 ns | 1.06× |
| loop_arithmetic | 154,141 | 51.91 µs | 52.73 µs | 0.98× | 53.37 µs | 51.21 µs | 1.04× |
| loop_memory | 143,910 | 39.77 µs | 33.37 µs | 1.19× | 45.51 µs | 45.42 µs | 1.00× |
| loop_storage | 427,409 | 31.64 µs | 23.50 µs | 1.35× | 25.18 µs | 21.47 µs | 1.17× |
| loop_staticcall | 68,576 | 25.71 µs | 19.71 µs | 1.30× | 26.23 µs | 24.80 µs | 1.06× |
| cold_large_contract | 21,036 | 540 ns | 410 ns | 1.32× | 420 ns | 410 ns | 1.02× |
| loop_keccak_unique | 199,200 | 623.45 µs | 593.32 µs | 1.05× | 553.35 µs | 592.27 µs | 0.93× |
| loop_transient_storage | 540,116 | 85.45 µs | 40.05 µs | 2.13× | 36.40 µs | 36.04 µs | 1.01× |
| deep_call_revert | 745,513 | 108.43 µs | 13.51 µs | 8.03× | 14.63 µs | 13.71 µs | 1.07× |
| loop_create2_deploy | 1,103,743 | 67.88 µs | 27.84 µs | 2.44× | 27.36 µs | 27.96 µs | 0.98× |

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
