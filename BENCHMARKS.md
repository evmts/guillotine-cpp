# Benchmarks

guillotine-cpp against Zig Guillotine (`guillotine-compare`, build `cbf0abf`) on the 45-workload
cross-EVM suite.

**Result: guillotine-cpp runs at 1.42x the speed of Zig Guillotine warm and 1.49x cold
(geometric mean over 45 workloads), with exact parity on all 90 workload/mode pairs.**

It is slower on 7 of 45 warm workloads: five precompile workloads, where the linked crypto
libraries set the time, plus `onchain_lm_v2` (0.86x) and `factorial` (0.95x). It is slower on
10 of 45 cold workloads: the same seven plus `curve_stableswap` (0.83x), `fiat_token` (0.85x),
and `fibonacci` (0.98x).

## Method

| Item | Value |
| --- | --- |
| Date | 2026-12-05 |
| Host | Cloudflare Container, 4 vCPU, AMD EPYC, Linux 6.18.66-cloudflare-microvm |
| Compiler | Debian clang 20.1.8, `-O3 -march=native -flto=thin`, libstdc++ 12 |
| Reference | prebuilt Zig `guillotine-compare` (ReleaseFast), engine `guillotine` |
| Harness | `scripts/parity.mjs --rounds 3`: both engines run in-process timers on the same workload file |
| Sampling | per run: 20 warmups (capped at 0.5 s), 15 to 200 samples, 1.5 s target; the reported time is the lower median of 3 interleaved rounds per engine |
| Parity gate | every pair must agree on `success`, exact `gas_used`, and byte-identical `output_hex` |

Both engines run in the same container job, alternating round by round, because timings on this
shared host shift by 20 to 40 percent between jobs. Compare the two columns of one row; do not
compare these absolute times with another run.

`warm` measures one transaction on a long-lived EVM with analyzed code. `cold` measures building
a fresh EVM and running one transaction with all code caches dropped.

Reproduce:

```sh
NEED_BENCH=1 ./scripts/cf_run.sh "./scripts/ci.sh parity && cat /tmp/parity.md"
```

## Results

"Speed vs Zig" is Zig median time divided by guillotine-cpp median time: above 1.00x means
guillotine-cpp is faster.

### warm mode

| Category | Workloads | guillotine-cpp faster on | Geomean speed vs Zig Guillotine |
| --- | ---: | ---: | ---: |
| classic | 8 | 7 | 1.50x |
| mainnet | 21 | 20 | 1.54x |
| precompile | 7 | 2 | 0.87x |
| opcode | 4 | 4 | 1.36x |
| stress | 5 | 5 | 1.96x |
| **all** | 45 | 38 | **1.42x** |

| Workload | Category | Fork | Gas used | Parity | Zig Guillotine | guillotine-cpp | Speed vs Zig |
| --- | --- | --- | ---: | :---: | ---: | ---: | ---: |
| snailtracer | classic | CANCUN | 205087902 | exact | 30.52 ms | 26.18 ms | 1.17x |
| erc20_transfer | classic | OSAKA | 13529850 | exact | 5.21 ms | 4.57 ms | 1.14x |
| hash_10k | classic | OSAKA | 2572907 | exact | 2.88 ms | 2.76 ms | 1.04x |
| fibonacci | classic | OSAKA | 84203 | exact | 9.52 us | 6.39 us | 1.49x |
| factorial | classic | OSAKA | 87203 | exact | 8.15 us | 8.55 us | 0.95x |
| bswap64 | classic | OSAKA | 21986 | exact | 650 ns | 330 ns | 1.97x |
| counter | classic | OSAKA | 43363 | exact | 615 ns | 220 ns | 2.80x |
| weth | mainnet | OSAKA | 51318 | exact | 1.72 us | 1.09 us | 1.58x |
| usdc_proxy | mainnet | OSAKA | 25644 | exact | 560 ns | 225 ns | 2.49x |
| fiat_token | mainnet | OSAKA | 23445 | exact | 500 ns | 190 ns | 2.63x |
| uniswap_v2_pair | mainnet | OSAKA | 23568 | exact | 560 ns | 210 ns | 2.67x |
| uniswap_v3_pool | mainnet | OSAKA | 79765 | exact | 6.06 us | 5.44 us | 1.11x |
| seaport | mainnet | OSAKA | 24051 | exact | 830 ns | 440 ns | 1.89x |
| curve_stableswap | mainnet | CANCUN | 157780 | exact | 23.89 us | 21.61 us | 1.11x |
| burntpix | mainnet | CANCUN | 92399448 | exact | 20.35 ms | 15.20 ms | 1.34x |
| push0_proxy | mainnet | OSAKA | 23652 | exact | 370 ns | 160 ns | 2.31x |
| precompile_ecrecover | precompile | OSAKA | 25676 | exact | 22.24 us | 29.94 us | 0.74x |
| precompile_sha256 | precompile | OSAKA | 61900 | exact | 980 ns | 820 ns | 1.20x |
| precompile_modexp | precompile | OSAKA | 3699628 | exact | 1.11 ms | 1.02 ms | 1.09x |
| precompile_bn254_pairing | precompile | OSAKA | 140120 | exact | 515.92 us | 620.52 us | 0.83x |
| precompile_bls12_381 | precompile | OSAKA | 29320 | exact | 2.79 us | 3.11 us | 0.90x |
| precompile_kzg | precompile | OSAKA | 73988 | exact | 786.11 us | 1.07 ms | 0.73x |
| precompile_p256verify | precompile | OSAKA | 30460 | exact | 39.33 us | 57.00 us | 0.69x |
| onchain_lm_v2 | mainnet | CANCUN | 456640284 | exact | 128.44 ms | 149.53 ms | 0.86x |
| aggregation_router_v6 | mainnet | OSAKA | 321324 | exact | 127.90 us | 103.58 us | 1.23x |
| universal_router | mainnet | OSAKA | 116932 | exact | 31.48 us | 26.24 us | 1.20x |
| entry_point_v0_7 | mainnet | OSAKA | 251245 | exact | 140.59 us | 137.04 us | 1.03x |
| curve_tricrypto2 | mainnet | OSAKA | 100307 | exact | 18.25 us | 15.32 us | 1.19x |
| balancer_vault | mainnet | OSAKA | 77348 | exact | 29.91 us | 27.62 us | 1.08x |
| succinct_staking | mainnet | OSAKA | 49735 | exact | 3.57 us | 2.34 us | 1.53x |
| uniswap_v4_pool_manager | mainnet | OSAKA | 100521 | exact | 5.77 us | 3.02 us | 1.91x |
| curve_3pool | mainnet | OSAKA | 55057 | exact | 8.86 us | 8.71 us | 1.02x |
| usdt | mainnet | OSAKA | 41285 | exact | 2.63 us | 1.81 us | 1.45x |
| univ2_router | mainnet | OSAKA | 22601 | exact | 611 ns | 270 ns | 2.26x |
| airdrop | mainnet | OSAKA | 23435 | exact | 500 ns | 180 ns | 2.78x |
| bswap64_opt | classic | OSAKA | 21836 | exact | 600 ns | 260 ns | 2.31x |
| loop_arithmetic | opcode | OSAKA | 154141 | exact | 53.34 us | 37.42 us | 1.43x |
| loop_memory | opcode | OSAKA | 143910 | exact | 32.22 us | 24.00 us | 1.34x |
| loop_storage | opcode | OSAKA | 427409 | exact | 20.88 us | 19.14 us | 1.09x |
| loop_staticcall | opcode | OSAKA | 68576 | exact | 21.11 us | 12.87 us | 1.64x |
| cold_large_contract | stress | OSAKA | 21036 | exact | 340 ns | 120 ns | 2.83x |
| loop_keccak_unique | stress | OSAKA | 199200 | exact | 505.89 us | 491.38 us | 1.03x |
| loop_transient_storage | stress | OSAKA | 540116 | exact | 63.31 us | 25.88 us | 2.45x |
| deep_call_revert | stress | OSAKA | 745513 | exact | 11.32 us | 4.37 us | 2.59x |
| loop_create2_deploy | stress | OSAKA | 1103743 | exact | 52.12 us | 33.11 us | 1.57x |

### cold mode

| Category | Workloads | guillotine-cpp faster on | Geomean speed vs Zig Guillotine |
| --- | ---: | ---: | ---: |
| classic | 8 | 6 | 1.49x |
| mainnet | 21 | 18 | 1.49x |
| precompile | 7 | 2 | 0.90x |
| opcode | 4 | 4 | 1.32x |
| stress | 5 | 5 | 3.30x |
| **all** | 45 | 35 | **1.48x** |

| Workload | Category | Fork | Gas used | Parity | Zig Guillotine | guillotine-cpp | Speed vs Zig |
| --- | --- | --- | ---: | :---: | ---: | ---: | ---: |
| snailtracer | classic | CANCUN | 205087902 | exact | 35.36 ms | 25.03 ms | 1.41x |
| erc20_transfer | classic | OSAKA | 13529850 | exact | 5.63 ms | 4.57 ms | 1.23x |
| hash_10k | classic | OSAKA | 2572907 | exact | 3.07 ms | 2.76 ms | 1.11x |
| fibonacci | classic | OSAKA | 84203 | exact | 10.12 us | 10.36 us | 0.98x |
| factorial | classic | OSAKA | 87203 | exact | 8.74 us | 9.26 us | 0.94x |
| bswap64 | classic | OSAKA | 21986 | exact | 980 ns | 480 ns | 2.04x |
| counter | classic | OSAKA | 43363 | exact | 850 ns | 291 ns | 2.92x |
| weth | mainnet | OSAKA | 51318 | exact | 2.17 us | 1.36 us | 1.60x |
| usdc_proxy | mainnet | OSAKA | 25644 | exact | 1.04 us | 530 ns | 1.96x |
| fiat_token | mainnet | OSAKA | 23445 | exact | 770 ns | 910 ns | 0.85x |
| uniswap_v2_pair | mainnet | OSAKA | 23568 | exact | 960 ns | 360 ns | 2.67x |
| uniswap_v3_pool | mainnet | OSAKA | 79765 | exact | 12.85 us | 8.46 us | 1.52x |
| seaport | mainnet | OSAKA | 24051 | exact | 1.08 us | 610 ns | 1.77x |
| curve_stableswap | mainnet | CANCUN | 157780 | exact | 35.76 us | 43.27 us | 0.83x |
| burntpix | mainnet | CANCUN | 92399448 | exact | 22.58 ms | 15.89 ms | 1.42x |
| push0_proxy | mainnet | OSAKA | 23652 | exact | 500 ns | 180 ns | 2.78x |
| precompile_ecrecover | precompile | OSAKA | 25676 | exact | 23.96 us | 30.09 us | 0.80x |
| precompile_sha256 | precompile | OSAKA | 61900 | exact | 1.03 us | 760 ns | 1.36x |
| precompile_modexp | precompile | OSAKA | 3699628 | exact | 1.09 ms | 1.01 ms | 1.09x |
| precompile_bn254_pairing | precompile | OSAKA | 140120 | exact | 494.64 us | 658.56 us | 0.75x |
| precompile_bls12_381 | precompile | OSAKA | 29320 | exact | 2.88 us | 3.18 us | 0.91x |
| precompile_kzg | precompile | OSAKA | 73988 | exact | 754.34 us | 1.04 ms | 0.72x |
| precompile_p256verify | precompile | OSAKA | 30460 | exact | 40.22 us | 50.22 us | 0.80x |
| onchain_lm_v2 | mainnet | CANCUN | 456640284 | exact | 131.98 ms | 150.15 ms | 0.88x |
| aggregation_router_v6 | mainnet | OSAKA | 321324 | exact | 247.35 us | 153.65 us | 1.61x |
| universal_router | mainnet | OSAKA | 116932 | exact | 69.68 us | 44.08 us | 1.58x |
| entry_point_v0_7 | mainnet | OSAKA | 251245 | exact | 188.50 us | 170.22 us | 1.11x |
| curve_tricrypto2 | mainnet | OSAKA | 100307 | exact | 66.37 us | 37.59 us | 1.77x |
| balancer_vault | mainnet | OSAKA | 77348 | exact | 59.06 us | 46.67 us | 1.27x |
| succinct_staking | mainnet | OSAKA | 49735 | exact | 16.46 us | 5.10 us | 3.23x |
| uniswap_v4_pool_manager | mainnet | OSAKA | 100521 | exact | 6.05 us | 5.78 us | 1.05x |
| curve_3pool | mainnet | OSAKA | 55057 | exact | 11.79 us | 11.69 us | 1.01x |
| usdt | mainnet | OSAKA | 41285 | exact | 3.31 us | 2.45 us | 1.35x |
| univ2_router | mainnet | OSAKA | 22601 | exact | 1.34 us | 720 ns | 1.86x |
| airdrop | mainnet | OSAKA | 23435 | exact | 949 ns | 690 ns | 1.38x |
| bswap64_opt | classic | OSAKA | 21836 | exact | 1.01 us | 451 ns | 2.24x |
| loop_arithmetic | opcode | OSAKA | 154141 | exact | 51.38 us | 38.20 us | 1.35x |
| loop_memory | opcode | OSAKA | 143910 | exact | 33.73 us | 26.04 us | 1.30x |
| loop_storage | opcode | OSAKA | 427409 | exact | 24.25 us | 19.62 us | 1.24x |
| loop_staticcall | opcode | OSAKA | 68576 | exact | 19.00 us | 13.64 us | 1.39x |
| cold_large_contract | stress | OSAKA | 21036 | exact | 450 ns | 160 ns | 2.81x |
| loop_keccak_unique | stress | OSAKA | 199200 | exact | 519.23 us | 490.17 us | 1.06x |
| loop_transient_storage | stress | OSAKA | 540116 | exact | 64.45 us | 26.55 us | 2.43x |
| deep_call_revert | stress | OSAKA | 745513 | exact | 115.17 us | 5.25 us | 21.93x |
| loop_create2_deploy | stress | OSAKA | 1103743 | exact | 54.07 us | 21.75 us | 2.49x |

Parity: 90 of 90 workload/mode pairs match on success, gas used, and output bytes.

## Where it is slower, and why

| Workloads | Cause |
| --- | --- |
| `precompile_ecrecover`, `precompile_bn254_pairing`, `precompile_kzg`, `precompile_p256verify`, `precompile_bls12_381` | Time is spent inside the prebuilt libsecp256k1, mcl, c-kzg/blst, and OpenSSL libraries from `/opt/evm-deps`. The interpreter adds under 1 us per call. Profiles show `secp256k1_fe_mul_inner` (portable C field arithmetic) and mcl's G2 order check (about 100 us per point) on top. |
| `onchain_lm_v2` | A numeric kernel of `SHL`, `SAR`, `MUL`, `ADD`, and `MLOAD` (456M gas). After the shift rewrite, `SHL` and `MUL` still take 36% of the time; this is the largest remaining interpreter gap. |
| `factorial`, `fibonacci` (cold) | A 256-bit `MUL` or `ADD` and three `SWAP`s per iteration; within measurement noise of parity. |
| `curve_stableswap`, `fiat_token` (cold) | Tier 0 runs the whole transaction; 256-by-128-bit divisions (Knuth) and first-use JUMPDEST proofs dominate. |

## Optimization log

Each row is one change set, measured in its own container job with the quick sampler
(3 to 5 samples). Jobs differ by 20 to 40 percent in absolute speed, so read the trend, not the
decimals. The final row is the 3-round run reported above.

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

## Correctness gates for every optimization

Each step above passed, in the same container job, before it was committed:

| Gate | Result |
| --- | --- |
| Unit tests (GMP-differential `uint256`, precompile vectors, 12,000-program tier-differential fuzz) | 38 cases, 647,219 checks, 0 failures |
| EEST `tests@v21.0.3` state tests, adaptive tiers | 66,652 / 66,652 |
| EEST, Tier 0 only | 66,652 / 66,652 |
| EEST, eager Tier 1 | 66,652 / 66,652 |
| EEST, eager Tier 1 without fusion | 66,652 / 66,652 |
| Parity with Zig Guillotine, 45 workloads x warm/cold | 90 / 90 exact |
