# Performance audit of 7f5be743

## What the old numbers measure

The Zig runner at cbf0abf9 seeds one database before timing. Its warm loop times
`simulate`, including ephemeral-view rollback. Its cold loop additionally times
`initInPlace`. Result checks, machine destruction and outer allocation are outside
the clock (bench/compare/runners/guillotine/main.zig, lines 393–418). The measured
reference binary has SHA-256 03074a2cd7a456aa766641785727d2aef053c341b911460c911e990c6f019ca7.

C++ times a real validated transaction and journal rollback. Preflight supplies the
reference output. The checkpoint restores balances, nonces, code and storage, and
a new epoch invalidates access and transient marks. Both engines exclude teardown.
Their work differs in three observable ways.

* C++ forces eager analysis in warm preflight. Zig uses its normal interpreter
  configuration. A short trace through a large contract can stay cold under the
  production promotion threshold.
* Cold C++ clears bitmap size but retains capacity, frame stacks, memory,
  analyzer scratch and the state's cached precompile pointers. Previously touched
  zero slots and non-existent account shells survive rollback. Zig keeps the base
  database and allocates a fresh machine with its own pools. Neither measures
  process startup or loading a trusted setup.
* C++ returns borrowed frame output and performs full transaction validation.
  Zig uses a simulation API with its own result storage and permits gas prices below
  base fee. Agreement on gas and output alone cannot establish identical internal
  work or final state. No workload-name dispatch was found in the interpreter.

The original parity script picks the minimum of each engine's round medians
independently, then compares just those two executions. A slower mismatching round
or a later crash can disappear. The old cold table itself says 1.48x while the text
says 1.49x. The EEST runner checks exception presence, post-state root and logs.
It silently ignores unknown forks, missing test sections and directory traversal
errors. Its success exit code accepts any positive number of passing cases.

The word endian conversions use memcpy and the vector stack path uses unaligned
intrinsics. The empty stack has an allocated sentinel. Remaining audit findings
include unchecked RLP length addition, a fork-insensitive precompile-address cache,
a fusion-insensitive analyzed-program cache and handwritten c-kzg ABI declarations
because the installed umbrella header is incomplete. A finite test campaign cannot
certify the absence of undefined behavior in this interpreter and its linked libraries.

## Where CPU time goes

Cloudflare perf samples on the unmodified release binary, job
2156834d868dbf16bd379e9c. Percentages are sampled process time, including startup.
The independent Tier 0 opcode census used job 999c455df6fef045f42354fd.

| Workload | Evidence and implication |
| --- | --- |
| onchain_lm_v2 | 133.8M executed opcodes. MUL 14.0%, ADD 8.2%, two SHL handlers 11.2%, SAR 4.8%, MLOAD 4.1%. Each of the sequences MLOAD/PUSH/SAR, DUP4/ADD/MLOAD and DUP9/ADD/MLOAD accounts for about 2.4% of executed trigrams. The bytecode uses shifts by 5, 240 and 248 in the inner loop. Fuse stack/address operations and specialize signed extraction before investing in an assembly multiply. |
| factorial and fibonacci | SWAP2 alone takes 24.2% warm on factorial and 15.5% cold on fibonacci. DUP1/SWAP2/MUL occurs once each factorial iteration. Stack traffic is a larger factorial target than MUL (20.3%). |
| curve_stableswap cold | 23.5% in ensure_program and 11.5% in limb division. The trace actually promotes to Tier 1. Lowering the threshold would also charge analysis to more one-shot contracts. |
| fiat_token cold | A 23,464-byte contract executes 75 instructions. JUMPDEST proof takes 19.4% and conditional jumps 11.5%. Whole-contract preprocessing is expensive here. Short-process profiles also include loader and page faults. |
| snailtracer | Signed division 8.9%, divrem_limbs 6.2%, DUP3 and SWAP1 about 5% each. No single dominant math operation. |
| erc20_transfer and hash_10k | 74.6% and 81.4% respectively in the fixed-width Keccak functions. A storage-only optimization has little reach on erc20_transfer. |
| loop_storage | SSTORE 61.7%, slow SLOAD 10.6%, journal rollback 3.7%. Original values, warm marks and refunds must survive optimization. |
| entry_point_v0_7 and curve_3pool | EntryPoint spends 13.5% in Keccak64 and over 30% across secp256k1 symbols. Curve spends 16.6% in limb division and 13.4% in Keccak32. |

ECRECOVER copies up to 128 bytes to pad short inputs and serializes the recovered
public key for Keccak. Full inputs can be passed directly. BN254 pairing decodes
each field, checks G2 subgroup membership and copies accepted points into reusable
vectors. P256 reuses a BN_CTX and two points, with five big-endian imports per
verification. KZG copies 160 bytes to typed arguments. These copies are small
next to scalar multiplication, pairing or proof verification. No cryptographic
result cache or relaxed point validation is justified by these measurements.

## Changes and verification

* Both modes now use the production promotion policy. Each cold transaction gets a
  freshly seeded state and a new EVM. Frame allocations die with the EVM and the
  analyzer transfers its compacted allocation directly to the program. Warm
  preflight and end-of-run checks compare the reverted MPT root with genesis
  outside the timer. Timed execution includes copying the returned bytes.
* The parity gate checks the engine, workload, mode, fork, success, gas, bytes and
  a positive duration for every round. The middle round by duration represents
  each engine. Cloudflare job 32820112186f7379f37dfc49 confirmed that a wrong
  gas value in the slower middle round and a nonzero exit after valid JSON each
  fail the gate. The matching control passed.
* The v21.0.3 fixture census found 83,559 post cases, including 16,907 Amsterdam
  cases beyond the project's last fork. CI requires exactly 66,652 Frontier–Osaka
  passes per mode. The runner recovers the sender and checks the specific allowed
  exception, including alternative exceptions listed by the fixture.
* Active precompiles are intrinsically warm under Berlin and later. The check
  uses the current fork and avoids seeding up to 18 empty account records.
  Cached programs include their fusion setting. The RLP reader bounds length
  against the remaining payload before adding the header length.
* Indexed loads, signed high-limb extraction, subword shifts, multiply-add and
  stack comparisons now run through ordinary Tier 1 pattern matching. Every
  constituent opcode contributes its gas and intermediate stack bounds.
  Even a signed extraction of a single byte charges expansion for the entire
  32-byte MLOAD. Clang emitted six BMI2 MULX instructions for the full product,
  four low IMULs and ordinary carry additions. The sprint kept portable C++
  multiplication and reduced dispatch and stack traffic around it.

The tested transaction envelopes use empty access lists. The Zig CLI parses an
access-list field but does not pass it to its simulation call. C++ also performs
fee and nonce validation through its transaction API. The comparison therefore
establishes observable parity and matching timing boundaries for this suite.
The warm C++ journal can retain empty slot records and allocation capacity after
rollback. Logical pre-state is restored. Internal allocation behavior differs from
the Zig database overlay.
A host embedding the interpreter must supply real block history through
`BlockContext::block_hash`; the default uses the EEST synthetic-hash convention.

Cloudflare job `0d9e1429670b888d6c353e99` ran Clang ASan/UBSan with recovery
disabled on all 39 units and all 66,652 eager Tier 1 EEST cases. Both passed.
Valgrind Memcheck on a separate portable release build ran all 647,291 unit
checks, reporting zero errors, zero suppressions and zero bytes lost. It reported
3,166,684 bytes still reachable at exit. The prebuilt crypto archives were outside
compiler sanitizer instrumentation. The c-kzg ABI shim still depends on the
installed library layout.

## Final measurements

In the clean release job, `onchain_lm_v2` reached 1.30× Zig warm and 1.47×
cold. The same-container C++ control comparison measured 191.51 → 137.76 ms warm
and 182.55 → 128.68 ms cold. Factorial improved 1.25× warm and 1.26× cold
against that control. Across all workloads the corresponding gains were 1.031×
and 1.006×. Cold fiat_token (0.66× Zig), cold curve_stableswap (0.84× Zig)
and warm curve_3pool (0.65× Zig) remain measurable gaps. The ECRECOVER change
gave mixed results against the control across the two modes. [All 90 timings](BENCHMARKS.md)
