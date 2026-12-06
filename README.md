# guillotine-cpp

An open-source C++23 implementation of the Guillotine EVM interpreter: a two-tier interpreter
with tail-call dispatch, covering every hardfork from Frontier through Osaka.

| Check | Result | Where |
| --- | --- | --- |
| Ethereum Execution Spec Tests `tests@v21.0.3`, state tests, Frontier..Osaka | **66,652 / 66,652 pass** in each of four tier configurations | `guillotine-cpp-eest` |
| Parity with Zig Guillotine (`guillotine-compare`) on 45 workloads, warm and cold | **90 / 90 exact** on success, gas used, and output bytes | `scripts/parity.mjs` |
| Unit tests | **39 cases, 647,291 checks, 0 failures** | `guillotine_cpp_tests` |
| Speed against Zig Guillotine, same machine, same job | **1.352× warm, 1.315× cold** over 45 workloads | `guillotine-cpp-bench` |

With the corrected harness, `onchain_lm_v2` went from 191.51 ms to 137.76 ms warm and 182.55 ms to 128.68 ms cold. All 90 workload/mode pairs have before-and-after measurements. [Benchmark tables](BENCHMARKS.md) · [Performance audit](PERF_REVIEW.md)

All builds, tests, and measurements run inside Cloudflare Containers through
`scripts/cf_run.sh`. Nothing is compiled on a developer machine.

## Architecture

```
                 bytecode
                    |
        +-----------+------------+
        |                        |
   Tier 0 (cold)            Tier 1 (hot)
   raw bytecode             fused dispatch schedule
   per-opcode gas/stack     per-block gas/stack check
   lazy JUMPDEST proof      static jumps pre-resolved
        |    promote when         superinstructions
        +--> calls or loop  ---->      |
             back-edges pay            |
             for analysis              |
        +------------------------+-----+
                    |
     musttail + preserve_none handlers
     (ip, sp, gas, frame, top-of-stack t0..t3 in registers)
                    |
   State: SlotStore + UndoLog journal + epoch-stamped EIP-2929 access tracking
```

### Tier 0: cold baseline

Tier 0 executes raw bytecode with no preprocessing. Each handler charges static gas and checks
stack bounds for its own opcode.

Jump targets are validated lazily. A `0x5b` byte is PUSH data only if one of the 32 bytes before
it begins a `PUSHn` instruction long enough to reach it. One 32-byte SIMD compare proves most
targets valid without scanning the code. When the compare is inconclusive, the interpreter
walks back to the nearest proven instruction boundary and decodes forward from there.
A contract that executes no taken jumps pays no scanning cost.

### Tier 1: fused dispatch schedule

A single pass turns bytecode into a flat stream of 8-byte items: handler pointers followed by
inline immediates.

| Technique | Effect |
| --- | --- |
| Basic-block gas metering | One subtraction and one comparison per block replace a gas check per opcode. |
| Basic-block stack validation | One comparison per block covers underflow and overflow; handlers inside the block run unchecked. |
| Gas-observing terminators | `GAS`, `SSTORE`, `CALL*`, `CREATE*` end their block, so the gas counter is exact when they read it. |
| Static jump resolution | `PUSH target; JUMP/JUMPI` stores the target item pointer; invalid constant targets become a failing handler. |
| Dead-code elimination | Bytes after a terminator are skipped until the next `JUMPDEST`. |
| Superinstructions | Common sequences run as one handler (table below). |

Superinstructions emitted by the analyzer:

| Group | Sequences |
| --- | --- |
| Constant arithmetic | `PUSH` + `ADD/SUB/MUL/DIV/AND/OR/XOR/SHL/SHR/SAR/LT/GT/EQ`, `PUSH; SWAP1; SUB`, `PUSH; SWAP1; DIV` (reciprocal computed at analysis time), `PUSH20 0xff..ff; AND` (address mask), wide `PUSH; AND` |
| Control flow | `PUSH; JUMP`, `PUSH; JUMPI`, `ISZERO; PUSH; JUMPI`, `LT/GT/EQ; [ISZERO;] PUSH; JUMPI`, `DUP1; PUSH; LT/GT/EQ; PUSH; JUMPI` (selector dispatch), two stack duplicates followed by `LT/EQ; PUSH; JUMPI` |
| Stack | `PUSH; PUSH`, `DUP1; PUSH`, `SWAP1; SUB`, `SWAP1; POP`, `SWAP2; POP`, `POP` x 2..4, `DUP2/DUP3; ADD`, `DUP2; LT`, `DUP1; SWAP2; MUL`, `MUL; ADD` |
| Memory | `PUSH; MSTORE`, `PUSH; MLOAD`, `DUP2; MSTORE`, `DUPn; ADD; MLOAD`, `MLOAD; PUSH; SAR` for shifts from 192 through 255 |

The fusion list comes from executed-opcode n-gram counts over the 45 benchmark workloads
(`scripts/opstats.mjs`, a `GUILLOTINE_OPSTATS` build).

### Tier promotion

Analysis costs time proportional to code size, so the thresholds scale with it. Code moves to
Tier 1 after `max(4, size / 64)` calls, or mid-frame after `max(32, size / 8)` taken backward
jumps. A promoted frame continues at the jump target inside the Tier 1 schedule: both tiers
share the stack layout and the register convention, so no state is converted.

### Dispatch

Every handler in both tiers has one signature and ends in a `[[clang::musttail]]` call to the
next handler. The `preserve_none` calling convention keeps the instruction pointer, stack
pointer, gas counter, frame pointer, and the four limbs of the top-of-stack word in registers
for the whole chain. Opcode semantics are written once as templates and instantiated per tier.

### Word arithmetic

`uint256` is four little-endian 64-bit limbs.

| Operation | Implementation |
| --- | --- |
| add, sub, compare | carry chains (`__builtin_addcll`, `__builtin_subcll`); branch-free signed compare |
| mul | 64-bit fast path; otherwise six full and four low partial products |
| div, mod | 64-bit fast path; single-limb divisors by reciprocal (Moller-Granlund); Knuth Algorithm D with reciprocal digit estimates |
| addmod, mulmod | exact 257-bit sum and 512-bit product reduced with the same division core |
| shl, shr, sar | subword left shifts have a narrow fast path. General shifts move bits across limbs and apply two masked limb moves |
| sdiv, smod, signextend | conditional negation by mask; no data-dependent branch on the sign |

### State

| Component | Design |
| --- | --- |
| SlotStore | per-account open-addressing table over a dense slot vector; one multiply per lookup |
| UndoLog | append-only journal; checkpoint is an index, revert pops entries |
| Access tracking | warmth, transaction-original values, transient storage, and created/destructed marks carry a transaction epoch; starting a transaction bumps one counter |
| Pools | per-depth stacks and frame memories are reused within each EVM and released on destruction |

### Consensus coverage

Every opcode through Osaka (`PUSH0`, `TLOAD`/`TSTORE`, `MCOPY`, `BLOBHASH`, `BLOBBASEFEE`,
`CLZ`), EIP-2929/2930 access lists, EIP-1559 fees, EIP-3529 refunds, EIP-3860 initcode limits,
EIP-4844 blob transactions, EIP-6780 `SELFDESTRUCT`, EIP-7702 delegation, EIP-7623 calldata
floor, EIP-7825 transaction gas cap (16,777,216), and EIP-7610 creation collisions.

Precompiles `0x01`..`0x11` and `0x100`:

| Address | Precompile | Backend |
| --- | --- | --- |
| `0x01` | ECRECOVER | libsecp256k1 |
| `0x02`, `0x03`, `0x04` | SHA256, RIPEMD160, IDENTITY | OpenSSL SHA-256; built-in RIPEMD-160 |
| `0x05` | MODEXP (EIP-198, EIP-2565, EIP-7883, EIP-7823) | GMP |
| `0x06`, `0x07`, `0x08` | BN254 add, mul, pairing | mcl |
| `0x09` | BLAKE2F | built-in |
| `0x0a` | KZG point evaluation | c-kzg + blst |
| `0x0b`..`0x11` | BLS12-381 (EIP-2537) | blst |
| `0x100` | P256VERIFY (EIP-7951) | OpenSSL |

## Build and test

Every command runs in a Cloudflare Container. The script installs clang 20 and unpacks the
prebuilt dependencies to `/opt/evm-deps`.

```sh
# Build and unit-test
./scripts/cf_run.sh "cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release && ninja -C build && ./build/guillotine_cpp_tests"

# EEST state tests (66,652 cases)
NEED_EEST=1 ./scripts/cf_run.sh "./scripts/ci.sh eest"

# EEST in all four tier configurations, plus unit tests
NEED_EEST=1 ./scripts/cf_run.sh "./scripts/ci.sh unit eest-all-tiers"

# 45-workload parity and timing against Zig Guillotine
NEED_BENCH=1 ./scripts/cf_run.sh "./scripts/ci.sh parity"
```

## Binaries

### `guillotine_cpp_tests`

Unit tests: `uint256` checked differentially against GMP, Keccak, RLP, the Merkle-Patricia
trie, every precompile against known vectors, opcode programs, transaction validation, and a
fuzz test that runs 12,000 random programs through all four tier configurations and requires
identical status, gas, output, and state root.

### `guillotine-cpp-eest`

```
guillotine-cpp-eest --dir <fixtures> [--filter <substr>] [--fork <name>] [--threads N]
                    [--max-failures N] [--dump] [--tier0 | --tier1] [--no-fusion]
```

Runs state-test fixtures in parallel. For each case it checks the post-state root, the logs
hash, and the named transaction exception or success. The runner
recovers the sender from signed `txbytes` when present. `--dump` prints an account-level diff against the expected post-state. The
last line is `EEST SUMMARY: passed=X failed=Y total=Z`.

### `guillotine-cpp-bench`

```
guillotine-cpp-bench --workload <path.json> --engine guillotine-cpp --mode cold|warm
                     [--warmup N] [--min-samples N] [--max-samples N] [--target-ms N]
```

Prints one JSON line:

```json
{"status":"ok","engine":"guillotine-cpp","mode":"warm","workload":"counter","hardfork":"OSAKA","success":true,"gas_used":43363,"output_hex":"0x","median_ns":260.00,"mean_ns":280.30,"p95_ns":370.00,"samples":200, ...}
```

Every sample is compared with the first run for success, gas used, and output bytes.

| Mode | Each sample measures |
| --- | --- |
| `warm` | one transaction and rollback on a long-lived EVM using normal adaptive promotion |
| `cold` | constructing a fresh EVM on a pristine copy of genesis, executing one transaction and rolling it back. Genesis setup and teardown are outside the timer |

Engines: `guillotine-cpp` (default), `guillotine-cpp-nofusion` (Tier 1 without
superinstructions), `guillotine-cpp-tier0` (Tier 0 only).

## Layout

```
src/base/         uint256, fixed-size byte types, fork enum
src/crypto/       keccak256
src/state/        accounts, SlotStore, journal, code objects with the lazy JUMPDEST bitmap
src/evm/          interpreter (both tiers and the analyzer), opcode table, calls, transactions
src/precompiles/  precompiled contracts
src/trie/         RLP, Merkle-Patricia roots
src/tools/        EEST runner, benchmark CLI
tests/            unit tests
scripts/          Cloudflare runner, CI steps, parity and profiling tools
```

## Limits

- Clang 19 or newer is required (`preserve_none`). Development and verification ran on x86-64 with clang 20.
- Embedders supply chain history through `BlockContext::block_hash`. The default implements the EEST synthetic block-hash convention.
- Crypto timings include validation, format conversion and the linked backend call. See [BENCHMARKS.md](BENCHMARKS.md).
- Memory offsets above 2^32 are treated as out of gas: their expansion costs more gas than a
  transaction can carry.

## License

MIT. See [LICENSE](LICENSE).
