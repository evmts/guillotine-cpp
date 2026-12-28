// Transaction gas limits at the edge of the interpreter's signed 64-bit gas counter.
#include <cstdint>
#include <cstdio>

#include "evm/evm.hpp"

using namespace guillotine;

namespace {

int failures = 0;

void check(bool ok, const char* name, const char* what) {
    if (ok) return;
    ++failures;
    std::fprintf(stderr, "FAIL: %s: %s\n", name, what);
}

// 21000 base + 32000 creation + 4 for one zero byte + 2 for one initcode word.
constexpr uint64_t kIntrinsic = 53006;
constexpr uint64_t kMaxExecutionGas = static_cast<uint64_t>(INT64_MAX);
constexpr uint64_t kNonce = 7;

// Runs a zero-price creation whose initcode is a single STOP.
void run_case(const char* name, Fork fork, uint64_t gas_limit, TxError expected) {
    State state;
    Address sender;
    sender.b[19] = 0xaa;
    Account& account = state.get(sender);
    state.touch(account);
    state.set_balance(account, u256{1000});
    state.set_nonce(account, kNonce);

    Evm evm(state, fork);
    evm.block.gas_limit = UINT64_MAX;
    Transaction tx;
    tx.sender = sender;
    tx.nonce = kNonce;
    tx.data.push_back(0x00);
    tx.gas_limit = gas_limit;
    const TxResult result = evm.transact(tx);

    check(result.error == expected, name, "transaction error");
    const bool valid = expected == TxError::None;
    if (valid) {
        check(result.status == Status::Success, name, "status");
        check(result.gas_used == kIntrinsic, name, "gas used");
    }

    const Account* after = state.find(sender);
    check(after != nullptr, name, "sender exists");
    if (after != nullptr) {
        check(after->nonce == (valid ? kNonce + 1 : kNonce), name, "sender nonce");
        check(after->balance == u256{1000}, name, "sender balance");
    }
    if (!valid) {
        const Account* created = state.find(create_address(sender, kNonce));
        check(created == nullptr || !created->exists, name, "no account created");
    }
}

} // namespace

int main() {
    run_case("largest supported", Fork::Cancun, kMaxExecutionGas + kIntrinsic, TxError::None);
    run_case("one above", Fork::Cancun, kMaxExecutionGas + kIntrinsic + 1, TxError::GasLimitUnsupported);
    run_case("uint64 max", Fork::Cancun, UINT64_MAX, TxError::GasLimitUnsupported);
    run_case("Osaka cap wins", Fork::Osaka, UINT64_MAX, TxError::GasLimitExceedsCap);
    if (failures != 0) return 1;
    std::puts("gas limit range: ok");
    return 0;
}
