// Per-fork opcode metadata: static gas, stack inputs/outputs, availability.
#pragma once
#include <array>
#include <cstdint>

#include "base/fork.hpp"

namespace guillotine {

namespace op {
enum : uint8_t {
    STOP = 0x00, ADD, MUL, SUB, DIV, SDIV, MOD, SMOD, ADDMOD, MULMOD, EXP, SIGNEXTEND,
    LT = 0x10, GT, SLT, SGT, EQ, ISZERO, AND, OR, XOR, NOT, BYTE, SHL, SHR, SAR, CLZ,
    KECCAK256 = 0x20,
    ADDRESS = 0x30, BALANCE, ORIGIN, CALLER, CALLVALUE, CALLDATALOAD, CALLDATASIZE, CALLDATACOPY, CODESIZE,
    CODECOPY, GASPRICE, EXTCODESIZE, EXTCODECOPY, RETURNDATASIZE, RETURNDATACOPY, EXTCODEHASH,
    BLOCKHASH = 0x40, COINBASE, TIMESTAMP, NUMBER, PREVRANDAO, GASLIMIT, CHAINID, SELFBALANCE, BASEFEE,
    BLOBHASH, BLOBBASEFEE,
    POP = 0x50, MLOAD, MSTORE, MSTORE8, SLOAD, SSTORE, JUMP, JUMPI, PC, MSIZE, GAS, JUMPDEST, TLOAD, TSTORE,
    MCOPY, PUSH0,
    PUSH1 = 0x60, PUSH32 = 0x7f,
    DUP1 = 0x80, DUP2 = 0x81, DUP3 = 0x82, DUP16 = 0x8f,
    SWAP1 = 0x90, SWAP2 = 0x91, SWAP16 = 0x9f,
    LOG0 = 0xa0, LOG4 = 0xa4,
    CREATE = 0xf0, CALL, CALLCODE, RETURN, DELEGATECALL, CREATE2,
    STATICCALL = 0xfa,
    REVERT = 0xfd, INVALID = 0xfe, SELFDESTRUCT = 0xff,
};
} // namespace op

struct OpInfo {
    int16_t gas = -1; // static gas; -1: undefined at this fork
    uint8_t in = 0;   // stack items consumed
    uint8_t out = 0;  // stack items produced
};

using OpTable = std::array<OpInfo, 256>;

constexpr OpTable make_op_table(Fork f) noexcept {
    OpTable t{};
    auto set = [&t](uint8_t o, int gas, int in, int out) {
        t[o] = OpInfo{static_cast<int16_t>(gas), static_cast<uint8_t>(in), static_cast<uint8_t>(out)};
    };
    const bool tangerine = f >= Fork::TangerineWhistle;
    const bool istanbul = f >= Fork::Istanbul;
    const bool berlin = f >= Fork::Berlin;

    set(op::STOP, 0, 0, 0);
    set(op::ADD, 3, 2, 1);
    set(op::MUL, 5, 2, 1);
    set(op::SUB, 3, 2, 1);
    set(op::DIV, 5, 2, 1);
    set(op::SDIV, 5, 2, 1);
    set(op::MOD, 5, 2, 1);
    set(op::SMOD, 5, 2, 1);
    set(op::ADDMOD, 8, 3, 1);
    set(op::MULMOD, 8, 3, 1);
    set(op::EXP, 10, 2, 1);
    set(op::SIGNEXTEND, 5, 2, 1);

    set(op::LT, 3, 2, 1);
    set(op::GT, 3, 2, 1);
    set(op::SLT, 3, 2, 1);
    set(op::SGT, 3, 2, 1);
    set(op::EQ, 3, 2, 1);
    set(op::ISZERO, 3, 1, 1);
    set(op::AND, 3, 2, 1);
    set(op::OR, 3, 2, 1);
    set(op::XOR, 3, 2, 1);
    set(op::NOT, 3, 1, 1);
    set(op::BYTE, 3, 2, 1);
    if (f >= Fork::Constantinople) {
        set(op::SHL, 3, 2, 1);
        set(op::SHR, 3, 2, 1);
        set(op::SAR, 3, 2, 1);
    }
    if (f >= Fork::Osaka) set(op::CLZ, 5, 1, 1);

    set(op::KECCAK256, 30, 2, 1);

    // Account-access opcodes: from Berlin the table holds the warm cost (100) and the
    // handler adds the cold surcharge.
    const int ext_cost = berlin ? 100 : (tangerine ? 700 : 20);
    const int balance_cost = berlin ? 100 : (istanbul ? 700 : (tangerine ? 400 : 20));
    set(op::ADDRESS, 2, 0, 1);
    set(op::BALANCE, balance_cost, 1, 1);
    set(op::ORIGIN, 2, 0, 1);
    set(op::CALLER, 2, 0, 1);
    set(op::CALLVALUE, 2, 0, 1);
    set(op::CALLDATALOAD, 3, 1, 1);
    set(op::CALLDATASIZE, 2, 0, 1);
    set(op::CALLDATACOPY, 3, 3, 0);
    set(op::CODESIZE, 2, 0, 1);
    set(op::CODECOPY, 3, 3, 0);
    set(op::GASPRICE, 2, 0, 1);
    set(op::EXTCODESIZE, ext_cost, 1, 1);
    set(op::EXTCODECOPY, ext_cost, 4, 0);
    if (f >= Fork::Byzantium) {
        set(op::RETURNDATASIZE, 2, 0, 1);
        set(op::RETURNDATACOPY, 3, 3, 0);
    }
    if (f >= Fork::Constantinople) set(op::EXTCODEHASH, berlin ? 100 : (istanbul ? 700 : 400), 1, 1);

    set(op::BLOCKHASH, 20, 1, 1);
    set(op::COINBASE, 2, 0, 1);
    set(op::TIMESTAMP, 2, 0, 1);
    set(op::NUMBER, 2, 0, 1);
    set(op::PREVRANDAO, 2, 0, 1);
    set(op::GASLIMIT, 2, 0, 1);
    if (istanbul) {
        set(op::CHAINID, 2, 0, 1);
        set(op::SELFBALANCE, 5, 0, 1);
    }
    if (f >= Fork::London) set(op::BASEFEE, 2, 0, 1);
    if (f >= Fork::Cancun) {
        set(op::BLOBHASH, 3, 1, 1);
        set(op::BLOBBASEFEE, 2, 0, 1);
    }

    set(op::POP, 2, 1, 0);
    set(op::MLOAD, 3, 1, 1);
    set(op::MSTORE, 3, 2, 0);
    set(op::MSTORE8, 3, 2, 0);
    set(op::SLOAD, berlin ? 100 : (istanbul ? 800 : (tangerine ? 200 : 50)), 1, 1);
    set(op::SSTORE, 0, 2, 0);
    set(op::JUMP, 8, 1, 0);
    set(op::JUMPI, 10, 2, 0);
    set(op::PC, 2, 0, 1);
    set(op::MSIZE, 2, 0, 1);
    set(op::GAS, 2, 0, 1);
    set(op::JUMPDEST, 1, 0, 0);
    if (f >= Fork::Cancun) {
        set(op::TLOAD, 100, 1, 1);
        set(op::TSTORE, 100, 2, 0);
        set(op::MCOPY, 3, 3, 0);
    }
    if (f >= Fork::Shanghai) set(op::PUSH0, 2, 0, 1);

    for (int i = 0; i < 32; ++i) set(static_cast<uint8_t>(op::PUSH1 + i), 3, 0, 1);
    for (int i = 0; i < 16; ++i) set(static_cast<uint8_t>(op::DUP1 + i), 3, i + 1, i + 2);
    for (int i = 0; i < 16; ++i) set(static_cast<uint8_t>(op::SWAP1 + i), 3, i + 2, i + 2);
    for (int i = 0; i <= 4; ++i) set(static_cast<uint8_t>(op::LOG0 + i), 375 + 375 * i, i + 2, 0);

    const int call_cost = berlin ? 100 : (tangerine ? 700 : 40);
    set(op::CREATE, 32000, 3, 1);
    set(op::CALL, call_cost, 7, 1);
    set(op::CALLCODE, call_cost, 7, 1);
    set(op::RETURN, 0, 2, 0);
    if (f >= Fork::Homestead) set(op::DELEGATECALL, call_cost, 6, 1);
    if (f >= Fork::Constantinople) set(op::CREATE2, 32000, 4, 1);
    if (f >= Fork::Byzantium) {
        set(op::STATICCALL, call_cost, 6, 1);
        set(op::REVERT, 0, 2, 0);
    }
    set(op::INVALID, -1, 0, 0);
    set(op::SELFDESTRUCT, tangerine ? 5000 : 0, 1, 0);
    return t;
}

inline const OpTable& op_table(Fork f) noexcept {
    static const std::array<OpTable, kForkCount> tables = [] {
        std::array<OpTable, kForkCount> all{};
        for (int i = 0; i < kForkCount; ++i) all[static_cast<size_t>(i)] = make_op_table(static_cast<Fork>(i));
        return all;
    }();
    return tables[static_cast<size_t>(f)];
}

} // namespace guillotine
