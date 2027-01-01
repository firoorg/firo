// Copyright (c) 2026 The Dash Core developers
// Copyright (c) 2026 The Firo Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "bench.h"
#include "mldsa/mldsa65.h"

#include <array>
#include <cassert>
#include <cstdint>

namespace {
constexpr std::array<uint8_t, mldsa65::SEED_SIZE> SEED{0x42};
constexpr std::array<uint8_t, 5> CONTEXT{'b', 'e', 'n', 'c', 'h'};
constexpr std::array<uint8_t, 32> MESSAGE{0x01};
} // namespace

static void MLDSA65_KeyGen(benchmark::State& state)
{
    while (state.KeepRunning()) {
        const auto key{mldsa65::SecretKey::FromSeed(SEED)};
        assert(key);
    }
}

static void MLDSA65_Sign(benchmark::State& state)
{
    const auto key{mldsa65::SecretKey::FromSeed(SEED)};
    assert(key);
    while (state.KeepRunning()) {
        const auto signature{key->Sign(MESSAGE, CONTEXT)};
        assert(signature);
    }
}

static void MLDSA65_Verify(benchmark::State& state)
{
    const auto key{mldsa65::SecretKey::FromSeed(SEED)};
    assert(key);
    const auto signature{key->Sign(MESSAGE, CONTEXT)};
    assert(signature);
    while (state.KeepRunning()) {
        const bool valid{mldsa65::Verify(key->GetPublicKey(), MESSAGE, CONTEXT, *signature)};
        assert(valid);
    }
}

BENCHMARK(MLDSA65_KeyGen);
BENCHMARK(MLDSA65_Sign);
BENCHMARK(MLDSA65_Verify);
