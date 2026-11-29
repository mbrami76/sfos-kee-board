// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "salsa20.h"

namespace keeboard {
namespace core {

namespace {

inline uint32_t rotl(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

inline void quarterRound(uint32_t *x, int a, int b, int c, int d)
{
    x[b] ^= rotl(x[a] + x[d], 7);
    x[c] ^= rotl(x[b] + x[a], 9);
    x[d] ^= rotl(x[c] + x[b], 13);
    x[a] ^= rotl(x[d] + x[c], 18);
}

inline uint32_t load32(const uint8_t *p)
{
    return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}

}  // namespace

void salsa20Core(const uint32_t in[16], uint32_t out[16], int rounds)
{
    uint32_t x[16];
    memcpy(x, in, sizeof x);
    for (int i = 0; i < rounds; i += 2) {
        // column round
        quarterRound(x, 0, 4, 8, 12);
        quarterRound(x, 5, 9, 13, 1);
        quarterRound(x, 10, 14, 2, 6);
        quarterRound(x, 15, 3, 7, 11);
        // row round
        quarterRound(x, 0, 1, 2, 3);
        quarterRound(x, 5, 6, 7, 4);
        quarterRound(x, 10, 11, 8, 9);
        quarterRound(x, 15, 12, 13, 14);
    }
    for (int i = 0; i < 16; ++i)
        out[i] = x[i] + in[i];
    wipeMem(x, sizeof x);
}

void salsa20Xor(View key, View nonce, uint64_t offset, const uint8_t *in, uint8_t *out, size_t n)
{
    if (key.n != 32 || nonce.n != 8)
        throw Error(ErrFormat, "bad Salsa20 key or nonce size");
    static const uint8_t kSigma[] = "expand 32-byte k";
    uint32_t state[16], block[16];
    for (int i = 0; i < 4; ++i) {
        state[5 * i] = load32(kSigma + 4 * i);           // words 0, 5, 10, 15
        state[1 + i] = load32(key.p + 4 * i);            // words 1 to 4
        state[11 + i] = load32(key.p + 16 + 4 * i);      // words 11 to 14
    }
    state[6] = load32(nonce.p);
    state[7] = load32(nonce.p + 4);
    uint64_t counter = offset / 64;
    size_t skip = size_t(offset % 64);
    uint8_t stream[64];
    while (n) {
        state[8] = uint32_t(counter);
        state[9] = uint32_t(counter >> 32);
        salsa20Core(state, block, 20);
        for (int i = 0; i < 16; ++i)
            for (int k = 0; k < 4; ++k)
                stream[4 * i + k] = uint8_t(block[i] >> (8 * k));
        const size_t take = 64 - skip < n ? 64 - skip : n;
        for (size_t i = 0; i < take; ++i)
            out[i] = in[i] ^ stream[skip + i];
        in += take;
        out += take;
        n -= take;
        skip = 0;
        ++counter;
    }
    wipeMem(state, sizeof state);
    wipeMem(block, sizeof block);
    wipeMem(stream, sizeof stream);
}

}  // namespace core
}  // namespace keeboard
