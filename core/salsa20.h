// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Salsa20/20 with a 256-bit key (D. J. Bernstein), the inner stream of KDBX 3 files. OpenSSL has no
// Salsa20 cipher, so it is written here from the published description; tests/kdbx3 holds
// known-answer values.
#ifndef KEEBOARD_SALSA20_H
#define KEEBOARD_SALSA20_H

#include "secret.h"

namespace keeboard {
namespace core {

// The core function on a block of sixteen words: `rounds` rounds (even), then the input is added.
void salsa20Core(const uint32_t in[16], uint32_t out[16], int rounds);
// Applies the keystream of key (32 bytes) and nonce (8 bytes), starting at a byte offset.
void salsa20Xor(View key32, View nonce8, uint64_t byteOffset, const uint8_t *in, uint8_t *out, size_t n);

}  // namespace core
}  // namespace keeboard

#endif
