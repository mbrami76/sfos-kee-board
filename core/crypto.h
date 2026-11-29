// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Thin wrappers over OpenSSL and zlib. No own cipher, hash or KDF code.
#ifndef KEEBOARD_CRYPTO_H
#define KEEBOARD_CRYPTO_H

#include "secret.h"

namespace keeboard {
namespace core {

Secret sha256(View a, View b = View(0, 0));
Secret sha512(View a, View b = View(0, 0), View c = View(0, 0));
Secret hmacSha256(View key, View d1, View d2 = View(0, 0), View d3 = View(0, 0));
void randomBytes(uint8_t *out, size_t n);
// True when both hold the same bytes. The time depends on the length only, never on where they differ
// (R-SEC-11): the comparison of a proof with the held key goes through this.
bool constantTimeEqual(View a, View b);

Secret aes256CbcDecrypt(View key, View iv, View data);
Bytes aes256CbcEncrypt(View key, View iv, View data);
// CBC decryption of whole blocks without looking at any padding: for the first blocks of a ciphertext.
Secret aes256CbcDecryptBlocks(View key, View iv, View data);
// Applies the ChaCha20 keystream (RFC 8439, 32-bit counter) starting at a byte offset.
void chacha20Xor(View key, View nonce12, uint64_t byteOffset, const uint8_t *in, uint8_t *out, size_t n);
// AES-KDF: AES-256-ECB over the 32 byte key `rounds` times, then SHA-256.
Secret aesKdf(View key32, View seed32, uint64_t rounds);
// Argon2d (type 0), Argon2i (1, tests only) or Argon2id (2); memory in KiB; version 0x10 or 0x13; always 32 bytes
// of output. `secret` and `ad` are the optional secret key and associated data of the KDF
// parameters. The bundled reference implementation clears its working memory.
Secret argon2(int type, View pw, View salt, uint32_t iterations, uint32_t memKiB,
              uint32_t lanes, uint32_t version, View secret = View(0, 0), View ad = View(0, 0));
// Threads used for `lanes` lanes: min(lanes, online cores); KEEBOARD_ARGON2_THREADS overrides it.
uint32_t argon2Threads(uint32_t lanes);
// For tests: replaces the allocator of the bundled Argon2 (same signatures as upstream's
// allocate_cbk and free_cbk). Pass nulls to restore malloc and free.
typedef int (*Argon2AllocFn)(uint8_t **memory, size_t bytes);
typedef void (*Argon2FreeFn)(uint8_t *memory, size_t bytes);
void argon2SetAllocator(Argon2AllocFn alloc, Argon2FreeFn release);

Bytes gzipCompress(View in);
Secret gzipDecompress(View in);

std::string base64Encode(View in);
Bytes base64Decode(const std::string &s);

std::string hex(View in);

}  // namespace core
}  // namespace keeboard

#endif
