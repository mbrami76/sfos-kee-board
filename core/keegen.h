// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// KeeGen, the password generator (R-PWD-1 to R-PWD-3), and the username frequency count.
#ifndef KEEBOARD_KEEGEN_H
#define KEEBOARD_KEEGEN_H

#include <string>
#include <vector>
#include "vault.h"

namespace keeboard {
namespace core {

struct KeeGenOptions {
    int length;           // 8 to 64
    bool lower, upper, digits, symbols;
    bool noLookAlike;     // leaves out characters that are easy to confuse: 0 O o 1 l I |
    KeeGenOptions()
        : length(20), lower(true), upper(true), digits(true), symbols(true), noLookAlike(false) {}
};

// The operating system's random source (getrandom, else /dev/urandom). Throws ErrIo.
void osRandom(uint8_t *out, size_t n);

typedef void (*RandomFn)(uint8_t *out, size_t n);

// Generates a password with one character of every chosen class at least, drawn with rejection
// sampling so every character is equally likely. `random` is for tests; null uses osRandom.
// Throws ErrUsage for a length outside 8..64 or when no class is chosen.
Secret generatePassword(const KeeGenOptions &options, RandomFn random = 0);

// Entropy of a password drawn from the whole alphabet, in bits (an upper bound: the rule of one
// character per class lowers it a little).
double entropyBits(const KeeGenOptions &options);

// The options of a KeeGen request on the wire: a length and a set of flags. False (nothing set) for a
// length outside 8..64, a flag bit that is not defined, or no character class.
const uint32_t kKeeGenLower = 1, kKeeGenUpper = 2, kKeeGenDigits = 4, kKeeGenSymbols = 8, kKeeGenNoLookAlike = 16;
bool keeGenOptionsFromWire(uint32_t length, uint32_t flags, KeeGenOptions *out);
uint32_t keeGenFlags(const KeeGenOptions &options);

struct UsernameCount {
    std::string username;
    int count;
};

// How often each non-empty username occurs in the entries outside the recycle bin, most frequent
// first, equal counts alphabetically.
std::vector<UsernameCount> usernameFrequency(const Vault &vault);

// The `n` most frequent user names (R-NEW-10): the same count, equal counts in alphabetical order.
std::vector<std::string> topUsernames(const Vault &vault, size_t n);

}  // namespace core
}  // namespace keeboard

#endif
