// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// A small test backend with its own plain text file format. It exists to prove that the vault
// interface is not shaped like KDBX (R-FMT-11): no groups, tags, icons or history, a different
// identity scheme, and a different way to check credentials.
#ifndef KEEBOARD_TESTS_MEMVAULT_H
#define KEEBOARD_TESTS_MEMVAULT_H

#include <memory>
#include <string>
#include <vector>
#include "backend.h"

namespace memvault {

struct Rec {
    std::string name, value;
    bool isProtected;
    Rec() : isProtected(false) {}
};

struct Item {
    std::string title, username, password, url, notes, totp;   // totp: otpauth link or empty
    bool trash;
    std::vector<Rec> fields;
    Item() : trash(false) {}
};

// Writes a vault file; `key` is the password that opens it. Values must not contain tabs or
// line breaks.
void writeFile(const std::string &path, const std::string &key, const std::vector<Item> &items);

std::unique_ptr<keeboard::core::Backend> makeBackend();

} // namespace memvault

#endif
