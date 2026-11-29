// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The vault interface over a KeePass XML tree, the same for every container version.
#pragma once
#include "database.h"
#include "vault.h"

namespace keeboard {
namespace kpxml {

// Parses and decrypts a file with the composite key; throws core::Error.
typedef std::unique_ptr<XmlDatabase> (*Opener)(const core::Bytes &file, const core::Secret &compositeKey);

core::Capabilities keepassCapabilities();
// Reads and opens the file. The vault keeps the composite key, never the password.
std::unique_ptr<core::Vault> openVault(const char *backendId, Opener opener, const std::string &path,
                                       const core::Credentials &credentials);

}  // namespace kpxml
}  // namespace keeboard
