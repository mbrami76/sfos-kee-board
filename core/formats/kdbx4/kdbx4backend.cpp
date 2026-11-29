// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "kdbx4backend.h"
#include "kdbx.h"
#include "../keepass/keepassvault.h"

namespace keeboard {
namespace kdbx4 {

using namespace core;

namespace {

// First eight bytes of every KDBX file (both generations of the container).
const uint8_t kSignature[8] = {0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5};

std::unique_ptr<kpxml::XmlDatabase> openDatabase(const Bytes &file, const Secret &key)
{
    return std::unique_ptr<kpxml::XmlDatabase>(new Database(Database::openWithKey(file, key)));
}

class Kdbx4Backend : public Backend {
public:
    std::string id() const override { return "kdbx4"; }
    std::string description() const override
    {
        return "KDBX 4 container; OpenSSL (Apache-2.0), zlib (zlib licence), reference Argon2 (CC0 or Apache-2.0)";
    }
    Capabilities capabilities() const override { return kpxml::keepassCapabilities(); }
    bool probe(const Bytes &head) const override
    {
        return head.size() >= 8 && memcmp(head.data(), kSignature, 8) == 0;
    }
    std::unique_ptr<Vault> open(const std::string &path, const Credentials &cred) const override
    {
        return kpxml::openVault("kdbx4", openDatabase, path, cred);
    }
};

}  // namespace

std::unique_ptr<Backend> makeBackend()
{
    return std::unique_ptr<Backend>(new Kdbx4Backend());
}

}  // namespace kdbx4
}  // namespace keeboard
