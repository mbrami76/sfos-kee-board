// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "kdbx3backend.h"
#include "kdbx3.h"
#include "../keepass/keepassvault.h"

namespace keeboard {
namespace kdbx3 {

using namespace core;

namespace {

std::unique_ptr<kpxml::XmlDatabase> openDatabase(const Bytes &file, const Secret &key)
{
    return std::unique_ptr<kpxml::XmlDatabase>(new Database(Database::openWithKey(file, key)));
}

class Kdbx3Backend : public Backend {
public:
    std::string id() const override { return "kdbx3"; }
    std::string description() const override
    {
        return "KDBX 3.0 and 3.1 container; OpenSSL (Apache-2.0), zlib (zlib licence), own Salsa20";
    }
    Capabilities capabilities() const override { return kpxml::keepassCapabilities(); }
    bool probe(const Bytes &head) const override { return isKdbx3(head); }
    void refuse(const Bytes &head) const override { refuseUnsupported(head); }
    std::unique_ptr<Vault> open(const std::string &path, const Credentials &cred) const override
    {
        return kpxml::openVault("kdbx3", openDatabase, path, cred);
    }
};

}  // namespace

std::unique_ptr<Backend> makeBackend()
{
    return std::unique_ptr<Backend>(new Kdbx3Backend());
}

}  // namespace kdbx3
}  // namespace keeboard
