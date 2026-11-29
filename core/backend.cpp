// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "backend.h"
#include "filesave.h"

#ifdef KEEBOARD_BACKEND_KDBX3
#include "formats/kdbx3/kdbx3backend.h"
#endif
#ifdef KEEBOARD_BACKEND_KDBX4
#include "formats/kdbx4/kdbx4backend.h"
#endif

namespace keeboard {
namespace core {

void Registry::add(std::unique_ptr<Backend> backend)
{
    backends_.push_back(std::move(backend));
}

const Backend *Registry::find(const std::string &id) const
{
    for (size_t i = 0; i < backends_.size(); ++i)
        if (backends_[i]->id() == id)
            return backends_[i].get();
    return 0;
}

const Backend *Registry::probe(const std::string &path) const
{
    const Bytes head = readHead(path, 4096);
    for (size_t i = 0; i < backends_.size(); ++i)
        if (backends_[i]->probe(head))
            return backends_[i].get();
    return 0;
}

std::unique_ptr<Vault> Registry::open(const std::string &path, const Credentials &credentials) const
{
    const Bytes head = readHead(path, 4096);
    for (size_t i = 0; i < backends_.size(); ++i)
        backends_[i]->refuse(head);
    const Backend *b = probe(path);
    if (!b)
        throw Error(ErrUnsupported, "no backend recognises this file");
    return b->open(path, credentials);
}

void registerBuiltinBackends(Registry &registry)
{
    // KDBX 3 first: the KDBX 4 backend recognises a file by the signature both generations share.
#ifdef KEEBOARD_BACKEND_KDBX3
    registry.add(kdbx3::makeBackend());
#endif
#ifdef KEEBOARD_BACKEND_KDBX4
    registry.add(kdbx4::makeBackend());
#endif
    (void)registry;
}

} // namespace core
} // namespace keeboard
