// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Backends: a file format or service that implements the vault interface (R-FMT-7). A backend is
// recognised by probing the start of the file, not by its extension.
#ifndef KEEBOARD_BACKEND_H
#define KEEBOARD_BACKEND_H

#include <memory>
#include <string>
#include <vector>
#include "vault.h"

namespace keeboard {
namespace core {

class Backend {
public:
    virtual ~Backend() {}
    virtual std::string id() const = 0;
    // Dependencies and licences of the backend, one line (R-FMT-11).
    virtual std::string description() const = 0;
    // What every vault of this backend offers (R-FMT-9).
    virtual Capabilities capabilities() const = 0;
    // True when `head`, the first bytes of a file, belong to this backend.
    virtual bool probe(const Bytes &head) const = 0;
    // For a file this backend knows by its start but cannot open: throws Error with the reason, so the
    // user is told what the file is. Asked of every backend before any backend opens the file.
    virtual void refuse(const Bytes &head) const { (void)head; }
    virtual std::unique_ptr<Vault> open(const std::string &path, const Credentials &credentials) const = 0;
};

class Registry {
public:
    // The registry owns the backend.
    void add(std::unique_ptr<Backend> backend);
    const std::vector<std::unique_ptr<Backend> > &backends() const { return backends_; }
    const Backend *find(const std::string &id) const;
    // The first backend that recognises the file, or null.
    const Backend *probe(const std::string &path) const;
    // Asks for refusals, probes, then opens. ErrUnsupported when no backend recognises the file.
    std::unique_ptr<Vault> open(const std::string &path, const Credentials &credentials) const;

private:
    std::vector<std::unique_ptr<Backend> > backends_;
};

// Adds the backends this build was configured with (CONFIG += backend_kdbx4 and so on). Backends
// are added by an explicit call because a static library drops objects nobody refers to.
void registerBuiltinBackends(Registry &registry);

}  // namespace core
}  // namespace keeboard

#endif
