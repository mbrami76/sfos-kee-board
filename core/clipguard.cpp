// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "clipguard.h"
#include <openssl/sha.h>

namespace keeboard {
namespace core {

Secret clipHash(const uint8_t *p, size_t n)
{
    Secret out(SHA256_DIGEST_LENGTH);
    SHA256(p, n, out.data());
    return out;
}

void ClipGuard::copy(const Secret &value)
{
    forget();
    port_->put(value);
    hash_ = clipHash(value.data(), value.size());
    deadline_ = clock_.nowMs() + kClipClearMs;
    armed_ = true;
}

int64_t ClipGuard::msLeft() const
{
    if (!armed_)
        return -1;
    const int64_t left = deadline_ - clock_.nowMs();
    return left > 0 ? left : 0;
}

bool ClipGuard::tick()
{
    if (!armed_ || clock_.nowMs() < deadline_)
        return false;
    clearNow();
    return true;
}

// Clears the clipboard only when it still holds what this app put there: whatever the user copied afterwards
// is theirs. Either way the hash is forgotten.
void ClipGuard::clearNow()
{
    if (!armed_)
        return;
    if (port_->holdsOurs(hash_))
        port_->clear();
    forget();
}

void ClipGuard::forget()
{
    Secret().swap(hash_);
    armed_ = false;
    deadline_ = 0;
}

}  // namespace core
}  // namespace keeboard
