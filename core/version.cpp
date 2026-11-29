// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "vault.h"

#ifndef KEEBOARD_VERSION
#error "KEEBOARD_VERSION must be defined by the build (see common.pri)"
#endif

namespace keeboard {
namespace core {

const char *version()
{
    return KEEBOARD_VERSION;
}

} // namespace core
} // namespace keeboard
