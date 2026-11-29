// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The KDBX 3.0 and 3.1 backend (R-FMT-5): a view of the native XML tree through the vault interface.
#ifndef KEEBOARD_KDBX3BACKEND_H
#define KEEBOARD_KDBX3BACKEND_H

#include <memory>
#include "backend.h"

namespace keeboard {
namespace kdbx3 {

std::unique_ptr<core::Backend> makeBackend();

}  // namespace kdbx3
}  // namespace keeboard

#endif
