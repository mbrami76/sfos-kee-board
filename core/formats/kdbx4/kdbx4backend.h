// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The KDBX 4 backend (R-FMT-1): a view of the native XML tree through the vault interface.
#ifndef KEEBOARD_KDBX4BACKEND_H
#define KEEBOARD_KDBX4BACKEND_H

#include <memory>
#include "backend.h"

namespace keeboard {
namespace kdbx4 {

std::unique_ptr<core::Backend> makeBackend();

}  // namespace kdbx4
}  // namespace keeboard

#endif
