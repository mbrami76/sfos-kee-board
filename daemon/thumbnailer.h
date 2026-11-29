// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Decodes and scales custom icons (R-ICN-3). QImage only: the daemon never opens a display.
#ifndef KEEBOARD_THUMBNAILER_H
#define KEEBOARD_THUMBNAILER_H

#include "secret.h"

namespace keeboard {

// Side of the square thumbnail in pixels. The largest list row is 9 mm (R-LAY-6); at 457 pixels per
// inch, the highest density of the supported devices, 9 mm are 162 px. 192 px covers that with a
// margin and is twice the 96 px that 9 mm need at 270 ppi, so the keyboard only ever scales down.
const int kThumbnailSize = 192;
// Limits on what is decoded: a custom icon is a small picture, anything bigger is refused.
const int kMaxIconBytes = 1 << 20;
const int kMaxIconSide = 1024;

// PNG of the icon scaled to fit a kThumbnailSize square (aspect ratio kept, transparent margin).
// Empty for data that is not a readable image or is over the limits; never throws, never crashes.
core::Bytes makeThumbnail(const core::Bytes &encoded);

}  // namespace keeboard

#endif
