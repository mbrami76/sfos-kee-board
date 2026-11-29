// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The XML tree is shared with the KDBX 3 backend (formats/keepass); the names are also known here.
#pragma once
#include "../keepass/xml.h"

namespace keeboard {
namespace kdbx4 {
using namespace core;
using kpxml::ProtData;
using kpxml::Node;
using kpxml::xmlDecode;
using kpxml::xmlEncode;
using kpxml::xmlParse;
using kpxml::xmlSerialize;
using kpxml::appendLikeSiblings;

}  // namespace kdbx4
}  // namespace keeboard
