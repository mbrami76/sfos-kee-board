// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "featuretable.h"

namespace keeboard {
namespace core {

FeatureState featureState(Feature f, const Capabilities &c)
{
    switch (f) {
    case FeatureTier1:
        return FeatureState(Available);
    case FeatureTotp:
        return FeatureState(c.totp ? Available : Off);
    case FeatureUrlSearch:
        return FeatureState(c.url ? Available : Off);
    case FeatureExtrasSearch:
        return FeatureState((c.group || c.tags || c.notes || c.namedFields) ? Available : Off);
    case FeatureIcons:
        return c.icon ? FeatureState(Available) : FeatureState(Substitute, SubstituteDefaultIcon);
    case FeatureRememberForApp:
        return c.namedFields ? FeatureState(Available) : FeatureState(Substitute, SubstituteLocalFile);
    case FeatureDraftTag:
        return c.tags ? FeatureState(Available) : FeatureState(Substitute, SubstituteLocalList);
    case FeatureKeepOldValue:
        return c.history ? FeatureState(Available) : FeatureState(Substitute, SubstituteConfirmNoUndo);
    case FeatureEditUrl:
        return FeatureState(c.writable && c.url ? Available : Off);
    case FeatureEditNotes:
        return FeatureState(c.writable && c.notes ? Available : Off);
    case FeatureEditGroup:
        return FeatureState(c.writable && c.group ? Available : Off);
    case FeatureEditTags:
        return FeatureState(c.writable && c.tags ? Available : Off);
    case FeatureEditIcon:
        return FeatureState(c.writable && c.icon ? Available : Off);
    case FeatureEditNamedFields:
        return FeatureState(c.writable && c.namedFields ? Available : Off);
    case FeatureRecycleBin:
        return FeatureState(c.writable && c.recycleBin ? Available : Off);
    case FeatureWrite:
        return FeatureState(c.writable ? Available : Off);
    }
    return FeatureState(Off);
}

} // namespace core
} // namespace keeboard
