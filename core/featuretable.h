// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The feature table (R-FMT-9): which feature a vault supports, and what the interface does when
// it does not. A feature is never silently half working.
#ifndef KEEBOARD_FEATURETABLE_H
#define KEEBOARD_FEATURETABLE_H

#include "model.h"

namespace keeboard {
namespace core {

enum Feature {
    FeatureTier1,           // pick an entry, type username and password, search title and username
    FeatureTotp,            // show, type and capture a TOTP code
    FeatureUrlSearch,       // search by and show the URL
    FeatureExtrasSearch,    // search group, tags, notes (label only) and named fields
    FeatureIcons,
    FeatureRememberForApp,  // R-SEL-9
    FeatureDraftTag,        // R-NEW-7, R-NEW-9
    FeatureKeepOldValue,    // R-NEW-5
    FeatureEditUrl,
    FeatureEditNotes,
    FeatureEditGroup,
    FeatureEditTags,
    FeatureEditIcon,
    FeatureEditNamedFields,
    FeatureRecycleBin,      // delete, restore, empty (T11); off means the app offers no delete
    FeatureWrite            // capture, New Account, KeeGen store, any edit
};

enum Availability {
    Available,
    Substitute,   // works, in the way `Substitute` names below
    Off           // switched off, and the interface shows that it is off
};

enum SubstituteKind {
    SubstituteNone,
    SubstituteLocalFile,     // kept in a local file next to the settings
    SubstituteLocalList,     // a local list of draft entry identities
    SubstituteConfirmNoUndo, // the overwrite asks for confirmation and says there is no way back
    SubstituteDefaultIcon
};

struct FeatureState {
    Availability availability;
    SubstituteKind substitute;
    FeatureState(Availability a = Available, SubstituteKind s = SubstituteNone)
        : availability(a), substitute(s) {}
};

FeatureState featureState(Feature feature, const Capabilities &caps);

}  // namespace core
}  // namespace keeboard

#endif
