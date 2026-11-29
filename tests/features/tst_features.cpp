// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Feature table of R-FMT-9: what a vault without a capability gets.
#include "featuretable.h"
#include "mini.h"

using namespace keeboard::core;

int main()
{
    Capabilities none;                       // tier 1 only, read-only
    CHECK(featureState(FeatureTier1, none).availability == Available);
    CHECK(featureState(FeatureTotp, none).availability == Off);
    CHECK(featureState(FeatureUrlSearch, none).availability == Off);
    CHECK(featureState(FeatureExtrasSearch, none).availability == Off);
    CHECK(featureState(FeatureIcons, none).substitute == SubstituteDefaultIcon);
    CHECK(featureState(FeatureRememberForApp, none).substitute == SubstituteLocalFile);
    CHECK(featureState(FeatureDraftTag, none).substitute == SubstituteLocalList);
    CHECK(featureState(FeatureKeepOldValue, none).substitute == SubstituteConfirmNoUndo);
    CHECK(featureState(FeatureWrite, none).availability == Off);          // read-only mode
    CHECK(featureState(FeatureEditUrl, none).availability == Off);
    CHECK(featureState(FeatureRecycleBin, none).availability == Off);     // delete is off, visibly (R-FMT-11)

    Capabilities all;
    all.writable = all.totp = all.url = all.notes = all.group = all.tags = all.icon = true;
    all.times = all.history = all.attachments = all.namedFields = all.recycleBin = true;
    for (int f = FeatureTier1; f <= FeatureWrite; ++f)
        CHECK(featureState(Feature(f), all).availability == Available);

    // a writable vault with tier 1 only: writing works, the extras stay off
    Capabilities rw;
    rw.writable = true;
    CHECK(featureState(FeatureWrite, rw).availability == Available);
    CHECK(featureState(FeatureEditNotes, rw).availability == Off);
    CHECK(featureState(FeatureKeepOldValue, rw).availability == Substitute);
    // a read-only vault with every extra: edits are still off
    Capabilities ro = all;
    ro.writable = false;
    CHECK(featureState(FeatureEditTags, ro).availability == Off);
    CHECK(featureState(FeatureTotp, ro).availability == Available);
    return mini::finish();
}
