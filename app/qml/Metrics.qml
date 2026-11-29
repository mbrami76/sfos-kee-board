// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

pragma Singleton
import QtQuick 2.0
import QtQuick.Window 2.2 as W
import Sailfish.Silica 1.0

// Physical sizes (docs/workflow/ui-layout-rules.md): millimetres from the screen, never pixel counts. The
// platform's theme sizes stay the floor, so the user's font size setting still applies to text.
QtObject {
    readonly property real mm: W.Screen.pixelDensity > 0 ? W.Screen.pixelDensity : Theme.pixelRatio * 6
    // At least 9 mm in the smaller dimension (R-LAY-6 does not apply to the app: the rule is the platform's own).
    readonly property real touch: Math.max(Theme.itemSizeSmall, 9 * mm)
    readonly property real lineWidth: Math.max(1, 0.3 * mm)
    Component.onCompleted: console.log("metrics: mm=" + mm + " touch=" + touch + " itemSizeSmall=" + Theme.itemSizeSmall)
}
