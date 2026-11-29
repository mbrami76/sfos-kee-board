// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import ".."

CoverBackground {
    // The state and, when open, the name of the file; never the folder and never an entry.
    Column {
        anchors.centerIn: parent
        width: parent.width - 2 * Theme.paddingLarge
        spacing: Theme.paddingSmall
        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            font.pixelSize: Theme.fontSizeLarge
            text: "Kee-Board"
        }
        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            color: Theme.highlightColor
            text: {
                switch (vault.state) {
                case "unlocked": return qsTr("Unlocked")
                case "unlocking": return qsTr("Opening")
                case "locked": return qsTr("Locked")
                case "unreachable": return qsTr("No daemon")
                default: return ""
                }
            }
        }
    }
    CoverActionList {
        enabled: vault.state === "unlocked"
        CoverAction {
            iconSource: "image://theme/icon-cover-cancel"
            onTriggered: vault.lockVault()
        }
    }
}
