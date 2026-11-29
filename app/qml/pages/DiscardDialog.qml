// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0

// Another entry was asked for while this one has typed changes that are not saved.
Dialog {
    allowedOrientations: Orientation.All
    canAccept: true
    Column {
        width: parent.width
        DialogHeader { acceptText: qsTr("Discard and open") }
        Label {
            x: Theme.horizontalPageMargin
            width: parent.width - 2 * x
            wrapMode: Text.WordWrap
            text: qsTr("You have typed changes that are not saved. The keyboard asked to edit another entry. Discard the changes?")
        }
    }
}
