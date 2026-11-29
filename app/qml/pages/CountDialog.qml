// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0

// Deleting for good, with the number of entries and nothing else. There is no way back.
Dialog {
    allowedOrientations: Orientation.All
    property int count: 0
    canAccept: count > 0
    Column {
        width: parent.width
        DialogHeader { acceptText: qsTr("Delete") }
        Label {
            x: Theme.horizontalPageMargin
            width: parent.width - 2 * x
            wrapMode: Text.WordWrap
            text: qsTr("Delete %n entries for good?", "", count)
        }
    }
}
