// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0

Dialog {
    allowedOrientations: Orientation.All
    canAccept: true
    Column {
        width: parent.width
        DialogHeader { acceptText: qsTr("Lock and choose") }
        Label {
            x: Theme.horizontalPageMargin
            width: parent.width - 2 * x
            wrapMode: Text.WordWrap
            text: qsTr("The vault is open. Choosing another database locks it first.")
        }
    }
}
