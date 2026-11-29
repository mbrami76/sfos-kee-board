// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import ".."

// The file changed on disk in the same part the user is saving. A text part shows both values; a secret part shows
// their lengths only (a secret is never shown here). Keep mine stores the value the daemon holds, keep theirs drops
// it, cancel leaves it held until the vault locks.
Page {
    id: page
    allowedOrientations: Orientation.All
    property int part: 0
    property string theirs: ""
    property string mine: ""
    property int theirsLength: 0
    property int mineLength: 0
    property bool secret: false
    signal chosen(string choice)
    property string choice: "cancel"

    function pick(c) { choice = c; pageStack.pop() }
    Component.onDestruction: chosen(choice)

    Connections { target: entries; onVaultLocked: pageStack.pop(null) }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: col.height + Theme.paddingLarge
        Column {
            id: col
            width: page.width
            PageHeader { title: qsTr("The file changed") }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                wrapMode: Text.WordWrap
                text: qsTr("This value was changed in the database file after you opened it. Which one do you keep?")
            }
            DetailItem { label: qsTr("In the file"); value: page.secret ? qsTr("%n character(s)", "", page.theirsLength) : page.theirs }
            DetailItem { label: qsTr("Yours"); value: page.secret ? qsTr("%n character(s)", "", page.mineLength) : page.mine }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                text: qsTr("Keep mine")
                onClicked: page.pick("mine")
            }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                text: qsTr("Keep theirs")
                onClicked: page.pick("theirs")
            }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                text: qsTr("Cancel")
                onClicked: page.pick("cancel")
            }
        }
    }
}
