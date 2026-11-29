// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboardapp 1.0
import ".."

// The master password input: a C++ item that keeps the characters in a wiping buffer; QML sees the number of
// characters and draws the mask. The visible toggle is off by default and goes off again when the page is left.
Item {
    id: root
    property alias input: input
    property bool revealed: false
    property string label: ""
    signal accepted()

    width: parent ? parent.width : Theme.itemSizeHuge
    height: Math.max(Theme.itemSizeMedium, Metrics.touch)

    function hide() { revealed = false }
    function clearAll() { input.clear(); hide() }

    SecretInput {
        id: input
        anchors { left: parent.left; right: toggle.left; top: parent.top; bottom: parent.bottom
                  leftMargin: Theme.horizontalPageMargin }
        focus: true
        onAccepted: root.accepted()
        revealed: root.revealed
        font.pixelSize: Theme.fontSizeMedium
        font.family: Theme.fontFamily
        textColor: Theme.primaryColor
        Accessible.role: Accessible.EditableText
        Accessible.name: root.label

        Rectangle {
            anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
            height: Metrics.lineWidth
            color: input.activeFocus ? Theme.highlightColor : Theme.secondaryColor
        }
        Label {
            anchors { left: parent.left; right: parent.right; verticalCenter: parent.verticalCenter }
            visible: input.length === 0
            color: Theme.secondaryColor
            text: root.label
        }
    }
    IconButton {
        id: toggle
        anchors { right: parent.right; rightMargin: Theme.horizontalPageMargin - Theme.paddingMedium; verticalCenter: parent.verticalCenter }
        width: Metrics.touch
        height: width
        icon.source: root.revealed ? "image://theme/icon-splus-hide-password" : "image://theme/icon-splus-show-password"
        Accessible.role: Accessible.Button
        Accessible.name: root.revealed ? qsTr("Hide the password") : qsTr("Show the password")
        onClicked: {
            root.revealed = !root.revealed
        }
    }
}
