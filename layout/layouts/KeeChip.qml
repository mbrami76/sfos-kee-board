// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// A small button of the draft view and the KeeGen panel: a chip, a toggle or a stepper key. The item is the
// touch area (at least 9 mm in its smaller dimension where the caller sizes it so, R-LAY-6); the drawn
// button sits a little inside it.
import QtQuick 2.0
import Sailfish.Silica 1.0

Item {
    id: chip

    property real mm: 10
    property string text: ""
    property string icon: ""
    property string iconFile: ""         // a drawing of the layout, painted in the theme colour
    property string name: ""             // accessible name; text-less buttons need one
    property bool emphasised: false      // a toggle that is on, or the main action
    property bool active: true           // false: drawn dimmed and does nothing
    property real fontMm: 3.2
    property bool wraps: false           // a phrase that may take two lines
    // The width that shows icon and text on one line, for a caller that lets the button grow with its word.
    readonly property real wanted: word.implicitWidth + content.iconRoom + 2 * mm + 1
    signal clicked()

    Accessible.role: Accessible.Button
    Accessible.name: name !== "" ? name : text

    Rectangle {
        anchors { fill: parent; margins: 0.4 * chip.mm }
        radius: 0.8 * chip.mm
        color: Theme.rgba(Theme.highlightBackgroundColor, area.pressed ? 0.6 : (chip.emphasised ? 0.45 : 0.2))
        border.width: chip.emphasised ? Math.max(1, 0.3 * chip.mm) : 0
        border.color: Theme.highlightColor
        opacity: chip.active ? 1 : 0.4
        Row {
            anchors.centerIn: parent
            spacing: 1 * chip.mm
            // what a drawing in front of the text takes from the width the text may use
            readonly property real iconRoom: (chip.iconFile !== "" || chip.icon !== "") ? Math.min(chip.height * 0.5, 5 * chip.mm) + spacing : 0
            id: content
            HighlightImage {
                visible: chip.iconFile !== ""
                anchors.verticalCenter: parent.verticalCenter
                width: Math.min(chip.height * 0.5, 5 * chip.mm); height: width
                sourceSize.width: width; sourceSize.height: width
                source: chip.iconFile !== "" ? Qt.resolvedUrl(chip.iconFile) : ""
                color: Theme.primaryColor
            }
            Image {
                visible: chip.icon !== ""
                anchors.verticalCenter: parent.verticalCenter
                width: Math.min(chip.height * 0.5, 5 * chip.mm); height: width
                sourceSize.width: width; sourceSize.height: width
                source: chip.icon !== "" ? "image://theme/" + chip.icon : ""
            }
            Label {
                id: word
                visible: chip.text !== ""
                anchors.verticalCenter: parent.verticalCenter
                text: chip.text
                // A long text (a user name, a long translation) fades at the edge of the button, it never leaves it.
                width: Math.min(implicitWidth, Math.max(0, chip.width - 2 * chip.mm - content.iconRoom))
                wrapMode: chip.wraps ? Text.WordWrap : Text.NoWrap
                maximumLineCount: chip.wraps ? 2 : 1
                truncationMode: TruncationMode.Fade
                font.pixelSize: chip.fontMm * chip.mm
                color: Theme.primaryColor
            }
        }
    }
    MouseArea {
        id: area
        anchors.fill: parent
        enabled: chip.active
        onClicked: chip.clicked()
    }
}
