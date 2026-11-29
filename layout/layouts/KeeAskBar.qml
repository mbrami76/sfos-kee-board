// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The question every view asks the same way (R-CTX-5, R-NEW-2): the text, the key that goes on and Cancel.
import QtQuick 2.0
import Sailfish.Silica 1.0

Row {
    id: ask

    property real mm: 10
    property string question: ""
    property string yesText: ""
    property string yesName: yesText
    property string noName: qsTr("Cancel")
    signal accepted()
    signal refused()

    spacing: 1 * mm
    Label {
        width: ask.width - yes.width - no.width - 2 * ask.spacing
        anchors.verticalCenter: parent.verticalCenter
        text: ask.question
        font.pixelSize: 3 * ask.mm
        wrapMode: Text.WordWrap
        maximumLineCount: 3
        truncationMode: TruncationMode.Fade
    }
    // A button is 15 mm wide, or as wide as its word when that is longer: the question keeps the rest.
    KeeChip {
        id: yes
        mm: ask.mm; width: Math.max(15 * ask.mm, wanted); height: ask.height
        fontMm: 3; emphasised: true
        text: ask.yesText; name: ask.yesName
        onClicked: ask.accepted()
    }
    KeeChip {
        id: no
        mm: ask.mm; width: Math.max(15 * ask.mm, wanted); height: ask.height
        fontMm: 3
        text: qsTr("Cancel"); name: ask.noName
        onClicked: ask.refused()
    }
}
