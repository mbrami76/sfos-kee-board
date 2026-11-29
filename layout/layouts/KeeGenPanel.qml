// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The KeeGen panel (R-PWD-1, R-PWD-4): the options of the password generator and a Type key that asks the
// daemon for a value and commits it to the focused field, without changing the database. The panel shows no
// generated value, only the options and, after typing, the length. The options are remembered by the
// layout (dconf keys keegen-*). It takes the place of the main view and has the same height (R-CTX-2), so
// the focused app is not resized. Sizes are in millimetres (R-LAY-6).
import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboard 1.0

Item {
    id: gp

    property real mm: 10
    property bool landscape: false
    property int length: 20
    property bool lower: true
    property bool upper: true
    property bool digits: true
    property bool symbols: true
    property bool noLookAlike: false
    property string notice: ""
    property bool busy: false
    // The same panel serves the draft view, where the key generates and stores instead of typing.
    property string typeText: qsTr("Type")
    property string typeName: qsTr("Generate and type a password")
    property string hintText: qsTr("Typed into the field, not stored")
    property var client: null
    property var holder: null            // the layout times the hold of the Type key
    property bool confirming: false      // the field is visible: the panel asks before it types
    property bool holdToType: true       // the Type key types after a hold, as the other keys that type (R-LAY-5)
    property string typeIcon: "KeeTap.svg"
    signal typeConfirmed()
    signal holdHint()
    signal typeRefused()
    signal secretShown()
    // Forgets the password that was shown: the options changed, or the panel goes.
    function drop() { peek.clear(); if (client) client.dropCandidate() }
    function show() { secretShown(); if (client) client.showCandidate(peek, length, (lower ? 1 : 0) | (upper ? 2 : 0) | (digits ? 4 : 0) | (symbols ? 8 : 0) | (noLookAlike ? 16 : 0)) }
    onLengthChanged: if (visible) drop()
    onLowerChanged: if (visible) drop()
    onUpperChanged: if (visible) drop()
    onDigitsChanged: if (visible) drop()
    onSymbolsChanged: if (visible) drop()
    onNoLookAlikeChanged: if (visible) drop()
    onVisibleChanged: if (!visible) drop()
    // Typed, stored, expired or locked away: what was shown goes with it.
    Connections { target: gp.client; onCandidateChanged: if (!gp.client.hasCandidate) peek.clear() }

    signal lengthRequested(int value)
    signal toggled(string option)
    signal typeRequested()
    signal closeRequested()

    readonly property real rowH: landscape ? height / 2 : height / 4

    // Portrait: stepper and Type, three classes, the symbols and look-alike options, a line of text.
    // Landscape: the stepper, Type and close in one row, the five options in the other.
    Item {
        id: top
        width: gp.width; height: gp.rowH
        KeeChip {
            id: minus
            mm: gp.mm; x: 0; width: 11 * gp.mm; height: parent.height
            icon: "icon-m-remove"; name: qsTr("Shorter")
            active: gp.length > 8
            onClicked: gp.lengthRequested(gp.length - 1)
        }
        Label {
            id: lenLabel
            x: minus.width; width: (gp.landscape ? 18 : 12) * gp.mm; height: parent.height
            horizontalAlignment: Text.AlignHCenter; verticalAlignment: Text.AlignVCenter
            text: gp.length
            font.pixelSize: 4.6 * gp.mm
            Accessible.role: Accessible.StaticText
            Accessible.name: qsTr("Length %1").arg(gp.length)
        }
        KeeChip {
            id: plus
            mm: gp.mm; x: minus.width + lenLabel.width; width: 11 * gp.mm; height: parent.height
            icon: "icon-m-add"; name: qsTr("Longer")
            active: gp.length < 64
            onClicked: gp.lengthRequested(gp.length + 1)
        }
        KeeChip {
            id: typeBtn
            mm: gp.mm
            x: plus.x + plus.width
            width: gp.width - x - closeBtn.width; height: parent.height
            iconFile: gp.typeIcon
            // Landscape has no line of text: a short notice shows on the key.
            text: gp.landscape && gp.notice !== "" ? gp.notice : gp.typeText
            name: gp.typeName
            emphasised: true; active: !gp.busy
            onClicked: gp.typeRequested()
        }
        KeeHoldArea {
            anchors.fill: typeBtn
            visible: gp.holdToType && !gp.busy
            mm: gp.mm; holder: gp.holder
            onHeld: gp.typeRequested()
            onTapped: gp.holdHint()
        }
        KeeChip {
            id: closeBtn
            mm: gp.mm
            anchors.right: parent.right; width: 10 * gp.mm; height: parent.height
            icon: "icon-m-clear"; name: qsTr("Close the generator")
            onClicked: gp.closeRequested()
        }
    }
    Row {
        id: classes
        y: gp.rowH
        width: gp.landscape ? gp.width : gp.width; height: gp.landscape ? gp.rowH : gp.rowH
        readonly property int n: gp.landscape ? 6 : 3
        KeeChip { mm: gp.mm; width: classes.width / classes.n; height: classes.height; text: "a-z"; name: qsTr("Lower case letters"); emphasised: gp.lower; onClicked: gp.toggled("lower") }
        KeeChip { mm: gp.mm; width: classes.width / classes.n; height: classes.height; text: "A-Z"; name: qsTr("Upper case letters"); emphasised: gp.upper; onClicked: gp.toggled("upper") }
        KeeChip { mm: gp.mm; width: classes.width / classes.n; height: classes.height; text: "0-9"; name: qsTr("Digits"); emphasised: gp.digits; onClicked: gp.toggled("digits") }
        KeeChip { visible: gp.landscape; mm: gp.mm; width: classes.width / classes.n; height: classes.height; text: "#?!"; name: qsTr("Symbols"); emphasised: gp.symbols; onClicked: gp.toggled("symbols") }
        KeeChip { visible: gp.landscape; mm: gp.mm; width: classes.width / classes.n; height: classes.height; text: qsTr("no 0O1l"); name: qsTr("No look-alike characters"); emphasised: gp.noLookAlike; fontMm: 2.6; onClicked: gp.toggled("lookalike") }
    }
    Row {
        id: more
        visible: !gp.landscape
        y: 2 * gp.rowH
        width: gp.width; height: gp.rowH
        KeeChip { mm: gp.mm; width: more.width / 2; height: more.height; text: "#?!"; name: qsTr("Symbols"); emphasised: gp.symbols; onClicked: gp.toggled("symbols") }
        KeeChip { mm: gp.mm; width: more.width / 2; height: more.height; text: qsTr("no 0O1l"); name: qsTr("No look-alike characters"); emphasised: gp.noLookAlike; onClicked: gp.toggled("lookalike") }
    }
    // The password, on request (R-PWD-6): the eye key shows it for ten seconds, and the Type key then uses that very
    // one. Portrait: the fourth row. Landscape: the eye at the end of the second row, which the password covers.
    Item {
        id: peekZone
        readonly property bool wide: !gp.landscape || peek.shown
        x: wide ? 0 : 5 * gp.width / 6
        y: gp.landscape ? gp.rowH : 3 * gp.rowH
        width: wide ? gp.width : gp.width / 6
        height: gp.rowH
        Rectangle {
            anchors { fill: parent; margins: 0.4 * gp.mm; rightMargin: eyeKey.width }
            visible: peekZone.wide
            radius: 0.8 * gp.mm
            color: peek.shown ? Theme.rgba(Theme.highlightDimmerColor, 1) : "transparent"
        }
        Label {
            visible: !peek.shown && !gp.landscape
            anchors { left: parent.left; right: eyeKey.left; top: parent.top; bottom: parent.bottom; leftMargin: 1.5 * gp.mm; rightMargin: 1.5 * gp.mm }
            verticalAlignment: Text.AlignVCenter
            text: gp.notice !== "" ? gp.notice : gp.hintText
            color: gp.notice !== "" ? Theme.highlightColor : Theme.secondaryColor
            font.pixelSize: 2.8 * gp.mm
            wrapMode: Text.WordWrap
            maximumLineCount: 2
            truncationMode: TruncationMode.Fade
        }
        SecretLabel {
            id: peek
            anchors { left: parent.left; right: another.left; top: parent.top; bottom: parent.bottom; leftMargin: 2 * gp.mm; rightMargin: 1 * gp.mm; topMargin: 0.8 * gp.mm; bottomMargin: 0.8 * gp.mm }
            color: Theme.primaryColor
            maximumPixelSize: 4.4 * gp.mm
            minimumPixelSize: 2.4 * gp.mm
        }
        KeeChip {
            id: another
            visible: peek.shown
            mm: gp.mm
            anchors { right: eyeKey.left; top: parent.top; bottom: parent.bottom }
            width: visible ? 10 * gp.mm : 0
            icon: "icon-m-refresh"; name: qsTr("Another password")
            onClicked: { gp.drop(); gp.show() }
        }
        KeeChip {
            id: eyeKey
            mm: gp.mm
            anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
            width: peekZone.wide ? 11 * gp.mm : parent.width
            iconFile: peek.shown ? "KeeEyeOff.svg" : "KeeEye.svg"
            name: peek.shown ? qsTr("Hide the password") : qsTr("Show the password")
            active: !gp.busy
            onClicked: { if (peek.shown) peek.clear(); else gp.show() }
        }
    }
    // The question for a visible field, as in the main view.
    Rectangle {
        visible: gp.confirming
        width: gp.width; height: gp.rowH
        color: Theme.rgba(Theme.highlightDimmerColor, 1)
        MouseArea { anchors.fill: parent }          // nothing under the question is touched
        KeeAskBar {
            anchors { fill: parent; margins: 0.8 * gp.mm }
            mm: gp.mm
            question: qsTr("Field is visible. Type anyway?")
            yesText: qsTr("Type"); yesName: qsTr("Type anyway")
            onAccepted: gp.typeConfirmed()
            onRefused: gp.typeRefused()
        }
    }
}
