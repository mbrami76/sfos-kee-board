// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The request of the Kee-Board app for access (R-SEC-12): the code to compare with the app's, the seconds left,
// Deny and Allow; or the warning that two requests arrived at once and none was approved. It takes the place of
// whatever the keyboard shows and has its height, so the focused app is not resized (R-CTX-2). Only this view can
// allow: the app sends no answer. Allow works a moment after the view appears, so that a finger that was
// typing does not allow by habit. Sizes are in millimetres (R-LAY-6).
import QtQuick 2.0
import Sailfish.Silica 1.0

Item {
    id: ap

    property real mm: 10
    property string state_: "none"      // "request" or "two" while the view shows
    property string code: ""
    property int seconds: 0
    property int serial: 0
    property bool answering: false

    signal allowRequested()
    signal denyRequested()
    signal closeRequested()

    readonly property bool asking: state_ === "request"
    // A low panel (landscape) has two rows: the text above, the code and the keys below.
    readonly property bool low: height < 30 * mm
    readonly property int armMs: 700
    property bool armed: false
    function arm() { armed = false; if (visible) armTimer.restart() }
    onVisibleChanged: arm()
    onSerialChanged: arm()
    Timer { id: armTimer; interval: ap.armMs; onTriggered: ap.armed = true }

    Label {
        id: asks
        x: 1.5 * ap.mm
        width: ap.width - 2 * x - (ap.low ? left.width + ap.mm : 0)
        height: ap.low ? ap.height / 2 : 0.2 * ap.height
        visible: ap.asking
        horizontalAlignment: ap.low ? Text.AlignLeft : Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        text: qsTr("Kee-Board app asks for access")
        wrapMode: Text.WordWrap
        maximumLineCount: 2
        fontSizeMode: Text.Fit
        font.pixelSize: 3.6 * ap.mm
        minimumPixelSize: 2.4 * ap.mm
        color: Theme.primaryColor
    }
    Label {
        id: codeLabel
        visible: ap.asking
        x: ap.low ? 1.5 * ap.mm : 0
        y: asks.height
        width: ap.low ? 0.4 * ap.width - x : ap.width
        height: ap.low ? ap.height / 2 : 0.34 * ap.height
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        text: ap.code.substring(0, 3) + " " + ap.code.substring(3)
        fontSizeMode: Text.Fit
        font.pixelSize: ap.low ? 7.5 * ap.mm : 11 * ap.mm
        minimumPixelSize: 4 * ap.mm
        font.bold: true
        color: Theme.highlightColor
        Accessible.role: Accessible.StaticText
        Accessible.name: qsTr("Code %1").arg(ap.code)
    }
    Label {
        id: left
        visible: ap.asking
        x: ap.low ? ap.width - width - 1.5 * ap.mm : 0
        y: ap.low ? 0 : codeLabel.y + codeLabel.height
        width: ap.low ? 12 * ap.mm : ap.width
        height: ap.low ? ap.height / 2 : 0.14 * ap.height
        horizontalAlignment: ap.low ? Text.AlignRight : Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        text: qsTr("%1 s").arg(ap.seconds)
        font.pixelSize: 3 * ap.mm
        color: Theme.secondaryColor
        Accessible.role: Accessible.StaticText
        Accessible.name: qsTr("Seconds left: %1").arg(ap.seconds)
    }

    // The keys: the lower row of a low panel, else what is left below the seconds (at least 9 mm).
    readonly property real keysY: low ? height / 2 : 0.68 * height
    readonly property real keysX: low ? 0.4 * width : 0
    KeeChip {
        id: deny
        mm: ap.mm
        visible: ap.asking
        x: ap.keysX; y: ap.keysY
        width: (ap.width - ap.keysX) / 2; height: ap.height - ap.keysY
        text: qsTr("Deny"); name: qsTr("Deny access to the app")
        fontMm: 3.6
        active: !ap.answering
        onClicked: ap.denyRequested()
    }
    KeeChip {
        id: allow
        mm: ap.mm
        visible: ap.asking
        x: deny.x + deny.width; y: ap.keysY
        width: deny.width; height: deny.height
        text: qsTr("Allow"); name: qsTr("Allow access to the app")
        fontMm: 3.6
        emphasised: true
        active: ap.armed && !ap.answering
        onClicked: ap.allowRequested()
    }

    Label {
        visible: !ap.asking
        x: 1.5 * ap.mm
        width: ap.low ? ap.width - close.width - 3 * ap.mm : ap.width - 2 * x
        height: ap.low ? ap.height : ap.keysY
        horizontalAlignment: Text.AlignHCenter
        verticalAlignment: Text.AlignVCenter
        text: qsTr("Two requests arrived at once. None was approved. Check for apps that may be trying to gain access.")
        wrapMode: Text.WordWrap
        fontSizeMode: Text.Fit
        font.pixelSize: 3.8 * ap.mm
        minimumPixelSize: 2.4 * ap.mm
        color: Theme.highlightColor
    }
    KeeChip {
        id: close
        mm: ap.mm
        visible: !ap.asking
        x: ap.low ? ap.width - width : 0
        y: ap.low ? 0 : ap.keysY
        width: ap.low ? 0.3 * ap.width : ap.width
        height: ap.low ? ap.height : ap.height - ap.keysY
        text: qsTr("Close"); name: qsTr("Close the warning")
        fontMm: 3.6
        onClicked: ap.closeRequested()
    }
}
