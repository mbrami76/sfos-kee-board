// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import "../components"
import ".."

// Shown when a value is needed and the daemon does not trust this app yet (R-SEC-11, R-SEC-12): the master
// password, or the approval on the keyboard with a code to compare. After either one the page goes on to what
// was wanted (`next`); leaving it ends a pending request.
Page {
    id: page
    objectName: "proofPage"
    allowedOrientations: Orientation.All
    property var next: null
    property string message: ""
    property bool done: false
    property int request: 0             // the number of the request this page made, 0 for none
    readonly property bool waiting: vault.approvalState === "waiting"
    readonly property string code: vault.approvalCode

    function wipe() { entry.clearAll() }
    function submit() {
        if (entry.input.length === 0) { message = Messages.result(107); return }
        message = ""
        vault.proveWith(entry.input)
        entry.hide()
        Qt.inputMethod.hide()
    }
    function approve() {
        message = ""
        request = vault.askApproval()
    }
    // Goes on once the app is trusted and the page can be left.
    function proceed() {
        if (done || !vault.trusted || status !== PageStatus.Active || pageStack.busy) return
        done = true
        var action = next
        wipe()
        pageStack.pop(undefined, PageStackAction.Immediate)
        if (action) action()
    }

    function approvalText() {
        switch (vault.approvalState) {
        case "denied": return qsTr("The request was denied on the keyboard.")
        case "expired": return qsTr("The request expired without an answer.")
        case "two": return qsTr("Two requests arrived at once. None was approved. Check for apps that may be trying to gain access.")
        case "paused": return qsTr("No new request is taken for 10 seconds after two arrived at once. Check for apps that may be trying to gain access.")
        case "failed": return Messages.result(vault.approvalError)
        default: return ""
        }
    }

    // The keyboard does not open by itself: both ways stay in sight, in landscape too. A tap on the field
    // opens it, to type the password or to answer a request.
    Component.onCompleted: { entry.input.focus = false; vault.cancelApproval() }
    onStatusChanged: if (status === PageStatus.Deactivating) wipe()
    // Leaving the page ends the request it made; after a success there is none. A page that is destroyed late
    // must not end the request of a newer one.
    Component.onDestruction: { wipe(); if (request > 0) vault.cancelApproval(request) }

    // The answer can come while a transition runs: look again until the page is left.
    Timer {
        interval: 100; repeat: true; running: !page.done
        onTriggered: {
            if (vault.state !== "unlocked") {
                if (pageStack.currentPage === page && !pageStack.busy) { page.done = true; pageStack.pop() }
                return
            }
            page.proceed()
        }
    }
    Connections {
        target: vault
        onProofFinished: if (code !== 0) page.message = Messages.result(code)
    }
    // The password does not stay while the app is in the background. A request for approval goes on: the
    // keyboard that answers it may be opened in another app.
    Connections {
        target: Qt.application
        onStateChanged: if (Qt.application.state !== Qt.ApplicationActive) page.wipe()
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge
        Column {
            id: column
            width: page.width
            spacing: Theme.paddingMedium
            PageHeader { title: qsTr("Confirm access") }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                visible: !page.waiting
                wrapMode: Text.WordWrap
                color: Theme.secondaryHighlightColor
                text: qsTr("To show or change entries, type the master password or approve this app on the keyboard.")
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                visible: page.waiting && page.code.length > 0
                horizontalAlignment: Text.AlignHCenter
                // Large, in two groups of three, and never wider than the page.
                text: page.code.substring(0, 3) + " " + page.code.substring(3)
                font.pixelSize: Math.min(Theme.fontSizeHuge * 1.6, page.width / 6)
                fontSizeMode: Text.HorizontalFit
                color: Theme.highlightColor
                Accessible.role: Accessible.StaticText
                Accessible.name: qsTr("Code %1").arg(page.code)
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                visible: page.waiting && page.code.length > 0
                horizontalAlignment: Text.AlignHCenter
                color: Theme.secondaryColor
                text: qsTr("%n second(s) left", "", vault.approvalSeconds)
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                visible: page.waiting
                wrapMode: Text.WordWrap
                text: qsTr("Open the keyboard to answer, for example by tapping a text field. Allow only if the keyboard shows this code.")
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                visible: page.waiting && page.code.length > 0 && !vault.keyboardPresent
                wrapMode: Text.WordWrap
                color: Theme.secondaryHighlightColor
                text: qsTr("No keyboard is connected yet.")
            }
            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * x
                visible: text.length > 0
                wrapMode: Text.WordWrap
                color: Theme.errorColor
                text: page.message.length > 0 ? page.message : page.approvalText()
            }
            PasswordEntry {
                id: entry
                label: qsTr("Master password")
                onAccepted: page.submit()
            }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                text: qsTr("Confirm")
                enabled: !vault.proving
                onClicked: page.submit()
            }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                visible: !page.waiting
                text: qsTr("Approve with the keyboard")
                onClicked: page.approve()
            }
        }
        VerticalScrollDecorator { }
    }
}
