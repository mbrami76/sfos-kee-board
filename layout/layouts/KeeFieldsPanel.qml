// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The other properties of the selected entry (R-SEL-12, R-SEL-13): the URL, the notes and the named fields, each
// with a key that types it after a hold. They are read only here: the Edit in app key changes them. A plain value
// is shown; a protected one is masked and shown by its eye key, for ten seconds, drawn by the plugin
// (SecretLabel), so this file never holds it. One column in portrait, two in landscape. Sizes in millimetres.
import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboard 1.0

Item {
    id: fp

    property real mm: 10
    property var client: null
    property var holder: null
    property bool landscape: false
    property string entryId: ""
    property string title: ""
    property string notice: ""
    property var rows: []
    property bool pending: false
    property bool failed: false

    signal typeRequested(string name, bool secret)
    signal secretShown()
    signal closeRequested()

    function open(id) { entryId = id; rows = []; notice = ""; list.contentY = 0; ask() }
    function ask() { failed = false; pending = true; if (client) client.loadFields(entryId) }
    function reset() { entryId = ""; rows = []; notice = ""; pending = false; failed = false }
    function label(name) { return name === "URL" ? qsTr("Address") : name === "Notes" ? qsTr("Notes") : name }

    Connections {
        target: fp.client
        onFieldsReady: {
            if (id !== fp.entryId) return
            fp.pending = false
            fp.failed = status !== 0
            fp.rows = status === 0 ? fields : []
        }
    }

    Item {
        id: head
        width: fp.width; height: 10 * fp.mm
        Label {
            anchors { left: parent.left; right: editBtn.left; verticalCenter: parent.verticalCenter; margins: 1.5 * fp.mm }
            text: fp.notice !== "" ? fp.notice : fp.title
            color: fp.notice !== "" ? Theme.highlightColor : Theme.primaryColor
            font.pixelSize: 3.6 * fp.mm
            truncationMode: TruncationMode.Fade
        }
        KeeChip {
            id: editBtn
            mm: fp.mm
            anchors { right: closeBtn.left; top: parent.top; bottom: parent.bottom }
            // In portrait the words of some languages leave no room for the title: the pencil alone.
            width: (fp.landscape ? 40 : 12) * fp.mm
            icon: "icon-m-edit"; text: fp.landscape ? qsTr("Edit in app") : ""
            wraps: true
            name: qsTr("Edit in app. Opens the app on this entry")
            onClicked: if (fp.client) fp.client.openApp()
        }
        KeeChip {
            id: closeBtn
            mm: fp.mm
            anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
            width: 10 * fp.mm
            icon: "icon-m-clear"; name: qsTr("Close the fields")
            onClicked: fp.closeRequested()
        }
    }
    Label {
        visible: fp.rows.length === 0
        anchors.centerIn: parent
        width: parent.width - 6 * fp.mm
        horizontalAlignment: Text.AlignHCenter; wrapMode: Text.WordWrap
        text: fp.pending ? "" : fp.failed ? qsTr("The fields could not be read") : qsTr("No other fields")
        color: Theme.secondaryColor
        font.pixelSize: 3.6 * fp.mm
    }
    Flickable {
        id: list
        anchors { top: head.bottom; left: parent.left; right: parent.right; bottom: parent.bottom }
        clip: true
        contentWidth: width; contentHeight: grid.height
        boundsBehavior: Flickable.StopAtBounds
        Flow {
            id: grid
            width: list.width
            Repeater {
                model: fp.rows
                delegate: Item {
                    id: row
                    readonly property var field: modelData
                    property bool open: false          // a long plain value, shown in full, across both columns
                    width: fp.landscape && !open ? Math.floor(grid.width / 2) : grid.width
                    height: open ? Math.max(12 * fp.mm, valueText.paintedHeight + 6 * fp.mm) : 12 * fp.mm
                    Rectangle {
                        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
                        height: 1; color: Theme.rgba(Theme.primaryColor, 0.3)
                    }
                    Item {
                        id: valueBox
                        anchors { left: parent.left; right: eyeKey.left; top: parent.top; bottom: parent.bottom; leftMargin: 1.5 * fp.mm; rightMargin: 1 * fp.mm }
                        Accessible.role: Accessible.StaticText
                        Accessible.name: row.field.secret ? qsTr("%1, hidden").arg(fp.label(row.field.name))
                                                          : fp.label(row.field.name) + ": " + row.field.value
                        Label {
                            id: nameText
                            y: 0.8 * fp.mm; width: parent.width
                            text: fp.label(row.field.name)
                            color: Theme.secondaryHighlightColor
                            font.pixelSize: 2.6 * fp.mm
                            truncationMode: TruncationMode.Fade
                        }
                        Label {
                            id: valueText
                            anchors { top: nameText.bottom; left: parent.left; right: parent.right }
                            visible: !secret.shown
                            text: row.field.secret ? "\u2022\u2022\u2022\u2022\u2022\u2022"
                                                   : (row.open ? row.field.value : row.field.value.replace(/\s+/g, " "))
                            textFormat: Text.PlainText
                            color: row.field.secret ? Theme.secondaryColor : Theme.primaryColor
                            font.pixelSize: 3.4 * fp.mm
                            wrapMode: row.open ? Text.WrapAtWordBoundaryOrAnywhere : Text.NoWrap
                            maximumLineCount: row.open ? 12 : 1
                            elide: Text.ElideRight
                        }
                        SecretLabel {
                            id: secret
                            anchors { top: nameText.bottom; left: parent.left; right: parent.right; bottom: parent.bottom; bottomMargin: 0.5 * fp.mm }
                            color: Theme.primaryColor
                            maximumPixelSize: 3.6 * fp.mm
                            minimumPixelSize: 2.2 * fp.mm
                        }
                        MouseArea {
                            anchors.fill: parent
                            enabled: !row.field.secret
                            onClicked: row.open = !row.open
                        }
                    }
                    KeeChip {
                        id: eyeKey
                        visible: row.field.secret
                        mm: fp.mm
                        anchors { right: typeKey.left; top: parent.top }
                        width: visible ? 11 * fp.mm : 0; height: 12 * fp.mm
                        iconFile: secret.shown ? "KeeEyeOff.svg" : "KeeEye.svg"
                        name: secret.shown ? qsTr("Hide %1").arg(fp.label(row.field.name)) : qsTr("Show %1").arg(fp.label(row.field.name))
                        onClicked: {
                            if (secret.shown) { secret.clear(); return }
                            fp.secretShown()
                            if (fp.client) fp.client.revealField(fp.entryId, row.field.name, secret)
                        }
                    }
                    Item {
                        id: typeKey
                        readonly property string name: qsTr("Type %1").arg(fp.label(row.field.name))
                        anchors { right: parent.right; top: parent.top }
                        width: 12 * fp.mm; height: 12 * fp.mm
                        Accessible.role: Accessible.Button
                        Accessible.name: name
                        Rectangle {
                            anchors { fill: parent; margins: 0.4 * fp.mm }
                            radius: 0.8 * fp.mm
                            color: Theme.rgba(Theme.highlightBackgroundColor, 0.2)
                            HighlightImage {
                                anchors.centerIn: parent
                                width: 6 * fp.mm; height: width
                                sourceSize.width: width; sourceSize.height: width
                                source: Qt.resolvedUrl("KeeTap.svg")
                                color: Theme.primaryColor
                            }
                        }
                        KeeHoldArea {
                            anchors.fill: parent
                            mm: fp.mm; holder: fp.holder; keeps: true
                            onHeld: fp.typeRequested(row.field.name, row.field.secret)
                            onTapped: fp.notice = qsTr("Hold to type")
                        }
                    }
                }
            }
        }
        VerticalScrollDecorator {}
    }
}
