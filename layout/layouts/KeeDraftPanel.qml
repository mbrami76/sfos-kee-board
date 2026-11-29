// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The edit view of a draft (R-NEW-6 to R-NEW-13): the title, user name, password and one-time secret of the draft
// with a field each, a paste key beside the last three while the clipboard holds text, the user name chips, and
// the Edit in app key.
// A field opens the compact keys (R-LAY-13), which exist only while a field is being edited. The password and
// the one-time secret are masked: their characters live in the plugin's SecretBuffer (wiped C++ memory),
// QML sees only their number, and they go to the daemon when the field is finished and nowhere else, never
// to the focused app. Leaving the field, closing the view, hiding the keyboard, a lock and a rotation drop and
// wipe what was typed. All sizes are in millimetres (R-LAY-6).
import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboard 1.0
import "KeeInput.js" as KeeInput

Item {
    id: dp

    property real mm: 10
    property string arrangement: "qwerty"
    property string accentLanguages: "de,fr,es,it"
    property bool landscape: false
    property string listSide: "right"
    property var client: null
    property alias keyboard: kk

    // What the daemon says about the current entry (booleans, a title and a user name; never a secret).
    property string entryId: ""
    property string title: ""
    property string userName: ""
    property bool hasUser: false
    property bool hasPass: false
    property bool hasTotp: false
    property bool isDraft: true
    // The short message of the last key, and the question about a value that differs (it is drawn here because
    // the header of the main view is not visible while this view is open).
    property string notice: ""
    property bool asking: false
    property string askText: ""
    signal answered(bool store)
    signal closeRequested()
    // The generator of the password (R-PWD-1) inside the draft view: the options are the layout's, the key generates
    // and stores in this draft; nothing is typed into the focused app.
    property bool generating: false
    property int genLength: 20
    property bool genLower: true
    property bool genUpper: true
    property bool genDigits: true
    property bool genSymbols: true
    property bool genNoLook: false
    property bool genBusy: false
    property var holder: null
    signal secretShown()
    function dropGenerated() { gen.drop() }
    signal genLengthRequested(int value)
    signal genToggled(string option)
    signal generateRequested()

    // "", "title", "user", "password" or "totp": the field that has the compact keys.
    property string editing: ""
    readonly property bool secretField: editing === "password" || editing === "totp"
    // The paste keys (R-NEW-1): there only while the clipboard is known to hold text.
    readonly property bool canPaste: client !== null && client.clipboardText === true
    function paste(part) { if (client) client.captureFromClipboard(entryId, part) }
    // The paste key of the field being edited: the clipboard takes the place of what was typed so far.
    function pasteEditing() {
        var field = editing
        stopEdit()
        if (field === "title") { if (client) client.pasteTitle(entryId) }
        else paste(field === "user" ? 1 : field === "password" ? 2 : 3)
    }
    property var choices: []             // the default user name and the most frequent ones
    readonly property real cellH: Math.min(10 * mm, height / (landscape ? 3 : 6))

    function startEdit(which) {
        kk.clear()
        editing = which
        if (which === "title") kk.setText(title)
        else if (which === "user") kk.setText(userName)
    }
    // Leaving a field drops what was typed; the secrets are overwritten in the plugin.
    function stopEdit() {
        shownTyped.clear()
        kk.clear()
        editing = ""
    }
    function reset() {
        stopEdit()
        generating = false
        choices = []
    }
    function done() {
        if (editing === "title") {
            var t = kk.text.trim()
            if (t !== "" && client) client.setTitle(entryId, t)
        } else if (editing === "user") {
            var u = kk.text.trim()
            if (u !== "" && client) client.captureText(entryId, 1, u)
        } else if (editing === "password") {
            if (client && kk.length > 0) client.captureFrom(entryId, 2, kk.buffer)
        } else if (editing === "totp") {
            if (client && kk.length > 0) client.captureFrom(entryId, 3, kk.buffer)
        }
        stopEdit()
    }
    // A rotation drops the field, as every other change of the surroundings does.
    onLandscapeChanged: { stopEdit(); generating = false }

    function loadChoices() { if (client) client.loadUsernameChoices() }
    Connections {
        target: dp.client
        onChoicesReady: {
            if (code !== 0) { dp.choices = []; return }
            var out = []
            if (defaultName !== "") out.push(defaultName)
            for (var i = 0; i < names.length; ++i) if (out.indexOf(names[i]) < 0) out.push(names[i])
            dp.choices = out
        }
    }

    // ---- the fields -------------------------------------------------------------------------------------------------
    Grid {
        id: fields
        visible: dp.editing === "" && !dp.generating
        columns: dp.landscape ? 2 : 1
        flow: Grid.TopToBottom
        rows: dp.landscape ? 3 : 6
        width: dp.width; height: dp.height

        // Title, or the notice of the last key; the close key at its end.
        Item {
            width: dp.landscape ? dp.width / 2 : dp.width; height: dp.cellH
            Rectangle {
                anchors { left: parent.left; right: pasteTitleBtn.left; verticalCenter: parent.verticalCenter; margins: 0.4 * dp.mm }
                height: parent.height - 0.8 * dp.mm
                radius: 0.8 * dp.mm
                color: Theme.rgba(Theme.highlightBackgroundColor, 0.3)
                Accessible.role: Accessible.Button
                Accessible.name: qsTr("Edit the title: %1").arg(dp.title)
                Image {
                    id: titleIcon
                    x: 1.5 * dp.mm; anchors.verticalCenter: parent.verticalCenter
                    width: 5 * dp.mm; height: width
                    source: "image://theme/icon-m-edit"
                }
                Label {
                    anchors { left: titleIcon.right; right: parent.right; verticalCenter: parent.verticalCenter; leftMargin: 1.5 * dp.mm; rightMargin: 1.5 * dp.mm }
                    text: dp.notice !== "" ? dp.notice : dp.title
                    color: dp.notice !== "" ? Theme.highlightColor : Theme.primaryColor
                    // A message must be readable whole: two smaller lines. The title stays on one.
                    font.pixelSize: (dp.notice !== "" ? 3 : 3.6) * dp.mm
                    wrapMode: dp.notice !== "" ? Text.WordWrap : Text.NoWrap
                    maximumLineCount: dp.notice !== "" ? 2 : 1
                    truncationMode: TruncationMode.Fade
                }
                MouseArea { anchors.fill: parent; onClicked: dp.startEdit("title") }
            }
            KeeChip {
                id: pasteTitleBtn
                mm: dp.mm
                visible: dp.canPaste
                anchors { right: closeBtn.left; top: parent.top; bottom: parent.bottom }
                width: visible ? 11 * dp.mm : 0
                iconFile: "KeePaste.svg"; name: qsTr("Paste the clipboard as the title")
                active: dp.entryId !== ""
                onClicked: if (dp.client) dp.client.pasteTitle(dp.entryId)
            }
            KeeChip {
                id: closeBtn
                mm: dp.mm
                anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
                width: 10 * dp.mm
                icon: "icon-m-clear"; name: qsTr("Close the draft view")
                onClicked: dp.closeRequested()
            }
        }
        // User name
        Item {
            width: dp.landscape ? dp.width / 2 : dp.width; height: dp.cellH
            KeeChip {
                anchors { left: parent.left; right: pasteUser.left; top: parent.top; bottom: parent.bottom }
                mm: dp.mm
                iconFile: "KeeUsername.svg"
                text: dp.hasUser ? dp.userName : qsTr("User name")
                name: dp.hasUser ? qsTr("User name: %1. Edit").arg(dp.userName) : qsTr("User name, not set. Edit")
                emphasised: !dp.hasUser
                onClicked: dp.startEdit("user")
            }
            KeeChip {
                id: pasteUser
                mm: dp.mm
                visible: dp.canPaste
                anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
                width: visible ? 11 * dp.mm : 0
                iconFile: "KeePaste.svg"; name: qsTr("Paste the clipboard as the user name")
                active: dp.entryId !== ""
                onClicked: dp.paste(1)
            }
        }
        // The chips: the default user name and the most frequent ones.
        Item {
            visible: !dp.hasUser && dp.choices.length > 0
            width: dp.landscape ? dp.width / 2 : dp.width; height: visible ? dp.cellH : 0
            Flickable {
                anchors.fill: parent
                contentWidth: chipRow.width; contentHeight: height
                clip: true
                flickableDirection: Flickable.HorizontalFlick
                Row {
                    id: chipRow
                    height: parent.height
                    Repeater {
                        model: dp.choices
                        delegate: KeeChip {
                            mm: dp.mm; height: chipRow.height
                            width: Math.min(dp.landscape ? dp.width / 2 : dp.width, Math.max(14 * dp.mm, implicitLabel.implicitWidth + 4 * dp.mm))
                            text: modelData
                            name: qsTr("Use the user name %1").arg(modelData)
                            Label { id: implicitLabel; visible: false; text: modelData; font.pixelSize: 3.2 * dp.mm }
                            onClicked: if (dp.client) dp.client.captureText(dp.entryId, 1, modelData)
                        }
                    }
                }
            }
        }
        // Password: type it, or open the generator
        Item {
            width: dp.landscape ? dp.width / 2 : dp.width; height: dp.cellH
            KeeChip {
                id: passChip
                anchors { left: parent.left; right: eyePass.left; top: parent.top; bottom: parent.bottom }
                mm: dp.mm
                iconFile: "KeeKeys.svg"
                text: dp.hasPass ? qsTr("Password stored") : qsTr("Password")
                wraps: true
                name: dp.hasPass ? qsTr("Password stored. Replace by typing") : qsTr("Password, not set. Type it")
                emphasised: !dp.hasPass
                onClicked: dp.startEdit("password")
            }
            // The stored password, shown on request (R-SEL-13).
            Rectangle {
                anchors { fill: passChip; margins: 0.4 * dp.mm }
                visible: shownPass.shown
                radius: 0.8 * dp.mm
                color: Theme.rgba(Theme.highlightDimmerColor, 1)
            }
            SecretLabel {
                id: shownPass
                anchors { fill: passChip; leftMargin: 1.5 * dp.mm; rightMargin: 1.5 * dp.mm; topMargin: 0.8 * dp.mm; bottomMargin: 0.8 * dp.mm }
                color: Theme.primaryColor
                maximumPixelSize: 3.8 * dp.mm
                minimumPixelSize: 2.2 * dp.mm
            }
            KeeChip {
                id: eyePass
                mm: dp.mm
                visible: dp.hasPass
                anchors { right: pastePass.left; top: parent.top; bottom: parent.bottom }
                width: visible ? 11 * dp.mm : 0
                iconFile: shownPass.shown ? "KeeEyeOff.svg" : "KeeEye.svg"
                name: shownPass.shown ? qsTr("Hide the password") : qsTr("Show the password")
                onClicked: {
                    if (shownPass.shown) { shownPass.clear(); return }
                    dp.secretShown()
                    if (dp.client) dp.client.revealPassword(dp.entryId, shownPass)
                }
            }
            KeeChip {
                id: pastePass
                mm: dp.mm
                visible: dp.canPaste
                anchors { right: genBtn.left; top: parent.top; bottom: parent.bottom }
                width: visible ? 11 * dp.mm : 0
                iconFile: "KeePaste.svg"; name: qsTr("Paste the clipboard as the password")
                active: dp.entryId !== ""
                onClicked: dp.paste(2)
            }
            KeeChip {
                id: genBtn
                mm: dp.mm
                anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
                width: 14 * dp.mm
                iconFile: "KeeShuffle.svg"
                name: qsTr("Generate a password for this entry")
                active: dp.entryId !== "" && dp.client !== null
                onClicked: dp.generating = true
            }
        }
        // One-time secret
        Item {
            width: dp.landscape ? dp.width / 2 : dp.width; height: dp.cellH
            KeeChip {
                anchors { left: parent.left; right: pasteTotp.left; top: parent.top; bottom: parent.bottom }
                mm: dp.mm
                iconFile: "KeeClock.svg"
                text: dp.hasTotp ? qsTr("One-time secret stored") : qsTr("One-time secret")
                wraps: true
                name: dp.hasTotp ? qsTr("One-time secret stored. Replace by typing") : qsTr("One-time secret, not set. Type it")
                onClicked: dp.startEdit("totp")
            }
            KeeChip {
                id: pasteTotp
                mm: dp.mm
                visible: dp.canPaste
                anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
                width: visible ? 11 * dp.mm : 0
                iconFile: "KeePaste.svg"; name: qsTr("Paste the clipboard as the one-time secret")
                active: dp.entryId !== ""
                onClicked: dp.paste(3)
            }
        }
        // Edit in app (R-NEW-12): starts the app, which opens the current entry by itself. What was typed is saved
        // already; the user comes back to the field by hand.
        Item {
            width: dp.landscape ? dp.width / 2 : dp.width; height: dp.cellH
            KeeChip {
                anchors.fill: parent; mm: dp.mm
                icon: "icon-m-edit"
                text: qsTr("Edit in app")
                name: dp.entryId !== "" ? qsTr("Edit in app. Opens the app on this entry") : qsTr("Edit in app, no entry yet")
                active: dp.entryId !== "" && dp.client !== null
                onClicked: if (dp.client) dp.client.openApp()
            }
        }
    }

    // ---- the generator ----------------------------------------------------------------------------------------------------
    KeeGenPanel {
        id: gen
        client: dp.client
        holder: dp.holder
        onSecretShown: dp.secretShown()
        visible: dp.generating
        width: dp.width; height: dp.height
        mm: dp.mm
        landscape: dp.landscape
        length: dp.genLength
        lower: dp.genLower; upper: dp.genUpper; digits: dp.genDigits; symbols: dp.genSymbols; noLookAlike: dp.genNoLook
        notice: dp.notice
        busy: dp.genBusy
        typeText: qsTr("Generate")
        typeName: qsTr("Generate a password and store it in this entry")
        hintText: qsTr("Stored in this entry, not typed")
        holdToType: false                    // it types nothing
        typeIcon: "KeeShuffle.svg"
        onLengthRequested: dp.genLengthRequested(value)
        onToggled: dp.genToggled(option)
        onTypeRequested: dp.generateRequested()
        onCloseRequested: dp.generating = false
    }

    // ---- the field being edited, and the compact keys (R-LAY-13) ---------------------------------------------------------
    readonly property real keysW: landscape ? Math.min(0.62 * width, Math.max(0.5 * width, 72 * mm)) : width
    // At most 8 mm a row (R-LAY-6), at the bottom of the view, with the field right above them in portrait.
    readonly property real keysH: KeeInput.keysHeight(landscape ? height : height - cellH, mm)
    readonly property real barX: landscape && listSide === "right" ? keysW : 0
    readonly property real barW: landscape ? width - keysW : width
    readonly property real keysX: landscape && listSide === "right" ? 0 : (landscape ? width - keysW : 0)
    Item {
        id: bar
        visible: dp.editing !== ""
        x: dp.barX; y: dp.landscape ? 0 : dp.height - dp.keysH - dp.cellH
        width: dp.barW; height: dp.cellH
        Rectangle {
            anchors { left: parent.left; right: eyeTyped.left; verticalCenter: parent.verticalCenter; margins: 0.4 * dp.mm }
            height: parent.height - 0.8 * dp.mm
            radius: 0.8 * dp.mm
            color: Theme.rgba(Theme.highlightBackgroundColor, 0.3)
            border.width: Math.max(1, 0.3 * dp.mm); border.color: Theme.highlightColor
            Accessible.role: Accessible.EditableText
            Accessible.name: dp.editing === "title" ? qsTr("Title") : dp.editing === "user" ? qsTr("User name") : dp.editing === "password" ? qsTr("Password") : qsTr("One-time secret")
            Label {
                visible: !shownTyped.shown
                anchors { fill: parent; leftMargin: 2 * dp.mm; rightMargin: 2 * dp.mm }
                verticalAlignment: Text.AlignVCenter
                // The secrets are shown as dots, one per character, never as text.
                text: dp.secretField ? (kk.length > 0 ? new Array(Math.min(kk.length, 40) + 1).join("\u2022") : qsTr("Type, then Done"))
                                     : (kk.text !== "" ? kk.text : qsTr("Type, then Done"))
                color: (dp.secretField ? kk.length > 0 : kk.text !== "") ? Theme.primaryColor : Theme.secondaryColor
                font.pixelSize: 3.6 * dp.mm
                truncationMode: TruncationMode.Fade
                elide: Text.ElideLeft
            }
            // What was typed into a masked field, on request: the plugin draws it from the buffer.
            SecretLabel {
                id: shownTyped
                anchors { fill: parent; leftMargin: 2 * dp.mm; rightMargin: 2 * dp.mm; topMargin: 0.8 * dp.mm; bottomMargin: 0.8 * dp.mm }
                color: Theme.primaryColor
                maximumPixelSize: 3.8 * dp.mm
                minimumPixelSize: 2.2 * dp.mm
            }
        }
        KeeChip {
            id: eyeTyped
            mm: dp.mm
            visible: dp.secretField
            anchors { right: pasteField.left; top: parent.top; bottom: parent.bottom }
            width: visible ? 11 * dp.mm : 0
            iconFile: shownTyped.shown ? "KeeEyeOff.svg" : "KeeEye.svg"
            name: shownTyped.shown ? qsTr("Hide what was typed") : qsTr("Show what was typed")
            active: kk.length > 0
            onClicked: {
                if (shownTyped.shown) { shownTyped.clear(); return }
                dp.secretShown()
                if (dp.client) dp.client.revealBuffer(kk.buffer, shownTyped)
            }
        }
        KeeChip {
            id: pasteField
            mm: dp.mm
            visible: dp.canPaste
            anchors { right: cancelBtn.left; top: parent.top; bottom: parent.bottom }
            width: visible ? 11 * dp.mm : 0
            iconFile: "KeePaste.svg"
            name: dp.editing === "title" ? qsTr("Paste the clipboard as the title") : dp.editing === "user" ? qsTr("Paste the clipboard as the user name")
                  : dp.editing === "password" ? qsTr("Paste the clipboard as the password") : qsTr("Paste the clipboard as the one-time secret")
            active: dp.entryId !== ""
            onClicked: dp.pasteEditing()
        }
        KeeChip {
            id: cancelBtn
            mm: dp.mm
            anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
            width: 10 * dp.mm
            icon: "icon-m-clear"; name: qsTr("Leave the field without saving")
            onClicked: dp.stopEdit()
        }
    }
    KeeCompactKeyboard {
        id: kk
        visible: dp.editing !== ""
        x: dp.keysX
        y: dp.height - dp.keysH
        width: dp.keysW; height: dp.keysH
        mm: dp.mm
        arrangement: dp.arrangement
        accentLanguages: dp.accentLanguages
        masked: dp.secretField
        enterSearches: false
        doneText: qsTr("Done")
        onEdited: if (shownTyped.shown && dp.client) dp.client.revealBuffer(kk.buffer, shownTyped)
        onSubmitted: dp.done()
    }

    // ---- the question about a value that differs, and the notice ----------------------------------------------------------
    // Drawn over the first cell so that the user sees it whatever the view is doing.
    Rectangle {
        visible: dp.asking
        z: 20
        x: dp.landscape && dp.editing !== "" ? dp.barX : 0; y: 0
        width: dp.landscape && dp.editing !== "" ? dp.barW : dp.width
        height: Math.max(dp.cellH, 12 * dp.mm)
        color: Theme.rgba(Theme.highlightDimmerColor, 0.97)
        border.width: Math.max(1, 0.3 * dp.mm); border.color: Theme.highlightColor
        MouseArea { anchors.fill: parent }          // nothing under the question is touched
        KeeAskBar {
            anchors { fill: parent; margins: 0.8 * dp.mm }
            mm: dp.mm
            question: dp.askText
            yesText: qsTr("Store"); yesName: qsTr("Store the new value")
            noName: qsTr("Keep the old value")
            onAccepted: dp.answered(true)
            onRefused: dp.answered(false)
        }
    }
    Component.onDestruction: kk.clear()
}
