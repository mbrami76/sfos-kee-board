// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboardapp 1.0
import ".."
import "../components"

// The common fields of one entry: title, user name, password, one-time secret, URL, notes, group and icon.
// Tags and custom fields are not here: they stay as the file has them. Each changed part is one request to the
// daemon, one after the other; a conflict stops the queue and asks (keep mine, keep theirs, cancel). A group or an
// icon is saved as soon as it is picked.
Page {
    id: page
    allowedOrientations: Orientation.All
    property string entryId: ""
    property var e: entries.entry
    property bool loaded: false
    property bool saving: false
    property string message: ""
    property var queue: []
    property int current: -1
    // True when something typed differs from what the entry had: the app asks before it throws that away.
    readonly property bool dirty: loaded && (title.text !== orig.title || user.text !== orig.username || url.text !== orig.url
                                           || notes.text !== orig.notes || password.input.length > 0 || totp.input.length > 0)
    property var orig: ({ title: "", username: "", url: "", notes: "" })

    function fill() {
        orig = { title: e.title, username: e.username, url: e.url, notes: e.notes }
        title.text = e.title; user.text = e.username; url.text = e.url; notes.text = e.notes
        loaded = true
    }
    Component.onCompleted: { entries.shownId = entryId; entries.loadEntry(entryId); entries.loadGroups() }
    Component.onDestruction: { password.clearAll(); totp.clearAll() }
    // Back from the proof page with nothing read yet: read now.
    onStatusChanged: if (status === PageStatus.Active && !loaded) { entries.loadEntry(entryId); entries.loadGroups() }
    Connections {
        target: entries
        onEntryLoaded: if (id === page.entryId && code === 0 && !page.loaded) page.fill()
        onVaultLocked: pageStack.pop(null)
        onChangeDone: if (page.saving && id === page.entryId) page.stepDone(part, code, outcome, oldText, newText, oldLen, newLen)
        onActDone: {
            if (id !== page.entryId) return
            if (page.saving && op !== EntriesLink.OpKeepMine && op !== EntriesLink.OpKeepTheirs) page.actStepDone(op, code, outcome)
            else if (page.saving) page.resolved(op, code, outcome)
            else { page.message = code === 0 ? Messages.outcome(outcome) : Messages.result(code); entries.loadEntry(entryId) }
        }
        onGenerated: page.message = code === 0 ? qsTr("A new password is in the field. Save to keep it.") : Messages.result(code)
    }
    Connections {
        target: Qt.application
        onStateChanged: if (Qt.application.state !== Qt.ApplicationActive) { password.hide(); totp.hide() }
    }

    // ---- saving ------------------------------------------------------------------------------------------
    function changed(a, b) { return a !== b }
    function buildQueue() {
        var q = []
        if (title.text !== orig.title) q.push({ part: EntriesLink.PartTitle, text: title.text })
        if (user.text !== orig.username) q.push({ part: EntriesLink.PartUsername, text: user.text })
        if (url.text !== orig.url) q.push({ part: EntriesLink.PartUrl, text: url.text })
        if (notes.text !== orig.notes) q.push({ part: EntriesLink.PartNotes, text: notes.text })
        if (password.input.length > 0) q.push({ part: EntriesLink.PartPassword, secret: password.input })
        if (totp.input.length > 0) q.push({ part: EntriesLink.PartTotp, secret: totp.input })
        return q
    }
    function save() {
        message = ""
        queue = buildQueue()
        if (queue.length === 0) { message = qsTr("Nothing changed"); return }
        saving = true
        current = -1
        next()
    }
    function next() {
        current++
        if (current >= queue.length) { finish(); return }
        var q = queue[current]
        if (q.secret) entries.setSecret(entryId, q.part, q.secret)
        else entries.setText(entryId, q.part, q.text)
    }
    function finish() {
        saving = false
        queue = []
        orig = { title: title.text, username: user.text, url: url.text, notes: notes.text }
        password.clearAll(); totp.clearAll()
        message = qsTr("Saved")
        entries.loadEntry(entryId)
    }
    // The answer of one part.
    function stepDone(part, code, outcome, oldText, newText, oldLen, newLen) {
        if (code !== 0) { saving = false; message = Messages.result(code); return }
        if (outcome === EntriesLink.Conflict) { askConflict(part, oldText, newText, oldLen, newLen); return }
        if (outcome === EntriesLink.Gone) { saving = false; message = Messages.outcome(outcome); return }
        if (outcome !== EntriesLink.Stored && outcome !== EntriesLink.Same) {
            saving = false
            message = Messages.outcome(outcome)
            return
        }
        next()
    }
    function actStepDone(op, code, outcome) { message = code === 0 ? Messages.outcome(outcome) : Messages.result(code); entries.loadEntry(entryId) }
    function askConflict(part, oldText, newText, oldLen, newLen) {
        var secret = part === EntriesLink.PartPassword || part === EntriesLink.PartTotp
        var d = pageStack.push("ConflictDialog.qml", { part: part, theirs: oldText, mine: newText, theirsLength: oldLen, mineLength: newLen, secret: secret })
        d.chosen.connect(function (choice) {
            if (choice === "mine") entries.act(EntriesLink.OpKeepMine, entryId, "", part)
            else if (choice === "theirs") entries.act(EntriesLink.OpKeepTheirs, entryId, "", part)
            else { saving = false; message = qsTr("Cancelled. Your value is kept until the vault locks.") }
        })
    }
    function resolved(op, code, outcome) {
        if (code !== 0) { saving = false; message = Messages.result(code); return }
        if (outcome === EntriesLink.Conflict || outcome === EntriesLink.Gone) { saving = false; message = Messages.outcome(outcome); return }
        next()
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: col.height + Theme.paddingLarge
        PullDownMenu {
            MenuItem { text: qsTr("Discard changes"); visible: page.dirty
                onClicked: { password.clearAll(); totp.clearAll(); page.fill(); page.message = qsTr("Changes discarded") } }
        }
        Column {
            id: col
            width: page.width
            PageHeader { title: qsTr("Edit") }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                visible: page.message.length > 0
                wrapMode: Text.WordWrap; color: Theme.highlightColor
                text: page.message
            }
            TextField { id: title; width: parent.width; label: qsTr("Title"); placeholderText: label
                inputMethodHints: Qt.ImhNoPredictiveText; EnterKey.iconSource: "image://theme/icon-m-enter-next"; EnterKey.onClicked: user.focus = true }
            TextField { id: user; width: parent.width; label: qsTr("User name"); placeholderText: label
                inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText; EnterKey.iconSource: "image://theme/icon-m-enter-next"; EnterKey.onClicked: url.focus = true }
            TextField { id: url; width: parent.width; label: qsTr("URL"); placeholderText: label
                inputMethodHints: Qt.ImhUrlCharactersOnly | Qt.ImhNoPredictiveText; EnterKey.iconSource: "image://theme/icon-m-enter-next"; EnterKey.onClicked: notes.focus = true }
            TextArea { id: notes; width: parent.width; label: qsTr("Notes"); placeholderText: label
                enabled: page.e.notesCut !== true
                inputMethodHints: Qt.ImhNoPredictiveText }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                visible: page.e.notesCut === true
                wrapMode: Text.WordWrap; color: Theme.secondaryColor; font.pixelSize: Theme.fontSizeExtraSmall
                text: qsTr("The notes are too long to edit here. They are kept as they are.")
            }
            SectionHeader { text: qsTr("Password") }
            PasswordEntry {
                id: password
                label: qsTr("New password (empty keeps the old one)")
            }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                text: qsTr("Generate a password")
                onClicked: entries.generate(password.input, appSettings.keegenLength, appSettings.keegenFlags)
            }
            SectionHeader { text: qsTr("One-time secret") }
            PasswordEntry {
                id: totp
                label: qsTr("Base32 secret or otpauth link")
            }
            SectionHeader { text: qsTr("Place") }
            ValueButton {
                width: parent.width
                height: Math.max(implicitHeight, Metrics.touch)
                visible: page.e.canMove === true
                label: qsTr("Group")
                value: page.e.group !== undefined ? page.e.group : ""
                onClicked: {
                    var d = pageStack.push("GroupPickerPage.qml", { current: page.e.group })
                    d.picked.connect(function (path) { entries.act(EntriesLink.OpMove, page.entryId, path) })
                }
            }
            ValueButton {
                width: parent.width
                height: Math.max(implicitHeight, Metrics.touch)
                visible: page.e.canIcon === true
                label: qsTr("Icon")
                value: page.e.icon !== undefined ? page.e.icon : ""
                onClicked: {
                    var d = pageStack.push("IconPickerPage.qml", {})
                    d.picked.connect(function (ref) { entries.act(EntriesLink.OpIcon, page.entryId, ref) })
                }
            }
            Label {
                x: Theme.horizontalPageMargin; width: parent.width - 2 * x
                wrapMode: Text.WordWrap; color: Theme.secondaryColor; font.pixelSize: Theme.fontSizeExtraSmall
                text: qsTr("Tags and custom fields are not editable here.")
            }
            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                height: Math.max(implicitHeight, Metrics.touch)
                enabled: page.loaded && !page.saving
                text: page.saving ? qsTr("Saving") : qsTr("Save")
                onClicked: page.save()
            }
        }
        VerticalScrollDecorator { }
    }
    // Leaving with typed changes asks first: the back gesture is off while something typed is unsaved; the menu
    // offers Discard.
    backNavigation: !page.dirty
}
