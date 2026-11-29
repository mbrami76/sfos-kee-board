// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

import QtQuick 2.0
import Sailfish.Silica 1.0
import "pages"
import "cover"
import "."

ApplicationWindow {
    id: window
    initialPage: Component { VaultPage { } }
    cover: Component { CoverPage { } }
    allowedOrientations: Orientation.All
    _defaultPageOrientations: Orientation.All

    // Edit in app (R-NEW-12): the keyboard started this app, or brought it to the front, and the daemon says which
    // entry is current there. The app opens it, unless it shows that one already; an edit page with typed changes
    // asks before it is left. An entry that is a draft not saved yet is not in the file, so there is nothing to open.
    function openFromKeyboard(id) {
        if (id === "") return
        if (id === "draft:new") {
            entries.acknowledgeOpen()
            return
        }
        if (vault.state !== "unlocked") return
        if (id === entries.shownId) { entries.acknowledgeOpen(); return }
        var page = pageStack.currentPage
        if (page && page.dirty === true) {
            var d = pageStack.push("DiscardDialog.qml", {})
            d.accepted.connect(function () { showEntry(id) })
            d.rejected.connect(function () { entries.acknowledgeOpen() })
        } else {
            showEntry(id)
        }
    }
    // The entry and its edit page show values: the proof comes first when the daemon does not trust the app.
    function showEntry(id) {
        entries.acknowledgeOpen()
        Trust.run(vault, pageStack, function () { openEntryPages(id) })
    }
    function openEntryPages(id) {
        pageStack.pop(null, PageStackAction.Immediate)
        pageStack.push("pages/EntriesPage.qml", {}, PageStackAction.Immediate)
        pageStack.push("pages/EntryPage.qml", { entryId: id }, PageStackAction.Immediate)
        pageStack.push("pages/EditPage.qml", { entryId: id }, PageStackAction.Immediate)
    }
    // The app follows the keyboard's selection only while it is in front. Raising it from the background on every
    // selection stole the screen from the app the user was typing into; the Edit in app key starts or raises the app
    // itself, and the app reads the selection when it becomes active (EntriesLink::appActive).
    // A request was refused for want of trust (the connection was lost, for example): ask for the proof, on
    // top of the page that wanted the value.
    Connections {
        target: vault
        onProofNeeded: proofTimer.restart()
    }
    Timer {
        id: proofTimer
        interval: 100
        onTriggered: {
            if (pageStack.busy) { restart(); return }
            if (vault.state !== "unlocked" || vault.trusted) return
            if (pageStack.currentPage.objectName !== "proofPage") pageStack.push(Qt.resolvedUrl("pages/ProofPage.qml"))
        }
    }
    Connections {
        target: entries
        onOpenRequestChanged: if (window.applicationActive) window.openFromKeyboard(entries.openRequest)
    }
}
