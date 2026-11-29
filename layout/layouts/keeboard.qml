// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Kee-Board layout for the Sailfish keyboard: shows the daemon's selection and types the user name,
// password or one-time code of the selected entry into the focused field.
//
// Rules this file follows (docs/daemon-api.md, requirements R-LAY, R-CTX, R-TYP):
//  - It never holds a secret. The value goes from the daemon to the input method inside the plugin;
//    this file only sees a status.
//  - Every key goes through the inline input handler below, which consumes it.
//  - Nothing here is named "type" and no signal handler starts with an upper-case letter (the layout
//    would fail to load).
//  - Sizes come from the screen in millimetres, never from pixel counts.
import QtQuick 2.0
import QtQuick.Window 2.2 as Win
import Sailfish.Silica 1.0
import Nemo.DBus 2.0
import Nemo.Configuration 1.0
import com.meego.maliitquick 1.0
import com.jolla.keyboard 1.0
import it.michelebrami.keeboard 1.0
import ".."
import "KeeSettings.js" as KeeSettings
import "KeeInput.js" as KeeInput

KeyboardLayout {
    id: kb

    allowSwipeGesture: false
    handler: kbHandler

    // ---- geometry: millimetres ------------------------------------------------------------------------
    readonly property real mm: Win.Screen.pixelDensity > 0 ? Win.Screen.pixelDensity : 10
    readonly property bool landscape: !portraitMode
    // Portrait: header, the row of the Type keys, the row of the compact-keys key and Del, one row of controls.
    // Landscape (short screen): the header shares a row with the controls, and those five keys are one row. The height of each does not change
    // with the field, the vault state or the selection (R-CTX-2).
    readonly property real headerH: (landscape ? 9.5 : 10) * mm
    readonly property real keyRowH: (landscape ? 9.5 : 12) * mm
    readonly property real ctlRowH: (landscape ? 9.5 : 10) * mm
    readonly property real bodyH: landscape ? headerH + keyRowH : headerH + 2 * keyRowH + ctlRowH
    readonly property real gap: 0.6 * mm
    // The entry panel has one height while it is open: it does not change with the typing, the results or the
    // keys being shown (R-CTX-2). Landscape: four key rows of 10 mm where the screen allows it; the height changes on rotation only.
    // At most 60 percent of the short side of the screen, so a narrow display keeps room for the app.
    readonly property real shortSide: Math.min(Win.Screen.width, Win.Screen.height)
    readonly property real panelH: landscape ? Math.min(40 * mm, 0.6 * shortSide) : 76 * mm
    property bool panelOpen: false
    property bool draftOpen: false      // the draft view (R-NEW-6 to R-NEW-13)
    property bool genOpen: false        // the KeeGen panel (R-PWD-1)
    property bool fieldsOpen: false     // the other properties of the selected entry (R-SEL-12)
    readonly property bool mainView: !panelOpen && !draftOpen && !genOpen && !fieldsOpen && !approvalShown

    // ---- the state the daemon reports ---------------------------------------------------------------------
    // daemonState: "unknown" until the first answer, "unreachable", or the daemon's State property.
    property string daemonState: "unknown"
    property bool hasSelection: false
    property string selectionId: ""
    property string selectionTitle: ""
    property string selectionUser: ""
    property bool selectionTotp: false
    // The booleans of a draft (R-NEW-6, R-NEW-9): never a value or a length.
    property bool selectionDraft: false
    property bool selectionSaved: false
    property bool selectionHasUser: false
    property bool selectionHasPass: false
    property bool selectionPending: false
    // A value was refused because the same part changed on disk; the daemon holds it until lock (R-NEW-2).
    property bool selectionPendingConflict: false

    property int reloadCount: 0
    readonly property bool unlocked: daemonState === "unlocked"
    readonly property bool hiddenField: MInputMethodQuick.hiddenText

    // ---- what the header row shows besides the selection ------------------------------------------------------
    property string notice: ""          // result of the last typing, or a hint
    property bool confirming: false     // "Field is visible. Type anyway?"
    property int confirmOp: 0
    // A capture that differs from the stored value waits for Store or Cancel (R-NEW-2); nothing is stored before.
    property bool asking: false
    property string askText: ""
    property bool capturing: false      // a draft, a capture or a generation is on its way
    property string draftWanted: ""     // the new draft whose edit view opens when the daemon reports it (R-NEW-6)
    property bool genWanted: false      // generate, store and type once the draft exists
    property bool genMoved: false       // the context changed while that draft was on its way: store, type nothing
    property bool lastGenMoved: false
    property bool askForGenerate: false // the question is about a generated password, not a held value
    property bool lastGenStore: false
    property bool lastGenInDraft: false  // the last generation came from the draft view: stored, nothing typed
    property int lastGenLength: 0
    // The app in front (R-SEL-7 to R-SEL-10): only the name the daemon recognised it by, for the question below.
    // Nothing here decides what is typed or which entry is chosen.
    property bool appRecognised: false
    property string appDisplay: ""
    property bool appNever: false
    // "Remember for this app?" after an entry was chosen in the list (R-SEL-9).
    property bool remembering: false
    property string rememberId: ""
    property var declined: ({})         // entries answered No in this app during this unlock

    function note(text, ms) {
        notice = text
        noticeTimer.interval = ms > 0 ? ms : 3500
        noticeTimer.restart()
    }
    Timer { id: noticeTimer; onTriggered: kb.notice = "" }

    // ---- the daemon -------------------------------------------------------------------------------------------------
    // One client for everything the layout asks of the daemon, over its private socket: requests with
    // their own connection, and one connection for the daemon's events (a daemon that goes away is noticed
    // there, with no polling). The service manager is the only thing left on the session bus here.
    DaemonClient {
        id: daemon
        // The indicator and the paste keys look at the clipboard only while the keyboard is shown (R-LAY-16).
        clipboardWatch: MInputMethodQuick.active
        onStateReported: {
            if (newState === "unreachable") kb.unreachable()
            else kb.applyState(newState)
        }
        // The event carries only "an entry is selected" or "not"; the details come with a request.
        onSelectionEvent: kb.refreshSelection()
        onApprovalChanged: kb.approvalChanged()
        onApprovalAnswered: kb.approvalAnswered(code)
        onSelectionReady: {
            // Empty map: nothing selected.
            if (code === 0 && selection.id !== undefined && String(selection.id) !== "") {
                var another = kb.selectionId !== "" && String(selection.id) !== kb.selectionId
                if (another) { kb.confirming = false; kb.closeFields() }
                kb.selectionId = String(selection.id)
                kb.selectionTitle = String(selection.title)
                kb.selectionUser = String(selection.username)
                kb.selectionTotp = selection.hasTotp === true
                kb.selectionDraft = selection.draft === true
                kb.selectionSaved = selection.saved === true
                kb.selectionHasUser = selection.hasUsername === true
                kb.selectionHasPass = selection.hasPassword === true
                kb.selectionPending = selection.pending === true
                kb.selectionPendingConflict = selection.pendingConflict === true
                kb.hasSelection = true
                // The edit view is for drafts: it does not move on to an existing entry that was selected meanwhile.
                // (The id of a draft changes when it is first saved, and it is still a draft then.)
                if (another && !kb.selectionDraft && kb.draftOpen) kb.closeDraft()
            } else {
                kb.confirming = false
                kb.closeFields()
                kb.clearSelection()
            }
            if (kb.draftOpen && !kb.hasSelection) kb.closeDraft()
            if (kb.draftWanted !== "" && kb.selectionDraft && kb.selectionId === kb.draftWanted) {
                kb.draftWanted = ""
                kb.openDraft("title")
            }
            kb.maybeClearHost()
        }
        // The current entry or its flags changed: ask again (the event carries nothing else).
        onDraftEvent: kb.refreshSelection()
        // The file changed on disk and the daemon read it again: the selection and the open list are stale.
        onReloadedEvent: { kb.refreshSelection(); kb.reloadCount++; if (kb.fieldsOpen) fpanel.ask() }
        onDraftStarted: kb.draftStarted(code, id)
        onCaptured: kb.captureDone(part, status, outcome, flags, oldLen, newLen, oldText, newText, source, cleared)
        onGenerated: kb.generateDone(status, outcome, flags, oldLen, newLen, typed)
        onHeldDropped: { kb.asking = false; kb.capturing = false }
        onTitlePasted: kb.titlePasted(code, empty, cleared)
        onRevealed: if (status !== DaemonClient.Ok) { var t = kb.statusText(status); if (kb.fieldsOpen) fpanel.notice = t; else kb.note(t) }
        onAppContextReady: kb.appContext(code, recognised, display, never)
        onAppRemembered: kb.rememberDone(code)
        onNeverRemembered: kb.neverDone(code)
        onFailed: if (what === "selection" || what === "lock") kb.unreachable()
        onCommitted: {
            kb.trace("committed op " + kb.lastOp + " status " + status + " (" + daemon.statusName(status) + ") extra " + extra)
            kb.typing = false
            if (status === DaemonClient.Ok) {
                kb.note(kb.lastOp === DaemonClient.Totp && extra > 0
                        ? qsTr("Typed, code valid for %1 s").arg(extra) : qsTr("Typed"))
                var secret = kb.lastOp === DaemonClient.Field ? kb.fieldSecret : kb.lastOp !== DaemonClient.Username
                if (secret && kb.clearAfterSecret)
                    kb.clearKeyboardHost()
            } else {
                kb.note(kb.statusText(status))
                if (status === DaemonClient.Locked) kb.refreshState()
            }
        }
    }
    // The compositor knows which process owns the window in front; the keyboard only passes its number to the daemon,
    // which looks the process up itself (the only D-Bus call of the layout besides the service manager).
    DBusInterface {
        id: lipstick
        bus: DBus.SessionBus
        service: "org.nemomobile.lipstick"
        path: "/"
        iface: "org.nemomobile.compositor"
    }
    DBusInterface {
        id: systemd
        bus: DBus.SessionBus
        service: "org.freedesktop.systemd1"
        path: "/org/freedesktop/systemd1"
        iface: "org.freedesktop.systemd1.Manager"
    }

    function clearSelection() {
        hasSelection = false; selectionId = ""; selectionTitle = ""; selectionUser = ""; selectionTotp = false
        selectionDraft = false; selectionSaved = false; selectionHasUser = false; selectionHasPass = false; selectionPending = false; selectionPendingConflict = false
        asking = false
    }
    // Names and codes only, never a value: the journal is readable by tools.
    function trace(text) { console.log("KEEBOARD " + text) }
    function applyState(s) {
        trace("state " + s)
        daemonState = s
        confirming = false
        asking = false
        cancelHold()
        if (s !== "unlocked") draftWanted = ""
        if (s !== "unlocked") { if (panelOpen) closePanel(); if (draftOpen) closeDraft(); closeFields(); genOpen = false; forgetApp(false); declined = ({}) }
        if (s === "unlocked") { refreshSelection(); reportApp() }
        else { clearSelection(); restartHostIfSecretHeld() }    // R-LAY-7: nothing about an entry is kept while locked
    }
    function unreachable() {
        trace("state unreachable")
        daemonState = "unreachable"
        draftWanted = ""
        if (panelOpen) closePanel()
        if (draftOpen) closeDraft()
        closeFields()
        genOpen = false
        clearSelection()
        confirming = false
        forgetApp(false)
        declined = ({})
        cancelHold()
    }
    function refreshState() { daemon.refreshState() }
    function refreshSelection() { daemon.refreshSelection() }

    Connections {
        target: MInputMethodQuick
        onActiveChanged: {
            kb.trace("ctx active " + MInputMethodQuick.active)
            kb.contextChanged()
            kb.cancelHold()
            if (MInputMethodQuick.active) { daemon.start(); kb.refreshState(); kb.reportApp() }
            else { kb.draftWanted = ""; kb.forgetApp(true); kb.confirming = false; kb.asking = false; kb.notice = ""; if (kb.panelOpen) kb.closePanel(); if (kb.draftOpen) kb.closeDraft(); kb.closeFields(); kb.genOpen = false; kb.restartHostIfSecretHeld() }
        }
        // A change of the field that the system makes cancels a hold in progress (R-CTX-6) and the typing of a
        // value that was asked for before (R-TYP-5).
        onHiddenTextChanged: { kb.trace("ctx hiddenText " + MInputMethodQuick.hiddenText); kb.contextChanged(); kb.cancelHold(); kb.confirming = false; kb.cancelRemember() }
        onContentTypeChanged: { kb.trace("ctx contentType " + MInputMethodQuick.contentType); kb.cancelHold(); kb.confirming = false; kb.cancelRemember() }
        onFocusTargetChanged: { kb.trace("ctx focusTarget"); kb.contextChanged(); kb.draftWanted = ""; kb.cancelHold(); kb.confirming = false; kb.forgetApp(false); kb.reportApp(); if (kb.panelOpen) kb.closePanel(); if (kb.draftOpen) kb.closeDraft(); kb.closeFields(); gpanel.drop(); dpanel.dropGenerated() }
    }
    Component.onCompleted: { daemon.start(); refreshState() }

    // ---- the app in front and "Remember for this app?" (R-SEL-7 to R-SEL-10) --------------------------------------
    function reportApp() {
        if (!unlocked || !MInputMethodQuick.active) return
        lipstick.typedCall("privateTopmostWindowProcessId", [],
                           function (pid) { daemon.reportApp(Number(pid)) },
                           function () { daemon.reportApp(0) })
    }
    // Forgets the app here; with `tell` the daemon is told "no app" too (the keyboard hides).
    function forgetApp(tell) {
        appRecognised = false; appDisplay = ""; appNever = false
        cancelRemember()
        if (tell && daemonState === "unlocked") daemon.reportApp(0)
    }
    function appContext(code, recognised, display, never) {
        trace("app context code " + code + " recognised " + recognised)
        var was = appDisplay
        appRecognised = code === 0 && recognised === true
        appDisplay = appRecognised ? String(display) : ""
        appNever = appRecognised && never === true
        if (!appRecognised || appDisplay !== was) cancelRemember()
    }
    // A long app name is cut so that the whole question fits its two lines.
    function shortName(name) { return name.length > 16 ? name.substring(0, 15) + "\u2026" : name }
    function cancelRemember() { rememberTimer.stop(); remembering = false }
    function askRemember(id, forApp) {
        // Only for a native app that was recognised, that is not on the never list, and an entry that does not
        // remember it yet; once No was answered, not again for that entry in that app until the next unlock.
        if (!unlocked || !appRecognised || appNever || forApp || id === "") return
        if (declined[id + "\n" + appDisplay] === true) return
        rememberId = id
        confirming = false; asking = false; notice = ""
        remembering = true
        rememberTimer.restart()
    }
    function markDeclined(id) {
        var d = declined
        d[id + "\n" + appDisplay] = true
        declined = d
    }
    // 1 Yes, 2 No, 3 Never for this app. The timeout is a No that stores nothing.
    function answerRemember(answer) {
        rememberTimer.stop()
        var id = rememberId
        remembering = false
        if (!unlocked) return
        if (answer === 1) daemon.rememberApp(id)
        else if (answer === 3) daemon.neverRemember()
        else markDeclined(id)
    }
    Timer { id: rememberTimer; interval: 15000; onTriggered: { kb.markDeclined(kb.rememberId); kb.remembering = false } }
    // The codes of the daemon's results (not the secret statuses): 5 changed on disk, 6 busy, 8 locked, 10 not allowed.
    function resultText(code) {
        switch (code) {
        case 4: return qsTr("This database cannot hold app names")
        case 5: return qsTr("The file changed on disk, not saved")
        case 6: return qsTr("Busy, try again")
        case 8: return qsTr("Vault is locked")
        case 9: return qsTr("Entry or app not found")
        case 10: return qsTr("Not allowed")
        case 12: return qsTr("Could not save")
        default: return code >= 100 ? qsTr("Daemon not reachable") : qsTr("Not remembered")
        }
    }
    function rememberDone(code) {
        trace("remember done " + code)
        if (code === 0) note(qsTr("Remembered for %1").arg(appDisplay), 4000)
        else { note(resultText(code), 5000); if (code === 8) refreshState() }
    }
    function neverDone(code) {
        trace("never done " + code)
        if (code === 0) { appNever = true; note(qsTr("Will not ask again for %1").arg(appDisplay), 4000) }
        else note(resultText(code), 5000)
    }

    // ---- the context of a typing request (R-TYP-5) --------------------------------------------------------------------
    // Called for every change of the focus target, of the active state and of the hidden-text flag. A request that
    // runs is no longer typed (the plugin), and nothing that still waits here for its next step types later.
    function contextChanged() {
        daemon.cancelTyping()
        if (genWanted) genMoved = true
        if (asking && askForGenerate && !lastGenInDraft) { askTimer.stop(); asking = false; askForGenerate = false }
    }

    // ---- typing ------------------------------------------------------------------------------------------------------
    property bool typing: false
    property int lastOp: 0

    // Clearing the keyboard host after a secret (R-TYP-4): hide the keyboard, then have the user's service
    // manager restart the host. The restart is asked for from outside the host, a moment after the hide, so
    // the plugin is not killed in the middle of its own flow: the commit has returned and the notice is set.
    // The restarted host starts hidden, so nothing flickers back until the user taps a field again. The
    // service manager is on the user's session bus, which the layout already uses; the daemon's caller
    // policy is not involved.
    ConfigurationValue {
        id: clearCfg
        key: "/apps/it.michelebrami/sfos-keeboard/clear-keyboard-after-secret"
    }
    function clearKeyboardHost() {
        trace("clear host: hide")
        MInputMethodQuick.userHide()
        restartTimer.restart()
    }
    Timer {
        id: restartTimer
        interval: 300
        onTriggered: {
            kb.trace("clear host: restart")
            systemd.typedCall("RestartUnit", [{ "type": "s", "value": "maliit-server.service" }, { "type": "s", "value": "replace" }],
                              function () {}, function () {})
        }
    }

    // ---- settings of the compact keyboard and the panel (written by the app, read live) ------------------------
    // Raw values come from dconf; each is validated and falls back to its default (docs/settings.md). An unset
    // arrangement or accent list takes the suggestion from the system's enabled layouts, which is never stored.
    ConfigurationValue { id: arrangementCfg; key: "/apps/it.michelebrami/sfos-keeboard/keyboard-arrangement" }
    ConfigurationValue { id: accentCfg; key: "/apps/it.michelebrami/sfos-keeboard/accent-languages" }
    ConfigurationValue { id: sideCfg; key: "/apps/it.michelebrami/sfos-keeboard/list-side" }
    ConfigurationValue { id: splitCfg; key: "/apps/it.michelebrami/sfos-keeboard/list-split" }
    ConfigurationValue { id: layoutsCfg; key: "/sailfish/text_input/enabled_layouts" }
    // The last options of KeeGen are remembered (R-PWD-4); the layout is the only writer.
    ConfigurationValue { id: genLenCfg; key: "/apps/it.michelebrami/sfos-keeboard/keegen-length" }
    ConfigurationValue { id: genLowerCfg; key: "/apps/it.michelebrami/sfos-keeboard/keegen-lower" }
    ConfigurationValue { id: genUpperCfg; key: "/apps/it.michelebrami/sfos-keeboard/keegen-upper" }
    ConfigurationValue { id: genDigitsCfg; key: "/apps/it.michelebrami/sfos-keeboard/keegen-digits" }
    ConfigurationValue { id: genSymbolsCfg; key: "/apps/it.michelebrami/sfos-keeboard/keegen-symbols" }
    ConfigurationValue { id: genLookCfg; key: "/apps/it.michelebrami/sfos-keeboard/keegen-no-lookalike" }
    readonly property int genLength: KeeSettings.keegenLength(genLenCfg.value)
    readonly property bool genLower: KeeSettings.flag(genLowerCfg.value, true)
    readonly property bool genUpper: KeeSettings.flag(genUpperCfg.value, true)
    readonly property bool genDigits: KeeSettings.flag(genDigitsCfg.value, true)
    readonly property bool genSymbols: KeeSettings.flag(genSymbolsCfg.value, true)
    readonly property bool genNoLook: KeeSettings.flag(genLookCfg.value, false)
    readonly property int genFlags: KeeSettings.keegenFlags(genLower, genUpper, genDigits, genSymbols, genNoLook)
    readonly property var suggestion: KeeSettings.suggest(layoutsCfg.value, Qt.locale().name)
    readonly property string arrangement: KeeSettings.arrangement(arrangementCfg.value, suggestion.arrangement)
    readonly property string accentLanguages: KeeSettings.accents(accentCfg.value, suggestion.accents)
    readonly property string listSide: KeeSettings.side(sideCfg.value)
    readonly property real listSplit: KeeSettings.split(splitCfg.value)
    readonly property bool clearAfterSecret: KeeSettings.flag(clearCfg.value, true)

    function openPanel(forApp) {
        if (!unlocked) return
        cancelHold(); confirming = false; notice = ""
        panelOpen = true
        panel.open(forApp === true)
    }
    // The key that opens the compact keys for the app's field (R-LAY-15).
    function openAppKeys() {
        var answer = KeeInput.appKeysRequest(unlocked, MInputMethodQuick.active)
        trace("app keys " + answer)
        if (answer === "open") openPanel(true)
        else note(answer === "locked" ? statusText(DaemonClient.Locked) : qsTr("No text field to type into"))
    }
    function appKeysEvent(event) {
        if (panelOpen && panel.appKeys && !KeeInput.appKeysSurvive(event)) closePanel()
    }
    // Another layout was selected: this one is hidden.
    onVisibleChanged: if (!visible) { cancelHold(); appKeysEvent("layout"); closeFields(); gpanel.drop(); dpanel.dropGenerated() }
    // Closing forgets the search text, the rows and the icon paths.
    function closePanel() {
        panelOpen = false
        panel.reset()
    }
    // Rotation keeps the panel and the confirmation row; a hold in progress is cancelled (R-CTX-6).
    onLandscapeChanged: { trace("orientation " + (landscape ? "landscape" : "portrait")); cancelHold() }

    function statusText(s) {
        switch (s) {
        case DaemonClient.Locked: return qsTr("Vault is locked")
        case DaemonClient.NotSelected: return qsTr("Nothing selected")
        case DaemonClient.NoValue: return qsTr("No value stored")
        case DaemonClient.NotAuthorized: return qsTr("Not authorized")
        case DaemonClient.Busy:
        case DaemonClient.ClientBusy: return qsTr("Busy, try again")
        case DaemonClient.NotAllowed: return qsTr("Not allowed")
        case DaemonClient.NotTheDaemon: return qsTr("Daemon not trusted")
        case DaemonClient.FieldChanged: return qsTr("Field changed, nothing typed")
        case DaemonClient.NoDaemon:
        case DaemonClient.Refused:
        case DaemonClient.Timeout:
        case DaemonClient.ClosedEarly:
        case DaemonClient.BadReply: return qsTr("Daemon not reachable")
        default: return qsTr("Could not type")
        }
    }

    // A hold on a Type key has finished.
    // For a named field: its name, and whether it is protected.
    property string fieldName: ""
    property bool fieldSecret: false
    function typeValue(op, confirmed) {
        trace("type op " + op + " confirmed " + confirmed + " hidden " + hiddenField)
        if (!unlocked || !hasSelection) { note(statusText(unlocked ? DaemonClient.NotSelected : DaemonClient.Locked)); return }
        // A secret into a visible field asks first (R-CTX-5). The user name is shown in the header anyway.
        var secret = op === DaemonClient.Field ? fieldSecret : op !== DaemonClient.Username
        if (secret && !hiddenField && !confirmed) {
            confirmOp = op; confirming = true; notice = ""
            confirmTimer.restart()
            return
        }
        confirming = false
        lastOp = op
        typing = true
        if (!daemon.commitTo(MInputMethodQuick, op, selectionId, op === DaemonClient.Field ? fieldName : "")) typing = false
    }
    Timer { id: confirmTimer; interval: 6000; onTriggered: kb.confirming = false }

    // ---- the other properties of the selected entry (R-SEL-12, R-SEL-13) ------------------------------------------
    function openFields() {
        if (!unlocked || !hasSelection) return
        cancelHold(); confirming = false; asking = false; notice = ""
        fieldsOpen = true
        fpanel.open(selectionId)
    }
    function closeFields() {
        if (!fieldsOpen) return
        cancelHold()
        fieldsOpen = false
        fpanel.reset()
    }
    // The Type key of a field: the main view comes back and the value is typed as the other values are.
    function typeField(name, secret) {
        fieldName = name; fieldSecret = secret
        closeFields()
        typeValue(DaemonClient.Field, false)
    }

    function lockVault() {
        daemon.lockVault()
    }

    // ---- drafts and capture (R-NEW-1 to R-NEW-8) ----------------------------------------------------------------------
    // Values reach a draft from the edit view only: typed, a chip, the generator or a paste key, which reads the
    // clipboard in the plugin (C++), sends it to the daemon and clears it after a success. QML sees status codes
    // and, for a user name that differs, the two names; for a secret only lengths.
    function partName(part) {
        return part === DaemonClient.PartUsername ? qsTr("User name") : part === DaemonClient.PartPassword ? qsTr("Password") : qsTr("One-time secret")
    }
    function draftStarted(code, id) {
        var gen = genWanted
        var moved = genMoved
        genWanted = false
        genMoved = false
        if (code !== 0) { capturing = false; note(statusText(code)); return }
        // No selection read here when a value follows: the daemon allows few connections per client at once,
        // and the answer to the generation refreshes the selection.
        if (gen && moved) { storeUntyped(id); return }
        if (gen) { startGenerate(true, id, false); return }
        capturing = false
        draftWanted = id
        refreshSelection()
    }
    // "+": a tap starts a draft and opens its edit view with the title being edited. Nothing is written before the
    // first value (R-NEW-7), so no hold is asked for.
    function newDraftKey() {
        if (!unlocked) { note(statusText(DaemonClient.Locked)); return }
        cancelHold(); confirming = false; asking = false
        genWanted = false
        capturing = true
        daemon.newDraft("")
    }
    function captureStatusText(status) {
        if (status === DaemonClient.TooLarge) return qsTr("Clipboard text is too large")
        if (status === DaemonClient.NoClipboard) return qsTr("Clipboard not available")
        if (status === DaemonClient.NotSelected) return qsTr("No current entry")
        return statusText(status)
    }
    function captureDone(part, status, outcome, flags, oldLen, newLen, oldText, newText, source, cleared) {
        trace("captured part " + part + " status " + status + " outcome " + outcome + " source " + source + " cleared " + cleared)
        capturing = false
        asking = false
        if (status !== DaemonClient.Ok) {
            // No answer in time: the daemon may still store the value, so the plugin cleared the clipboard.
            var lost = source === DaemonClient.FromClipboard && cleared ? qsTr(", clipboard cleared") : ""
            note(captureStatusText(status) + lost, 5000)
            if (status === DaemonClient.Locked) refreshState()
            return
        }
        var what = partName(part)
        var fromClip = source === DaemonClient.FromClipboard
        var tail = !fromClip ? "" : cleared ? qsTr(", clipboard cleared") : qsTr(", clipboard NOT cleared")
        switch (outcome) {
        case DaemonClient.Stored:
            note(qsTr("%1 stored").arg(what) + tail, 4500)
            if (part !== DaemonClient.PartUsername) secretHandled()
            refreshSelection()
            break
        case DaemonClient.Same:
            note(qsTr("%1 is the same").arg(what) + tail, 4500)
            if (part !== DaemonClient.PartUsername) secretHandled()
            break
        case DaemonClient.Differs: {
            var t
            if (part === DaemonClient.PartUsername) t = qsTr("Replace \"%1\" with \"%2\"?").arg(oldText).arg(newText)
            else if (part === DaemonClient.PartPassword) t = qsTr("Replace the password (%1 characters) with %2 characters?").arg(oldLen).arg(newLen)
            else t = qsTr("Replace the secret (%1 bytes) with %2 bytes?").arg(oldLen).arg(newLen)
            if ((flags & 1) !== 0) t += " " + qsTr("No way back.")
            askText = t
            asking = true
            askTimer.restart()
            break
        }
        case DaemonClient.Empty:
            note(qsTr("Clipboard empty"), 4000)
            break
        case DaemonClient.OneTimeCode: note(qsTr("That is a one-time code, not a secret"), 5000); break
        case DaemonClient.BadTotp: note(qsTr("Not a valid secret or otpauth link"), 5000); break
        case DaemonClient.BadValue: note(qsTr("The text cannot be used"), 4500); break
        case DaemonClient.Conflict: note(qsTr("The file changed on disk, value kept until lock"), 6000); refreshSelection(); break
        case DaemonClient.SaveFailed: note(qsTr("Could not save, value kept until lock"), 6000); refreshSelection(); break
        default: note(qsTr("Not supported by this database"), 4500)
        }
    }
    function titlePasted(code, empty, cleared) {
        trace("title pasted " + code + " empty " + empty + " cleared " + cleared)
        if (empty) note(qsTr("Clipboard empty"), 4000)
        else if (code === 0) note(qsTr("Title stored") + (cleared ? qsTr(", clipboard cleared") : qsTr(", clipboard NOT cleared")), 4500)
        else if (code === DaemonClient.TooLarge) note(qsTr("Clipboard text is too large"), 5000)
        else if (code === DaemonClient.NoClipboard) note(qsTr("Clipboard not available"), 5000)
        else if (code >= 100) note(qsTr("The text cannot be used"), 4500)
        else note(resultText(code), 5000)
        refreshSelection()
    }
    function answerAsk(store) {
        askTimer.stop()
        asking = false
        if (askForGenerate) {
            askForGenerate = false
            if (store) { if (lastGenInDraft) generateInDraft(true); else startGenerate(true, selectionId, true) }
            return
        }
        if (!store) { daemon.discardHeld(); return }
        capturing = true
        if (!daemon.confirmHeld()) { capturing = false; note(qsTr("Nothing to store")) }
    }
    Timer { id: askTimer; interval: 30000; onTriggered: { kb.asking = false; kb.askForGenerate = false; daemon.discardHeld() } }

    // ---- KeeGen (R-PWD-1, R-PWD-4, R-NEW-11) ---------------------------------------------------------------------------------
    // The generated value never reaches QML or the screen: the plugin takes it from the daemon and commits it, and
    // the layout shows only the length and what happened to it.
    function openGen() {
        if (!unlocked) return
        cancelHold(); confirming = false; asking = false; notice = ""
        if (panelOpen) closePanel()
        if (draftOpen) closeDraft()
        genOpen = true
    }
    function closeGen() {
        gpanel.drop()
        confirming = false
        genOpen = false
        maybeClearHost()
    }
    function setGenLength(n) { genLenCfg.value = Math.max(8, Math.min(64, n)) }
    function toggleGen(option) {
        var l = genLower, u = genUpper, d = genDigits, y = genSymbols
        if (option === "lookalike") { genLookCfg.value = !genNoLook; return }
        if (option === "lower") l = !l
        else if (option === "upper") u = !u
        else if (option === "digits") d = !d
        else if (option === "symbols") y = !y
        if (!l && !u && !d && !y) { note(qsTr("At least one kind of character"), 3000); return }
        genLowerCfg.value = l; genUpperCfg.value = u; genDigitsCfg.value = d; genSymbolsCfg.value = y
    }
    // The Type key of the panel: generate and type, nothing is stored.
    function typeGenerated(confirmed) {
        if (!unlocked) { note(statusText(DaemonClient.Locked)); return }
        if (!hiddenField && !confirmed) {
            confirmOp = 100; confirming = true; notice = ""
            confirmTimer.restart()
            return
        }
        confirming = false
        // The password that was looked at is the one that is typed.
        if (daemon.hasCandidate) {
            lastGenStore = false; lastGenInDraft = false; lastGenLength = genLength
            capturing = true
            if (!daemon.typeCandidate(MInputMethodQuick)) capturing = false
            return
        }
        startGenerate(false, "", false)
    }
    // The hold on the Generate key: generate, store in the current draft (a draft is started if nothing is selected)
    // and type the stored value.
    function generateStore(confirmed, replace) {
        if (!unlocked) { note(statusText(DaemonClient.Locked)); return }
        cancelHold(); asking = false
        // Values of an existing entry are changed in the app only.
        if (hasSelection && !selectionDraft) { confirming = false; note(qsTr("Change an existing entry in the app"), 5000); return }
        if (!hiddenField && !confirmed) {
            confirmOp = 101; confirming = true; notice = ""
            confirmTimer.restart()
            return
        }
        confirming = false
        if (!hasSelection) {
            genWanted = true
            genMoved = false
            capturing = true
            daemon.newDraft("")
            return
        }
        startGenerate(true, selectionId, replace)
    }
    // The generator inside the draft view: generates and stores in the current entry, types nothing.
    function generateInDraft(replace) {
        if (!unlocked) { note(statusText(DaemonClient.Locked)); return }
        if (!hasSelection) { note(qsTr("No current entry")); return }
        cancelHold(); asking = false
        if (daemon.hasCandidate && !replace) {
            capturing = true
            // Stored first: closing the generator drops the password it holds.
            if (!daemon.storeCandidate(selectionId)) capturing = false
            dpanel.generating = false
            return
        }
        trace("generate in draft length " + genLength + " flags " + genFlags)
        capturing = true
        lastGenStore = true
        lastGenInDraft = true
        lastGenMoved = false
        lastGenLength = genLength
        if (!daemon.generateInDraft(selectionId, genLength, genFlags, replace)) capturing = false
    }
    // The context changed between the hold and the new draft: the password is generated and stored, as asked, and
    // typed nowhere (R-TYP-5).
    function storeUntyped(id) {
        capturing = true
        lastGenStore = true
        lastGenInDraft = true
        lastGenMoved = true
        lastGenLength = genLength
        if (!daemon.generateInDraft(id, genLength, genFlags, false)) capturing = false
    }
    function startGenerate(store, id, replace) {
        lastGenInDraft = false
        lastGenMoved = false
        trace("generate store " + store + " length " + genLength + " flags " + genFlags)
        capturing = true
        lastGenStore = store
        lastGenLength = genLength
        if (!daemon.generateTo(MInputMethodQuick, id, genLength, genFlags, store, replace)) capturing = false
    }
    function generateDone(status, outcome, flags, oldLen, newLen, typed) {
        trace("generated status " + status + " outcome " + outcome + " typed " + typed)
        capturing = false
        if (status !== DaemonClient.Ok) {
            note(captureStatusText(status), 5000)
            if (status === DaemonClient.Locked) refreshState()
            return
        }
        if (lastGenStore && outcome !== DaemonClient.Stored) {
            if (outcome === DaemonClient.Differs && typed === DaemonClient.FieldChanged) {
                // No question: its Yes would type into a field that was not asked for.
                note(qsTr("Field changed, nothing stored or typed"), 6000)
            } else if (outcome === DaemonClient.Differs) {
                var t = qsTr("Replace the password (%1 characters) with a new one of %2?").arg(oldLen).arg(newLen)
                if ((flags & 1) !== 0) t += " " + qsTr("No way back.")
                askText = t
                askForGenerate = true
                asking = true
                askTimer.restart()
            } else if (outcome === DaemonClient.Conflict) {
                note(qsTr("The file changed on disk, nothing stored"), 6000); refreshSelection()
            } else if (outcome === DaemonClient.SaveFailed) {
                note(qsTr("Could not save, nothing typed"), 6000); refreshSelection()
            } else {
                note(qsTr("Not stored"), 4000)
            }
            return
        }
        refreshSelection()
        if (typed === DaemonClient.FieldChanged || (typed === -2 && lastGenMoved)) {
            note(lastGenStore ? qsTr("Password stored, not typed: field changed") : statusText(DaemonClient.FieldChanged), 6000)
            dpanel.generating = false
        } else if (typed === -2) {
            note(qsTr("Password generated and stored, %1 characters").arg(lastGenLength), 5000)
            dpanel.generating = false
        } else if (typed === 0) {
            if (genOpen) closeGen()         // after typing, the main view, as after every value that is typed
            note(lastGenStore ? qsTr("Stored and typed, %1 characters").arg(lastGenLength) : qsTr("Typed, %1 characters").arg(lastGenLength), 5000)
            secretHandled()
        } else {
            note((lastGenStore ? qsTr("Stored, not typed: ") : qsTr("Not typed: ")) + statusText(typed < 0 ? DaemonClient.NoInput : typed), 6000)
        }
    }
    function confirmYes() {
        confirmTimer.stop()
        if (confirmOp === 100) typeGenerated(true)
        else if (confirmOp === 101) generateStore(true, false)
        else typeValue(confirmOp, true)
    }

    // ---- the edit view of a draft ---------------------------------------------------------------------------------------------------------
    function openDraft(field) {
        if (!unlocked || !selectionDraft) return
        cancelHold(); confirming = false; asking = false; notice = ""
        if (panelOpen) closePanel()
        genOpen = false
        draftOpen = true
        dpanel.loadChoices()
        if (field !== "") dpanel.startEdit(field)
    }
    // Closing forgets whatever was typed in a field; the secrets are overwritten in the plugin.
    function closeDraft() {
        if (asking) answerAsk(false)        // a question of the view is not answered from the main view
        draftOpen = false
        dpanel.reset()
        maybeClearHost()
    }

    // ---- clearing the keyboard host after a secret (R-TYP-4, T7 part A) -----------------------------------------------
    // The Type keys clear at once, as before. A secret that came in by a capture from the clipboard, by hand or
    // as a generated value that was typed is handled by one rule: the host is cleared as soon as the keyboard
    // is no longer needed for the draft (the entry is not a draft, or it has a user name and a password, and
    // no draft panel is open); until then the header says so; the clearing also happens when the keyboard
    // hides, at lock and when the panel closes. The daemon keeps the draft, so a restart loses nothing.
    property bool secretHeld: false
    function secretHandled() {
        if (!clearAfterSecret) return
        secretHeld = true
        refreshSelection()           // the flags in the answer decide; see maybeClearHost()
    }
    function flowDone() {
        if (draftOpen || genOpen || capturing || asking || (panelOpen && panel.appKeys)) return false
        return !selectionDraft || (selectionHasUser && selectionHasPass)
    }
    function maybeClearHost() {
        if (!secretHeld || !clearAfterSecret) return
        if (flowDone()) { secretHeld = false; clearKeyboardHost() }
    }
    // A secret that was only shown (a field, a generated password) is cleared from the host when the keyboard
    // hides or the vault locks, not while it is being used.
    property bool secretSeen: false
    function noteSecretSeen() { if (clearAfterSecret) secretSeen = true }
    function restartHostIfSecretHeld() {
        if (!secretHeld && !secretSeen) return
        secretHeld = false
        secretSeen = false
        trace("clear host: restart (left the flow)")
        restartTimer.restart()
    }

    // ---- an app asks for access (R-SEC-12) -------------------------------------------------------------------------
    // The daemon sends the request to the keyboard; the view stands until it is answered or over. Only a tap
    // here can allow it.
    readonly property bool approvalShown: daemon.approvalState === "request" || daemon.approvalState === "two"
    property bool approvalAnswering: false
    function approvalChanged() {
        var s = daemon.approvalState
        trace("approval " + s)
        approvalAnswering = false
        if (s === "request" || s === "two") { cancelHold(); confirming = false }
        else if (s === "approved") note(qsTr("Access allowed"), 4000)
        else if (s === "denied") note(qsTr("Access denied"), 4000)
        else if (s === "expired") note(qsTr("The request for access expired"), 4000)
    }
    function answerApproval(allow) {
        if (approvalAnswering) return
        approvalAnswering = true
        daemon.answerApproval(allow)
    }
    function approvalAnswered(code) {
        trace("approval answered " + code)
        if (code === 0) return
        approvalAnswering = false
        daemon.dismissApproval()
        note(resultText(code), 5000)
    }

    // ---- the hold (R-LAY-5) ------------------------------------------------------------------------------------------
    readonly property int holdMs: 1400
    property var holdKey: null          // the key that is being held, or null
    property real holdStart: 0
    property real holdFraction: 0
    function startHold(key) {
        trace("hold start")
        holdKey = key
        holdStart = Date.now()          // real time, not timer ticks
        holdFraction = 0
        holdTimer.start()
    }
    signal holdsCancelled()             // a repeating key stops too
    function cancelHold() {
        holdsCancelled()
        if (holdKey) trace("hold cancelled at " + Math.round(holdFraction * 100) + " percent")
        holdTimer.stop()
        holdKey = null
        holdFraction = 0
    }
    Timer {
        id: holdTimer
        interval: 40; repeat: true
        onTriggered: {
            kb.holdFraction = Math.min(1, (Date.now() - kb.holdStart) / kb.holdMs)
            if (kb.holdFraction >= 1) {
                var k = kb.holdKey
                kb.trace("hold done")
                holdTimer.stop()
                kb.holdKey = null
                kb.holdFraction = 0
                if (k) k.activate()
            }
        }
    }

    // ---- the input handler: every key is consumed here and never reaches the field by itself ----------------------
    // What the compact keys and Del put into the app's field goes through these three functions only, to the app and
    // never to the daemon (R-LAY-14, R-LAY-15). Nothing typed is logged.
    InputHandler {
        id: kbHandler
        visible: false
        function handleKeyClick() { return true }
        function appText(text) { MInputMethodQuick.sendCommit(text) }
        function appDelete() {
            // As the platform keyboard deletes: the field removes the selection or the character before the cursor,
            // and an empty field does nothing.
            if (KeeInput.deleteTarget(false, MInputMethodQuick.active) === "app")
                MInputMethodQuick.sendKey(Qt.Key_Backspace, 0, "\b", Maliit.KeyClick)
        }
        function appEnter() { MInputMethodQuick.activateActionKey() }
    }

    // ---- the keys -----------------------------------------------------------------------------------------------------
    // One key: an icon or a short word, an accessible name, a hint, a hold action, a tap action or a repeat.
    Component {
        id: keyComponent
        Item {
            id: key
            property string icon: ""
            property string iconFile: ""       // a file of the layout, painted in the theme colour, instead of a theme icon
            property string word: ""           // a few letters drawn instead of an icon
            property string name: ""           // accessible name and tooltip text
            property string hint: ""           // shown after a short tap
            property bool needsHold: true
            property bool repeats: false       // acts at the press and again while held (Del, R-LAY-14)
            property bool active: true         // false: disabled, shows its hint
            property bool emphasised: false
            property var action: null          // function called when the hold finishes (or on tap)
            property var tapAction: null       // optional: called on a short tap of a key that needs a hold
            readonly property bool holding: kb.holdKey === key
            function activate() { if (action) action() }

            Accessible.role: Accessible.Button
            Accessible.name: name
            Accessible.description: hint
            KeeRepeat { id: repeater; onFire: key.activate() }
            Connections { target: kb; onHoldsCancelled: repeater.release() }

            Rectangle {
                anchors { fill: parent; margins: kb.gap / 2 }
                radius: 0.8 * kb.mm
                color: Theme.rgba(Theme.highlightBackgroundColor, key.emphasised ? 0.45 : 0.2)
                border.width: key.emphasised ? Math.max(1, 0.3 * kb.mm) : 0
                border.color: Theme.highlightColor
                opacity: key.active ? 1 : 0.4
                Image {
                    visible: key.iconFile === "" && key.word === ""
                    anchors.centerIn: parent
                    width: Math.min(parent.height * 0.55, 6 * kb.mm); height: width
                    sourceSize.width: width; sourceSize.height: width
                    fillMode: Image.PreserveAspectFit
                    source: key.icon !== "" ? "image://theme/" + key.icon : ""
                    opacity: key.emphasised || key.holding ? 1 : 0.85
                }
                // The key icons are the layout's own drawings (Kee*.svg), one stroke colour that
                // takes the theme's primary colour like the theme icons beside it.
                HighlightImage {
                    visible: key.iconFile !== ""
                    anchors.centerIn: parent
                    width: Math.min(parent.height * 0.55, 6 * kb.mm); height: width
                    sourceSize.width: width; sourceSize.height: width
                    fillMode: Image.PreserveAspectFit
                    source: key.iconFile !== "" ? Qt.resolvedUrl(key.iconFile) : ""
                    color: Theme.primaryColor
                    opacity: key.emphasised || key.holding ? 1 : 0.85
                }
                Label {
                    visible: key.word !== ""
                    anchors.centerIn: parent
                    text: key.word
                    color: Theme.primaryColor
                    font.pixelSize: 4.4 * kb.mm
                    opacity: key.emphasised ? 1 : 0.85
                }
                // The bar fills the key during the hold. The thin outline in the background colour
                // keeps it apart from the icon.
                Rectangle {
                    visible: key.holding
                    anchors { left: parent.left; bottom: parent.bottom }
                    height: 1.8 * kb.mm
                    width: parent.width * kb.holdFraction
                    color: Theme.highlightColor
                    border.width: 1; border.color: Theme.rgba(Theme.highlightDimmerColor, 0.9)
                }
            }
            MouseArea {
                anchors.fill: parent
                // A hold stays with its key even when the finger drifts a little.
                preventStealing: true
                onPressed: {
                    kb.notice = key.name
                    noticeTimer.stop()
                    if (key.active && key.needsHold) kb.startHold(key)
                    if (key.active && key.repeats) repeater.press()
                }
                onReleased: {
                    if (key.repeats && key.active) { repeater.release(); kb.notice = ""; return }
                    var wasHolding = kb.holdKey === key
                    kb.cancelHold()
                    if (!key.active) kb.note(key.hint)
                    else if (key.needsHold) {                                          // early release: the tap action or the hint
                        if (wasHolding) { if (key.tapAction) { kb.notice = ""; key.tapAction() } else kb.note(key.hint) }
                    }
                    else { kb.notice = ""; key.activate() }
                }
                onCanceled: { repeater.release(); kb.cancelHold(); kb.notice = "" }
            }
        }
    }

    // ---- the body ---------------------------------------------------------------------------------------------------------
    Item {
        id: body
        width: kb.width
        height: kb.panelOpen || kb.draftOpen || kb.fieldsOpen ? kb.panelH : kb.bodyH

        KeeApprovalPanel {
            id: approval
            visible: kb.approvalShown
            width: body.width; height: body.height
            mm: kb.mm
            state_: daemon.approvalState
            code: daemon.approvalCode
            seconds: daemon.approvalSeconds
            serial: daemon.approvalSerial
            answering: kb.approvalAnswering
            onAllowRequested: kb.answerApproval(true)
            onDenyRequested: kb.answerApproval(false)
            onCloseRequested: daemon.dismissApproval()
        }

        KeeEntryPanel {
            id: panel
            visible: kb.panelOpen && !kb.approvalShown
            width: body.width; height: kb.panelH
            mm: kb.mm
            arrangement: kb.arrangement
            accentLanguages: kb.accentLanguages
            storedSplit: kb.listSplit
            reloadCount: kb.reloadCount
            landscape: kb.landscape
            listSide: kb.listSide
            onSplitChanged: splitCfg.value = value
            onCloseRequested: kb.closePanel()
            onPicked: { kb.closePanel(); kb.refreshSelection(); kb.askRemember(id, forThisApp) }
            onAppText: kbHandler.appText(text)
            onAppDelete: kbHandler.appDelete()
            onAppEnter: kbHandler.appEnter()
            client: daemon
        }

        KeeDraftPanel {
            id: dpanel
            visible: kb.draftOpen && !kb.approvalShown
            width: body.width; height: kb.panelH
            mm: kb.mm
            arrangement: kb.arrangement
            accentLanguages: kb.accentLanguages
            landscape: kb.landscape
            listSide: kb.listSide
            client: daemon
            holder: kb
            onSecretShown: kb.noteSecretSeen()
            entryId: kb.selectionId
            title: kb.selectionTitle
            userName: kb.selectionUser
            hasUser: kb.selectionHasUser
            hasPass: kb.selectionHasPass
            hasTotp: kb.selectionTotp
            isDraft: kb.selectionDraft
            notice: kb.notice
            asking: kb.asking
            askText: kb.askText
            onAnswered: kb.answerAsk(store)
            onCloseRequested: kb.closeDraft()
            genLength: kb.genLength
            genLower: kb.genLower; genUpper: kb.genUpper; genDigits: kb.genDigits; genSymbols: kb.genSymbols; genNoLook: kb.genNoLook
            genBusy: kb.capturing || kb.typing
            onGenLengthRequested: kb.setGenLength(value)
            onGenToggled: kb.toggleGen(option)
            onGenerateRequested: kb.generateInDraft(false)
        }
        KeeFieldsPanel {
            id: fpanel
            visible: kb.fieldsOpen && !kb.approvalShown
            width: body.width; height: kb.panelH
            mm: kb.mm
            landscape: kb.landscape
            client: daemon
            holder: kb
            title: kb.selectionTitle
            onTypeRequested: kb.typeField(name, secret)
            onSecretShown: kb.noteSecretSeen()
            onCloseRequested: kb.closeFields()
        }
        KeeGenPanel {
            id: gpanel
            client: daemon
            holder: kb
            confirming: kb.confirming && kb.confirmOp === 100
            onSecretShown: kb.noteSecretSeen()
            visible: kb.genOpen && !kb.approvalShown
            width: body.width; height: kb.bodyH
            mm: kb.mm
            landscape: kb.landscape
            length: kb.genLength
            lower: kb.genLower; upper: kb.genUpper; digits: kb.genDigits; symbols: kb.genSymbols; noLookAlike: kb.genNoLook
            notice: kb.notice
            busy: kb.capturing || kb.typing
            onLengthRequested: kb.setGenLength(value)
            onToggled: kb.toggleGen(option)
            onTypeRequested: kb.typeGenerated(false)
            onTypeConfirmed: { confirmTimer.stop(); kb.typeGenerated(true) }
            onTypeRefused: { confirmTimer.stop(); kb.confirming = false }
            onHoldHint: kb.note(qsTr("Hold to type"))
            onCloseRequested: kb.closeGen()
        }

        // Header row: the selected entry (never a secret), or the state, or a confirmation.
        Item {
            id: header
            visible: kb.mainView
            x: 0; y: 0
            width: kb.landscape ? body.width - 5 * kb.ctlKeyW : body.width
            height: kb.headerH
            // The clipboard indicator (R-LAY-16): that there is text, and nothing about it.
            HighlightImage {
                id: clipMark
                visible: daemon.clipboardText && !kb.confirming && !kb.asking && !kb.remembering
                anchors { right: parent.right; rightMargin: 2 * kb.mm; verticalCenter: parent.verticalCenter }
                width: visible ? 4 * kb.mm : 0; height: 4 * kb.mm
                sourceSize.width: 4 * kb.mm; sourceSize.height: 4 * kb.mm
                source: Qt.resolvedUrl("KeePaste.svg")
                color: Theme.highlightColor
                property string name: qsTr("The clipboard holds text")
                Accessible.role: Accessible.StaticText
                Accessible.name: name
            }
            Column {
                visible: !kb.confirming && !kb.asking && !kb.remembering
                anchors { left: parent.left; right: clipMark.left; verticalCenter: parent.verticalCenter; margins: 1.5 * kb.mm }
                Label {
                    width: parent.width
                    text: kb.notice !== "" ? kb.notice : kb.headline
                    color: kb.notice !== "" ? Theme.highlightColor : Theme.primaryColor
                    font.pixelSize: 3.4 * kb.mm
                    // A message must be readable whole; the title of an entry stays on one line.
                    wrapMode: kb.notice !== "" ? Text.WordWrap : Text.NoWrap
                    maximumLineCount: kb.notice !== "" ? 2 : 1
                    truncationMode: TruncationMode.Fade
                }
                // A draft: whether the user name, password and one-time secret are there (booleans only).
                Row {
                    visible: kb.selectionDraft && kb.notice === ""
                    spacing: 1.5 * kb.mm
                    Accessible.role: Accessible.StaticText
                    Accessible.name: qsTr("Draft. User name %1, password %2, one-time secret %3")
                        .arg(kb.selectionHasUser ? qsTr("set") : qsTr("missing")).arg(kb.selectionHasPass ? qsTr("set") : qsTr("missing")).arg(kb.selectionTotp ? qsTr("set") : qsTr("missing"))
                    Label { text: qsTr("draft"); color: Theme.highlightColor; font.pixelSize: 2.6 * kb.mm; anchors.verticalCenter: parent.verticalCenter }
                    HighlightImage { width: 4 * kb.mm; height: width; sourceSize.width: width; sourceSize.height: width; opacity: kb.selectionHasUser ? 1 : 0.3; color: Theme.primaryColor; source: Qt.resolvedUrl("KeeUsername.svg") }
                    HighlightImage { width: 4 * kb.mm; height: width; sourceSize.width: width; sourceSize.height: width; opacity: kb.selectionHasPass ? 1 : 0.3; color: Theme.primaryColor; source: Qt.resolvedUrl("KeeKeys.svg") }
                    HighlightImage { width: 4 * kb.mm; height: width; sourceSize.width: width; sourceSize.height: width; opacity: kb.selectionTotp ? 1 : 0.3; color: Theme.primaryColor; source: Qt.resolvedUrl("KeeClock.svg") }
                    Label {
                        text: kb.selectionPendingConflict ? qsTr("changed on disk, not saved") : kb.headline2
                        color: kb.selectionPendingConflict ? Theme.highlightColor : Theme.secondaryColor
                        font.pixelSize: 2.8 * kb.mm; anchors.verticalCenter: parent.verticalCenter
                    }
                }
                Label {
                    width: parent.width
                    visible: (kb.headline2 !== "" || kb.selectionPendingConflict) && kb.notice === "" && !kb.selectionDraft
                    text: kb.selectionPendingConflict ? qsTr("changed on disk, not saved") : kb.headline2
                    color: kb.selectionPendingConflict ? Theme.highlightColor : Theme.secondaryColor
                    font.pixelSize: 2.8 * kb.mm
                    truncationMode: TruncationMode.Fade
                }
            }
            // A tap anywhere on the header of a draft opens its edit view (R-NEW-6).
            MouseArea {
                anchors.fill: parent
                enabled: kb.selectionDraft && !kb.confirming && !kb.asking && !kb.remembering
                onClicked: kb.openDraft("")
            }
            // "Remember for this app?" (R-SEL-9): the question sits in the header row, so the keys stay where they are
            // and stay usable while it is open. No answer in 15 s is a No.
            Row {
                visible: kb.remembering
                anchors { left: parent.left; right: parent.right; verticalCenter: parent.verticalCenter; margins: 1.5 * kb.mm }
                spacing: 1 * kb.mm
                Label {
                    width: parent.width - 3 * 12 * kb.mm - 3 * parent.spacing
                    anchors.verticalCenter: parent.verticalCenter
                    text: qsTr("Remember for %1?").arg(kb.shortName(kb.appDisplay))
                    font.pixelSize: 3 * kb.mm
                    wrapMode: Text.WordWrap
                    maximumLineCount: 2
                    truncationMode: TruncationMode.Fade
                }
                Repeater {
                    model: [{ "label": qsTr("Yes"), "name": qsTr("Remember for this app"), "answer": 1, "strong": true },
                            { "label": qsTr("No"), "name": qsTr("Do not remember"), "answer": 2, "strong": false },
                            { "label": qsTr("Never"), "name": qsTr("Never for this app"), "answer": 3, "strong": false }]
                    delegate: Rectangle {
                        width: 12 * kb.mm; height: kb.headerH
                        anchors.verticalCenter: parent.verticalCenter
                        radius: 0.8 * kb.mm; color: Theme.rgba(Theme.highlightBackgroundColor, modelData.strong ? 0.45 : 0.2)
                        Accessible.role: Accessible.Button; Accessible.name: modelData.name
                        Label { anchors.centerIn: parent; text: modelData.label; font.pixelSize: 3 * kb.mm }
                        MouseArea { anchors.fill: parent; onClicked: kb.answerRemember(modelData.answer) }
                    }
                }
            }
            // Confirmation for a secret into a visible field (R-CTX-5), or the question about a value that differs
            KeeAskBar {
                visible: kb.confirming || kb.asking
                anchors { left: parent.left; right: parent.right; verticalCenter: parent.verticalCenter; margins: 1.5 * kb.mm }
                height: kb.headerH - kb.gap
                mm: kb.mm
                question: kb.asking ? kb.askText : qsTr("Field is visible. Type anyway?")
                yesText: kb.asking ? qsTr("Store") : qsTr("Type")
                yesName: kb.asking ? qsTr("Store the new value") : qsTr("Type anyway")
                onAccepted: { if (kb.asking) kb.answerAsk(true); else kb.confirmYes() }
                onRefused: { if (kb.asking) kb.answerAsk(false); else { confirmTimer.stop(); kb.confirming = false } }
            }
        }

        // The keys that exist in every state: back to the previous layout, lock, and the placeholder for unlock.
        // Portrait: the third row. Landscape: right of the header.
        Row {
            id: controls
            visible: kb.mainView
            x: kb.landscape ? header.width : 0
            y: kb.landscape ? 0 : kb.headerH + 2 * kb.keyRowH
            width: kb.landscape ? 5 * kb.ctlKeyW : body.width
            height: kb.landscape ? kb.headerH : kb.ctlRowH
            Loader {
                width: controls.width / 5; height: controls.height
                sourceComponent: keyComponent
                onLoaded: {
                    item.iconFile = "KeePlus.svg"; item.name = qsTr("New entry"); item.needsHold = false
                    item.active = Qt.binding(function () { return kb.unlocked && !kb.capturing && !kb.typing })
                    item.hint = qsTr("Start a new entry")
                    item.action = function () { kb.newDraftKey() }
                }
                visible: kb.unlocked
            }
            Loader {
                width: controls.width / 5; height: controls.height
                sourceComponent: keyComponent
                onLoaded: {
                    item.iconFile = "KeeSearch.svg"; item.name = qsTr("Entries"); item.needsHold = false
                    item.hint = qsTr("Find an entry"); item.action = function () { kb.openPanel() }
                }
                visible: kb.unlocked
            }
            Loader {
                width: controls.width / 5; height: controls.height
                sourceComponent: keyComponent
                onLoaded: {
                    item.iconFile = "KeeShuffle.svg"; item.name = qsTr("Generate")
                    item.active = Qt.binding(function () { return kb.unlocked && !kb.capturing && !kb.typing })
                    item.hint = qsTr("Tap for the options, hold to generate, store and type")
                    item.tapAction = function () { kb.openGen() }
                    item.action = function () { kb.generateStore(false, false) }
                }
                visible: kb.unlocked
            }
            // While locked or without a daemon the unlock placeholder takes the place of those three keys.
            Loader {
                width: 3 * controls.width / 5; height: controls.height
                sourceComponent: keyComponent
                onLoaded: { item.iconFile = "KeeUnlock.svg"; item.name = qsTr("Unlock"); item.active = false; item.hint = qsTr("Unlock is not available yet") }
                visible: !kb.unlocked
            }
            Loader {
                id: backKey
                width: controls.width / 5; height: controls.height
                sourceComponent: keyComponent
                onLoaded: {
                    item.iconFile = "KeeKeyboard.svg"; item.name = qsTr("Previous keyboard"); item.needsHold = false
                    item.hint = qsTr("Switch back to the previous keyboard")
                    item.action = function () { canvas.switchToPreviousCharacterLayout() }
                }
            }
            Loader {
                id: lockKey
                width: controls.width / 5; height: controls.height
                sourceComponent: keyComponent
                onLoaded: {
                    item.iconFile = "KeeLock.svg"; item.name = qsTr("Lock the vault"); item.needsHold = false
                    item.hint = qsTr("Lock the vault")
                    item.action = function () { kb.lockVault() }
                    item.active = Qt.binding(function () { return kb.unlocked })
                }
            }
        }

        // The three Type keys, the compact-keys key and Del. They never move (R-CTX-3). Portrait: the Type keys in a
        // row of three, below it the compact-keys key over two columns and Del under the third. Landscape: one row of five.
        Item {
            id: valueKeys
            visible: kb.unlocked && kb.mainView
            x: 0; y: kb.headerH
            width: body.width; height: kb.landscape ? kb.keyRowH : 2 * kb.keyRowH
            readonly property real cellW: width / (kb.landscape ? 6 : 4)
            Repeater {
                id: valueRepeater
                model: 3
                delegate: Loader {
                    x: index * valueKeys.cellW; y: 0
                    width: valueKeys.cellW; height: kb.keyRowH
                    sourceComponent: keyComponent
                    onLoaded: {
                        var names = [qsTr("Type user name"), qsTr("Type password"), qsTr("Type one-time code")]
                        var icons = ["KeeUsername.svg", "KeeKeys.svg", "KeeClock.svg"]
                        item.iconFile = icons[index]; item.name = names[index]
                        // Enabled state, emphasis and hint follow the selection and the field.
                        item.active = Qt.binding(function () { return kb.keyEnabled(index) })
                        item.emphasised = Qt.binding(function () { return kb.keyEmphasised(index) })
                        item.hint = Qt.binding(function () { return kb.keyHint(index) })
                        var ops = [DaemonClient.Username, DaemonClient.Password, DaemonClient.Totp]
                        item.action = function () { kb.typeValue(ops[index], false) }
                    }
                }
            }
            // The other properties of the entry (R-SEL-12): nothing is typed by this key, so a tap opens them.
            Loader {
                id: fieldsKey
                x: 3 * valueKeys.cellW; y: 0
                width: valueKeys.cellW; height: kb.keyRowH
                sourceComponent: keyComponent
                onLoaded: {
                    item.iconFile = "KeeFields.svg"; item.name = qsTr("Other fields"); item.needsHold = false
                    item.active = Qt.binding(function () { return kb.unlocked && kb.hasSelection && !kb.typing })
                    item.hint = Qt.binding(function () { return kb.hasSelection ? qsTr("Show the other fields") : qsTr("Nothing selected") })
                    item.action = function () { kb.openFields() }
                }
            }
            Loader {
                id: lettersKey
                x: kb.landscape ? 4 * valueKeys.cellW : 0; y: kb.landscape ? 0 : kb.keyRowH
                width: kb.landscape ? valueKeys.cellW : 3 * valueKeys.cellW; height: kb.keyRowH
                sourceComponent: keyComponent
                onLoaded: {
                    item.word = "abc"; item.name = qsTr("Letters and numbers"); item.needsHold = false
                    item.hint = qsTr("Type into the app's field")
                    item.action = function () { kb.openAppKeys() }
                }
            }
            Loader {
                id: delKey
                x: kb.landscape ? 5 * valueKeys.cellW : 3 * valueKeys.cellW; y: kb.landscape ? 0 : kb.keyRowH
                width: valueKeys.cellW; height: kb.keyRowH
                sourceComponent: keyComponent
                onLoaded: {
                    item.iconFile = "KeeDelete.svg"; item.name = qsTr("Delete"); item.needsHold = false; item.repeats = true
                    item.hint = qsTr("Delete the character before the cursor")
                    item.action = function () { kbHandler.appDelete() }
                }
            }
        }

        // Locked, or no daemon: a short state in the place of the value keys.
        Item {
            visible: !kb.unlocked && kb.mainView
            x: 0; y: kb.headerH
            width: body.width; height: kb.landscape ? kb.keyRowH : 2 * kb.keyRowH
            Label {
                anchors { centerIn: parent }
                width: parent.width - 6 * kb.mm
                horizontalAlignment: Text.AlignHCenter
                wrapMode: Text.WordWrap
                text: kb.stateText
                font.pixelSize: 3.6 * kb.mm
                color: Theme.secondaryColor
            }
        }
    }
    readonly property real ctlKeyW: 9.5 * mm

    // ---- texts and key states, derived from the state ----------------------------------------------------------
    // Lock reason 5: the master password of the file was changed elsewhere. It stays as long as the vault is locked.
    readonly property string stateText: daemonState === "locked" ? (daemon.lockReason === 5 ? qsTr("The database password changed, unlock again") : qsTr("Vault is locked"))
        : daemonState === "unlocking" ? qsTr("Unlocking...")
        : daemonState === "unreachable" ? qsTr("Daemon not reachable")
        : daemonState === "unknown" ? qsTr("Connecting...") : ""
    readonly property string headline: unlocked ? (hasSelection ? selectionTitle : qsTr("Nothing selected")) : qsTr("Kee-Board")
    readonly property string headline2: unlocked && hasSelection ? selectionUser : ""

    // index 0 user name, 1 password, 2 one-time code
    function keyEnabled(i) {
        if (!unlocked || !hasSelection || typing) return false
        if (i === 0) return selectionUser !== ""
        if (i === 2) return selectionTotp
        return true
    }
    function keyHint(i) {
        if (!unlocked || !hasSelection) return qsTr("Nothing selected")
        if (i === 0 && selectionUser === "") return qsTr("No user name stored")
        if (i === 2 && !selectionTotp) return qsTr("No one-time code stored")
        return qsTr("Hold to type")
    }
    // The field decides which key is emphasised; the one-time code key is never guessed (R-CTX-4).
    function keyEmphasised(i) {
        if (i === 2) return false
        return hiddenField ? i === 1 : i === 0
    }
}
