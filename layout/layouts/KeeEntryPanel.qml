// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The entry panel (R-SEL, R-SRC, R-ICN): a search row, the ranked list and the compact keyboard below it, with
// a handle that moves the split. The keys are shown while the search field has focus, or after the key of the main
// view that opens them for the app's field (R-LAY-15). Picking a row only selects the entry; nothing is typed. All sizes are in millimetres (R-LAY-6). The panel holds titles and user names
// only, and forgets everything when it is reset (lock, close, leaving the field).
import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboard 1.0
import "KeeInput.js" as KeeInput

Item {
    id: panel

    property real mm: 10
    property string arrangement: "qwerty"
    property string accentLanguages: "de,fr,es,it"
    property real storedSplit: 0.5          // the setting: share of the area below the search row that the list takes
    property real dragSplit: -1             // while the handle is dragged; negative otherwise
    readonly property real listSplit: dragSplit >= 0 ? dragSplit : storedSplit
    property bool landscape: false          // two parts side by side (R-LAY-11)
    property string listSide: "right"       // landscape: the side the list takes, "left" or "right"
    property alias keyboard: search         // the tests measure the keys
    property alias list: listView           // the tests read the scroll position
    property string appName: ""             // not used: the daemon ranks for the app it recognised itself (R-SEL-7)
    property bool daemonUp: true
    property var client: null               // the DaemonClient of the layout
    property int limit: 50
    property int reloadCount: 0             // changes when the database file was read again: ask again
    onReloadCountChanged: if (visible) ask(query)

    signal closeRequested()
    // The keys typing into the app's field (R-LAY-15); the layout's input handler delivers them.
    signal appText(string text)
    signal appDelete()
    signal appEnter()
    signal splitChanged(real value)
    // The entry that was chosen, and whether it already remembers the app in front (the mark "for this app").
    signal picked(string id, bool forThisApp)

    // ---- geometry --------------------------------------------------------------------------------------------------
    readonly property real rowMinH: 9 * mm                          // a list row is at least 9 mm (R-LAY-6)
    readonly property real searchH: 10 * mm
    readonly property real handleH: 3 * mm                          // the visible bar; the touch area is 9 mm
    property bool keysShown: true                                   // the compact keys are shown
    property bool appKeys: false                                    // opened to type into the app's field
    // The search field has focus: always when the panel was opened for the list; after the compact-keys key only
    // from a tap on the field on. Nothing gives the focus back to the app by itself.
    property bool searchFocus: true
    readonly property bool searching: keysShown && searchFocus
    // Where the keys go: a focused field of the keyboard takes them (R-LAY-14, R-LAY-15).
    readonly property bool aimsAtApp: KeeInput.deleteTarget(searchFocus, appKeys) === "app"
    readonly property real area: height - searchH
    readonly property real minListH: 2 * rowMinH
    readonly property real minKeysH: 4 * 7 * mm                     // typing keys of at least 7 mm
    readonly property real maxKeysH: 4 * 8 * mm                     // and of at most 8 mm: the list takes the rest
    // Portrait: the keys sit below the list. Landscape: the keys take one side, at its bottom, and the list,
    // with the search row on top, the other; the keys are at least 72 mm wide when the screen allows it, so a key is
    // at least 7 mm. Without the keys the list takes the whole width (R-LAY-13).
    readonly property real keysH: landscape ? KeeInput.keysHeight(height, mm)
        : (keysShown ? Math.min(maxKeysH, Math.max(minKeysH, Math.min(area - minListH - handleH, area * (1 - listSplit) - handleH))) : 0)
    readonly property real keysW: landscape ? (keysShown ? Math.min(0.62 * width, Math.max(0.5 * width, 72 * mm)) : 0) : width
    readonly property real listW: landscape ? width - keysW : width
    readonly property real listX: landscape && listSide === "right" ? keysW : 0
    readonly property real keysX: landscape && listSide === "right" ? 0 : (landscape ? width - keysW : 0)
    // Never below two rows: while the orientation changes the panel can be told its new height a moment before its
    // new orientation, and a list that is squeezed to nothing would lose its scroll position.
    readonly property real listH: landscape ? area : Math.max(minListH, area - keysH - (keysShown ? handleH : 0))

    // ---- state ---------------------------------------------------------------------------------------------------------
    property var rows: []
    // Rotation (R-CTX): the list is told its new size in several steps and in between it can be tall enough to show
    // all rows, which would drop the scroll position. The position the user scrolled to is put back once the sizes
    // have settled.
    property real keepY: 0
    Timer {
        id: restoreY
        interval: 80
        onTriggered: listView.contentY = Math.max(0, Math.min(panel.keepY, listView.contentHeight - listView.height))
    }
    onListHChanged: restoreY.restart()
    onListWChanged: restoreY.restart()
    property var iconPaths: ({})
    property bool failedState: false
    property bool pending: false
    property string query: ""

    property bool resetting: false
    function reset() {
        resetting = true
        appKeys = false
        searchFocus = true
        search.clear()
        resetting = false
        rows = []
        iconPaths = ({})
        failedState = false
        pending = false
        query = ""
        keepY = 0
        if (client) client.clear()
    }
    function open(forApp) {
        resetting = true
        appKeys = forApp === true
        searchFocus = forApp !== true
        keysShown = true
        resetting = false
        ask("")
    }
    // A tap on the search field, or the key that shows the keys: they type into the search.
    function focusSearch() {
        searchFocus = true
        keysShown = true
    }
    function ask(q) {
        pending = true
        if (client) client.search(q, appName, limit)
    }

    Connections {
        target: panel.client
        onResultsReady: {
            panel.pending = false
            panel.failedState = false
            if (code !== 0) { panel.rows = []; panel.failedState = true; return }
            panel.rows = rows
            for (var i = 0; i < rows.length; ++i) panel.client.resolveIcon(rows[i].icon)
            listView.positionViewAtBeginning()
            panel.keepY = 0
        }
        onIconReady: {
            var m = panel.iconPaths
            m[reference] = path
            panel.iconPaths = m
            panel.iconPathsChanged()
        }
        onSelected: {
            if (code === 0) {
                var mine = false
                for (var i = 0; i < panel.rows.length; ++i)
                    if (panel.rows[i].id === id) mine = panel.rows[i].forThisApp === true
                panel.picked(id, mine)
            } else panel.failedState = true
        }
        onFailed: if (what === "search" || what === "select") { panel.pending = false; panel.failedState = true }
    }

    function esc(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;") }
    // Highlights: marks are pairs of UTF-16 start and length, the unit of a QML string.
    function marked(text, marks) {
        var out = "", pos = 0
        for (var i = 0; i + 1 < marks.length; i += 2) {
            out += esc(text.substring(pos, marks[i]))
            out += "<font color=\"" + Theme.highlightColor + "\"><b>" + esc(text.substr(marks[i], marks[i + 1])) + "</b></font>"
            pos = marks[i] + marks[i + 1]
        }
        return out + esc(text.substring(pos))
    }

    // ---- search row ---------------------------------------------------------------------------------------------------
    Item {
        id: searchRow
        x: panel.listX
        width: panel.listW; height: panel.searchH
        Rectangle {
            id: field
            anchors { left: parent.left; right: hideKeys.left; verticalCenter: parent.verticalCenter; margins: 0.8 * panel.mm }
            height: parent.height - 1.2 * panel.mm
            radius: 0.8 * panel.mm
            color: Theme.rgba(Theme.highlightBackgroundColor, panel.searching ? 0.3 : 0.15)
            border.width: panel.searching ? Math.max(1, 0.3 * panel.mm) : 0
            border.color: Theme.highlightColor
            Accessible.role: Accessible.EditableText
            Accessible.name: qsTr("Search entries")
            Label {
                anchors { fill: parent; leftMargin: 2 * panel.mm; rightMargin: 2 * panel.mm }
                verticalAlignment: Text.AlignVCenter
                text: search.text !== "" ? search.text : qsTr("Search entries")
                color: search.text !== "" ? Theme.primaryColor : Theme.secondaryColor
                font.pixelSize: 3.6 * panel.mm
                truncationMode: TruncationMode.Fade
                elide: Text.ElideLeft
            }
            MouseArea { anchors.fill: parent; onClicked: panel.focusSearch() }
        }
        // The keyboard of the field can be put away so that the list takes the whole height.
        Rectangle {
            id: hideKeys
            anchors { right: closeKey.left; verticalCenter: parent.verticalCenter }
            width: 9 * panel.mm; height: 9 * panel.mm
            radius: 0.8 * panel.mm
            color: Theme.rgba(Theme.highlightBackgroundColor, 0.2)
            Accessible.role: Accessible.Button
            Accessible.name: panel.keysShown ? qsTr("Hide the keys") : qsTr("Show the keys")
            Image {
                visible: panel.keysShown
                anchors.centerIn: parent
                width: 5 * panel.mm; height: width
                source: "image://theme/icon-m-down"
            }
            Label {
                visible: !panel.keysShown
                anchors.centerIn: parent
                text: "abc"
                font.pixelSize: 3.4 * panel.mm
            }
            MouseArea { anchors.fill: parent; onClicked: { if (panel.keysShown) panel.keysShown = false; else panel.focusSearch() } }
        }
        Rectangle {
            id: closeKey
            anchors { right: parent.right; rightMargin: 0.8 * panel.mm; verticalCenter: parent.verticalCenter }
            width: 9 * panel.mm; height: 9 * panel.mm
            radius: 0.8 * panel.mm
            color: Theme.rgba(Theme.highlightBackgroundColor, 0.2)
            Accessible.role: Accessible.Button
            Accessible.name: qsTr("Close the entry list")
            Image {
                anchors.centerIn: parent
                width: 5 * panel.mm; height: width
                source: "image://theme/icon-m-clear"
            }
            MouseArea { anchors.fill: parent; onClicked: panel.closeRequested() }
        }
    }

    // ---- the list --------------------------------------------------------------------------------------------------------
    ListView {
        id: listView
        x: panel.listX; y: panel.searchH
        width: panel.listW; height: panel.listH
        clip: true
        model: panel.rows
        boundsBehavior: Flickable.StopAtBounds
        // Only the user's own scrolling is remembered (see restoreY).
        onContentYChanged: if (dragging || flicking) panel.keepY = contentY
        delegate: Item {
            id: rowItem
            width: listView.width
            height: Math.max(panel.rowMinH, 10 * panel.mm)
            property var r: modelData
            Accessible.role: Accessible.ListItem
            Accessible.name: r.title + (r.username !== "" ? ", " + r.username : "")
            Rectangle {
                anchors { fill: parent; margins: 0.3 * panel.mm }
                radius: 0.8 * panel.mm
                color: Theme.rgba(Theme.highlightBackgroundColor, rowArea.pressed ? 0.45 : 0.12)
            }
            Image {
                id: ico
                x: 1.5 * panel.mm; anchors.verticalCenter: parent.verticalCenter
                width: 7 * panel.mm; height: width
                sourceSize.width: width; sourceSize.height: width
                fillMode: Image.PreserveAspectFit
                asynchronous: true
                // A missing file shows the default icon; a reference whose file is not known yet shows nothing.
                source: panel.iconPaths[rowItem.r.icon] ? "file://" + panel.iconPaths[rowItem.r.icon] : ""
            }
            Column {
                anchors { left: ico.right; right: marksCol.left; verticalCenter: parent.verticalCenter; leftMargin: 2 * panel.mm; rightMargin: 1 * panel.mm }
                Label {
                    width: parent.width
                    textFormat: Text.StyledText
                    text: panel.marked(rowItem.r.title, rowItem.r.titleMarks)
                    font.pixelSize: 3.6 * panel.mm
                    truncationMode: TruncationMode.Fade
                }
                Label {
                    width: parent.width
                    visible: rowItem.r.username !== ""
                    textFormat: Text.StyledText
                    text: panel.marked(rowItem.r.username, rowItem.r.usernameMarks)
                    color: Theme.secondaryColor
                    font.pixelSize: 2.8 * panel.mm
                    truncationMode: TruncationMode.Fade
                }
            }
            // The matched field is named by its label, never shown as text from the entry (R-SRC-6).
            Column {
                id: marksCol
                anchors { right: parent.right; rightMargin: 2 * panel.mm; verticalCenter: parent.verticalCenter }
                width: Math.max(markLabel.implicitWidth, appMark.implicitWidth, recentMark.implicitWidth)
                Label {
                    id: markLabel
                    visible: text !== ""
                    text: rowItem.r.matchLabel !== "" ? rowItem.r.matchLabel : (rowItem.r.matchField === "title" || rowItem.r.matchField === "username" ? "" : rowItem.r.matchField)
                    color: Theme.secondaryHighlightColor
                    font.pixelSize: 2.4 * panel.mm
                }
                Label { id: appMark; visible: rowItem.r.forThisApp; text: qsTr("for this app"); color: Theme.highlightColor; font.pixelSize: 2.4 * panel.mm }
                Label { id: recentMark; visible: rowItem.r.recent && !rowItem.r.forThisApp; text: qsTr("recent"); color: Theme.secondaryColor; font.pixelSize: 2.4 * panel.mm }
            }
            MouseArea { id: rowArea; anchors.fill: parent; onClicked: if (panel.client) panel.client.select(rowItem.r.id) }
        }
        // Empty or failed: one short line, nothing wrong while a reply is pending.
        Label {
            anchors.centerIn: parent
            width: parent.width - 6 * panel.mm
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.WordWrap
            visible: panel.rows.length === 0 && !panel.pending
            text: panel.failedState ? qsTr("Daemon not reachable") : (panel.query !== "" ? qsTr("No entries match") : qsTr("No entries"))
            color: Theme.secondaryColor
            font.pixelSize: 3.4 * panel.mm
        }
    }

    // ---- split handle ----------------------------------------------------------------------------------------------------
    Item {
        id: handle
        visible: panel.keysShown && !panel.landscape
        y: panel.searchH + panel.listH - (9 * panel.mm - panel.handleH) / 2
        width: panel.width; height: 9 * panel.mm        // the touch area is 9 mm; the bar is thin
        z: 5
        Accessible.role: Accessible.Slider
        Accessible.name: qsTr("Split between list and keys")
        Rectangle {
            anchors.centerIn: parent
            width: 14 * panel.mm; height: panel.handleH * 0.6; radius: height / 2
            color: Theme.rgba(Theme.highlightColor, 0.7)
        }
        MouseArea {
            anchors.fill: parent
            preventStealing: true
            property real startY: 0
            property real startSplit: 0
            onPressed: { startY = mapToItem(panel, mouse.x, mouse.y).y; startSplit = panel.listSplit; panel.dragSplit = startSplit }
            onPositionChanged: {
                var dy = mapToItem(panel, mouse.x, mouse.y).y - startY
                var maxList = (panel.area - panel.minKeysH - panel.handleH) / panel.area
                var minList = Math.max(panel.minListH, panel.area - panel.maxKeysH - panel.handleH) / panel.area
                panel.dragSplit = Math.max(minList, Math.min(maxList, startSplit + dy / panel.area))
            }
            onReleased: { panel.splitChanged(panel.dragSplit); panel.dragSplit = -1 }
            onCanceled: panel.dragSplit = -1
        }
    }

    // ---- the compact keys: of the search field, or for the app's field -------------------------------------------------------
    KeeCompactKeyboard {
        id: search
        visible: panel.keysShown
        x: panel.keysX
        y: panel.height - panel.keysH
        width: panel.keysW; height: panel.keysH
        mm: panel.mm
        arrangement: panel.arrangement
        accentLanguages: panel.accentLanguages
        masked: false
        direct: panel.aimsAtApp
        onEdited: { if (panel.resetting || direct) return; panel.query = text; panel.ask(text) }
        onTyped: panel.appText(character)
        onErased: panel.appDelete()
        onCloseRequested: panel.closeRequested()
        onSubmitted: { if (direct) panel.appEnter(); else panel.keysShown = false }
    }
    // The compact keyboard exists only while its field has focus (R-LAY-13): hiding it drops its keys.
    onKeysShownChanged: if (!keysShown) search.symbols = false
}
