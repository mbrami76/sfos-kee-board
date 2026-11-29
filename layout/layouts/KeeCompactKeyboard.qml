// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The compact keyboard of the layout (R-LAY-8, R-LAY-13, R-LAY-15): own keys. For the text fields of the
// keyboard itself (the search field, the title and user name of a draft, and its masked secrets) nothing typed
// here is committed to the target app and nothing is logged. In masked mode the characters are
// held in a SecretBuffer of the plugin (C++, wiped memory): QML sees the number of characters and never the
// characters; the buffer is overwritten when the keyboard is cleared, hidden or destroyed.
// In direct mode, for the app's field, nothing is held here: every character is passed on at once.
//
// Sizes come from the screen in millimetres (R-LAY-6). The rows are at most 8 mm tall and sit at the bottom of
// the height they are given; the keys are as wide as the row needs to fill the width.
import QtQuick 2.0
import Sailfish.Silica 1.0
import it.michelebrami.keeboard 1.0
import "KeeInput.js" as KeeInput

Item {
    id: kk

    // ---- configuration ------------------------------------------------------------------------------------------
    property real mm: 10
    property string arrangement: "qwerty"          // qwerty, qwertz or azerty
    property string accentLanguages: "de,fr,es,it" // comma separated language codes
    property bool masked: false
    property bool enterSearches: true              // the enter key shows a search mark instead of a return mark
    property string doneText: ""                   // a word on the enter key instead of a mark (a field of a draft)
    property bool direct: false                    // the keys type into the app's field: typed() and erased()
    signal typed(string character)
    signal erased()
    signal closeRequested()                        // direct mode only: the key that closes the keys

    // ---- the typed text ---------------------------------------------------------------------------------------------
    // Visible mode: `text` follows the characters. Masked mode: only `length` is public and the characters
    // are in `buffer`, which the code that stores them hands to the plugin (never read in QML).
    property string text: ""
    readonly property int length: masked ? secretBuffer.length : chars.length
    property var chars: []
    property alias buffer: secretBuffer
    SecretBuffer { id: secretBuffer }
    // A mode change never carries the characters over.
    onMaskedChanged: clear()
    onDirectChanged: clear()
    property bool shifted: false
    property bool capsLock: false
    property bool symbols: false

    property alias popupBox: popup         // the tests measure the popup
    signal edited()
    signal submitted()

    function clear() {
        secretBuffer.clear()
        for (var i = 0; i < chars.length; ++i) chars[i] = "\0"
        chars = []
        text = ""
        shifted = false; capsLock = false; symbols = false
        popup.hide()
        edited()
    }
    Component.onDestruction: clear()

    // Starts a visible field with a text (the title of a draft): one array item per character, a character
    // outside the BMP stays whole. Not for a masked field.
    function setText(s) {
        if (masked) return
        chars = s.match(/[\uD800-\uDBFF][\uDC00-\uDFFF]|[^]/g) || []
        text = chars.join("")
        shifted = false; capsLock = false
        edited()
    }

    function addChar(c) {
        if (direct) {
            typed(c)
            if (shifted && !capsLock) shifted = false
            return
        }
        if (masked) {
            secretBuffer.append(c)
        } else {
            var next = chars.slice()
            next.push(c)
            chars = next
            text = chars.join("")
        }
        if (shifted && !capsLock) shifted = false
        edited()
    }
    function backspace() {
        if (direct) {
            erased()
            return
        }
        if (masked) {
            secretBuffer.backspace()
            edited()
            return
        }
        if (chars.length === 0) return
        var next = chars.slice(0, chars.length - 1)
        // A character outside the BMP is two UTF-16 units but one array item, so one press removes it whole.
        chars[chars.length - 1] = "\0"
        chars = next
        text = chars.join("")
        edited()
    }

    // ---- the key map -----------------------------------------------------------------------------------------------------
    readonly property var rowsLetters: ({
        "qwerty": ["qwertyuiop", "asdfghjkl", "zxcvbnm"],
        "qwertz": ["qwertzuiop", "asdfghjkl", "yxcvbnm"],
        "azerty": ["azertyuiop", "qsdfghjklm", "wxcvbn"]
    })
    // The third row leaves room for a Backspace of one and a half key widths, as on the letters page.
    readonly property var rowsSymbols: ["1234567890", "-/:;()&@\"=", ".,?!'#%+"]
    // Accents per language; only the languages in accentLanguages are offered.
    readonly property var accentTable: ({
        "de": { "a": "\u00e4", "o": "\u00f6", "u": "\u00fc", "s": "\u00df" },
        "fr": { "a": "\u00e0\u00e2\u00e6", "c": "\u00e7", "e": "\u00e9\u00e8\u00ea\u00eb", "i": "\u00ee\u00ef",
                "o": "\u00f4\u0153", "u": "\u00f9\u00fb\u00fc", "y": "\u00ff" },
        "es": { "a": "\u00e1", "e": "\u00e9", "i": "\u00ed", "n": "\u00f1", "o": "\u00f3", "u": "\u00fa\u00fc" },
        "it": { "a": "\u00e0", "e": "\u00e8\u00e9", "i": "\u00ec", "o": "\u00f2", "u": "\u00f9" },
        "pt": { "a": "\u00e3\u00e1\u00e0\u00e2", "c": "\u00e7", "e": "\u00ea\u00e9", "o": "\u00f5\u00f4\u00f3", "u": "\u00fa" }
    })
    function accentsFor(base) {
        var langs = accentLanguages.split(","), out = ""
        for (var i = 0; i < langs.length; ++i) {
            var t = accentTable[langs[i].trim()]
            if (t && t[base]) for (var j = 0; j < t[base].length; ++j)
                if (out.indexOf(t[base][j]) < 0) out += t[base][j]
        }
        return out
    }
    function letterRows() { return rowsLetters[arrangement] || rowsLetters["qwerty"] }
    function shape(ch) { return (shifted || capsLock) && !symbols ? ch.toUpperCase() : ch }

    // ---- geometry -----------------------------------------------------------------------------------------------------------
    readonly property int rowCount: 4
    readonly property real rowH: KeeInput.rowHeight(height, mm)
    readonly property real unit: width / 10             // one letter key; the widest row has ten
    // Measured by the tests: the width of one letter key in millimetres.
    readonly property real keyWidthMm: unit / mm
    readonly property real keyHeightMm: rowH / mm

    // ---- rows ----------------------------------------------------------------------------------------------------------------
    Column {
        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
        Repeater {
            model: 3
            delegate: Item {
                id: rowItem
                property int r: index
                property string letters: kk.symbols ? kk.rowsSymbols[r] : kk.letterRows()[r]
                width: kk.width; height: kk.rowH
                // The third row has the shift and backspace keys at its ends; the rest is centred. The symbols
                // page has no shift, and its Backspace keeps its size.
                property bool symbolsEnd: kk.symbols && r === 2
                property real side: symbolsEnd ? 1.5 * kk.unit : (10 - letters.length) / 2 * kk.unit
                Row {
                    x: rowItem.symbolsEnd ? kk.width - rowItem.side - rowItem.letters.length * kk.unit : (10 - rowItem.letters.length) / 2 * kk.unit
                    Repeater {
                        model: rowItem.letters.length
                        delegate: KeeKey {
                            board: kk
                            width: kk.unit; height: kk.rowH
                            base: rowItem.letters[index]
                            label: kk.shape(rowItem.letters[index])
                            accentable: !kk.symbols
                        }
                    }
                }
                // Shift (row 3 left) and backspace (row 3 right)
                KeeKey {
                    board: kk
                    visible: r === 2 && !kk.symbols
                    x: 0; width: rowItem.side; height: kk.rowH
                    base: ""; label: ""; special: true
                    icon: kk.capsLock ? "icon-m-capslock" : "icon-m-up"
                    name: qsTr("Shift")
                    emphasised: kk.shifted || kk.capsLock
                    onActivated: { if (kk.shifted) { kk.capsLock = !kk.capsLock; kk.shifted = kk.capsLock } else kk.shifted = true }
                }
                KeeKey {
                    board: kk
                    visible: r === 2
                    x: kk.width - rowItem.side; width: rowItem.side; height: kk.rowH
                    base: ""; label: ""; special: true; repeating: true
                    iconFile: "KeeDelete.svg"
                    name: qsTr("Backspace")
                    onActivated: kk.backspace()
                }
            }
        }
        // Bottom row: symbols page switch, the closing key (direct mode), space, enter
        Item {
            width: kk.width; height: kk.rowH
            KeeKey {
                board: kk
                x: 0; width: (kk.direct ? 2 : 2.2) * kk.unit; height: kk.rowH
                base: ""; label: kk.symbols ? "abc" : "123"; special: true
                name: kk.symbols ? qsTr("Letters") : qsTr("Numbers and symbols")
                onActivated: { kk.symbols = !kk.symbols; kk.shifted = false; kk.capsLock = false }
            }
            KeeKey {
                board: kk
                visible: kk.direct
                x: 2 * kk.unit; width: 1.5 * kk.unit; height: kk.rowH
                base: ""; label: ""; special: true
                icon: "icon-m-down"
                name: qsTr("Close the keys")
                onActivated: kk.closeRequested()
            }
            KeeKey {
                board: kk
                x: (kk.direct ? 3.5 : 2.2) * kk.unit; width: (kk.direct ? 4.5 : 5.6) * kk.unit; height: kk.rowH
                base: " "; label: ""; special: true
                name: qsTr("Space")
                onActivated: kk.addChar(" ")
            }
            KeeKey {
                board: kk
                x: (kk.direct ? 8 : 7.8) * kk.unit; width: (kk.direct ? 2 : 2.2) * kk.unit; height: kk.rowH
                base: ""; special: true; emphasised: true
                label: kk.doneText
                icon: kk.doneText !== "" || (kk.enterSearches && !kk.direct) ? "" : "icon-m-enter"
                iconFile: kk.doneText === "" && kk.enterSearches && !kk.direct ? "KeeSearch.svg" : ""
                name: kk.doneText !== "" ? kk.doneText : kk.enterSearches && !kk.direct ? qsTr("Search") : qsTr("Enter")
                onActivated: kk.submitted()
            }
        }
    }

    // The keys call these; the popup lives here so that it can reach over the rows above.
    function popupFor(c, x, y) { popup.candidates = c; popup.keyX = x; popup.keyY = y; popup.hover = -1 }
    function popupHover(px) {
        var i = Math.floor((px - popup.x) / (kk.unit * 1.05))
        popup.hover = i >= 0 && i < popup.candidates.length ? i : -1
    }
    function popupPick() {
        if (popup.hover >= 0) addChar(shape(popup.candidates[popup.hover]))
        popup.hide()
    }
    function popupHide() { popup.hide() }

    // ---- long-press popup ------------------------------------------------------------------------------------------------
    // The long-press popup is owned by the keyboard, so it can extend over the rows above.
    Rectangle {
        id: popup
        property string candidates: ""
        property int hover: -1
        property real keyX: 0
        property real keyY: 0
        visible: candidates !== ""
        z: 10
        height: kk.rowH; width: Math.max(1, candidates.length) * kk.unit * 1.05
        x: Math.max(0, Math.min(kk.width - width, keyX - width / 2 + kk.unit / 2))
        // Above the pressed key; the top row's popup stays inside the keyboard (landscape: it covers that row).
        y: Math.max(0, keyY - kk.rowH * 1.05)
        radius: 0.8 * kk.mm
        color: Theme.rgba(Theme.highlightDimmerColor, 0.97)
        border.width: Math.max(1, 0.3 * kk.mm); border.color: Theme.highlightColor
        function hide() { candidates = ""; hover = -1 }
        Row {
            anchors.fill: parent
            Repeater {
                model: popup.candidates.length
                delegate: Item {
                    width: kk.unit * 1.05; height: popup.height
                    Rectangle {
                        anchors { fill: parent; margins: 0.3 * kk.mm }
                        radius: 0.6 * kk.mm
                        color: popup.hover === index ? Theme.rgba(Theme.highlightBackgroundColor, 0.6) : "transparent"
                    }
                    Label {
                        anchors.centerIn: parent
                        text: kk.shape(popup.candidates[index])
                        font.pixelSize: kk.rowH * 0.5
                    }
                }
            }
        }
    }

}
