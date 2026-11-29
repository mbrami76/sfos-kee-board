// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Texts for the daemon's result codes (docs/daemon-api.md) and the client's own codes. Only the code decides
// what is said; nothing the daemon or the file contains is shown. A wrong password reveals nothing more.
pragma Singleton
import QtQuick 2.0

QtObject {

    function result(code) {
        switch (code) {
        case 0: return ""
        case 1: return qsTr("Wrong password")
        case 2: return qsTr("The database file does not exist")
        case 3: return qsTr("The database file cannot be read (permission, or it is not a regular file)")
        case 4: return qsTr("This database cannot do that, or the file is damaged or not supported")
        case 5: return qsTr("The file changed on disk")
        case 6: return qsTr("Please wait a moment and try again")
        case 7: return qsTr("The value was not accepted")
        case 8: return qsTr("The vault is locked")
        case 9: return qsTr("The entry or the app was not found")
        case 10: return qsTr("The daemon did not accept this app")
        case 12: return qsTr("The file could not be saved")
        case 13: return qsTr("Confirm access first")
        case 14: return qsTr("KeePass 1 files are not supported")
        case 15: return qsTr("Unsupported database version")
        case 16: return qsTr("The database asks for more key derivation rounds than are accepted")
        case 108: return qsTr("There is nothing to show")
        case 109: return qsTr("The value is too large")
        case 102: return qsTr("The daemon did not answer in time")
        case 106: return qsTr("An unlock is already running")
        case 107: return qsTr("Type the master password first")
        default: return daemon(code)
        }
    }

    // What happened to a change that the daemon accepted (the outcome numbers of docs/daemon-api.md).
    function outcome(code) {
        switch (code) {
        case 0: return qsTr("Saved")
        case 1: return qsTr("Nothing to change")
        case 3: return qsTr("There is nothing to save")
        case 4: return qsTr("That is a one-time code, not a secret. Paste the Base32 secret or the otpauth link")
        case 5: return qsTr("That is neither a Base32 secret nor an otpauth link")
        case 6: return qsTr("The value was not accepted")
        case 7: return qsTr("The file changed in the same place")
        case 8: return qsTr("The file could not be saved")
        case 9: return qsTr("This database cannot hold that value")
        case 10: return qsTr("The entry was deleted in the file. It is not here any more")
        case 11: return qsTr("The entry sits in another group in the file now. Nothing was moved")
        default: return qsTr("The change was not accepted")
        }
    }

    // Why the daemon cannot be used (state "unreachable").
    function daemon(code) {
        switch (code) {
        case 100: return qsTr("The vault daemon is not running")
        case 101: return qsTr("The vault daemon refused the connection")
        case 102: return qsTr("The vault daemon did not answer in time")
        case 103: return qsTr("The vault daemon sent an answer that was not understood")
        case 104: return qsTr("The vault daemon closed the connection (it may be restarting)")
        case 105: return qsTr("The program behind the socket is not the vault daemon; nothing was sent")
        default: return qsTr("The vault daemon cannot be reached")
        }
    }

    function timeoutText(seconds) {
        if (seconds === 0) return qsTr("never")
        if (seconds % 3600 === 0) return qsTr("%n hour(s)", "", seconds / 3600)
        if (seconds % 60 === 0) return qsTr("%n minute(s)", "", seconds / 60)
        return qsTr("%n second(s)", "", seconds)
    }

}
