// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The way to an action that needs the trust of this app (R-SEC-11): done at once when the daemon trusts it,
// else after the proof page. The daemon decides in every case; this only brings the question first.
pragma Singleton
import QtQuick 2.0

QtObject {
    // `link` is the vault link, `stack` the page stack; both are handed over because a singleton sees neither.
    function run(link, stack, action) {
        if (link.trusted) action()
        else stack.push(Qt.resolvedUrl("pages/ProofPage.qml"), { next: action })
    }
}
