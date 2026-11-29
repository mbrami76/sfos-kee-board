// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The clipboard path of the app (R-SEC-10): one place that puts a secret on the clipboard, starts the
// clearing, and clears only what is still its own. Plain C++ with an injected clock and clipboard, so the
// timing and the "never clear what the user copied afterwards" rule run in the host tests. The value is
// compared through a SHA-256 hash kept in a wiping buffer, never through the text.
#ifndef KEEBOARD_CLIPGUARD_H
#define KEEBOARD_CLIPGUARD_H

#include "lockstate.h"
#include "secret.h"

#include <stdint.h>

namespace keeboard {
namespace core {

// SHA-256 of the bytes (32 bytes, in a wiping buffer). Used to recognise the app's own copy without keeping its text.
Secret clipHash(const uint8_t *p, size_t n);

// What the guard needs from the platform clipboard. The app implements it over QClipboard.
class ClipboardPort {
public:
    virtual ~ClipboardPort() {}
    // Replaces the clipboard content with `value` and marks it as the app's own copy (and, where the
    // platform has such a hint, as a secret for clipboard managers).
    virtual void put(const Secret &value) = 0;
    // True when the clipboard holds a text whose SHA-256 is `hash` (32 bytes) and carries the app's marker.
    virtual bool holdsOurs(const Secret &hash) = 0;
    // Empties the clipboard.
    virtual void clear() = 0;
};

// About 20 s (R-SEC-10): one constant, not a setting.
const int kClipClearMs = 20000;

class ClipGuard {
public:
    ClipGuard(const Clock &clock, ClipboardPort *port) : clock_(clock), port_(port), armed_(false), deadline_(0) {}
    ~ClipGuard() { forget(); }

    // Puts the value on the clipboard, keeps its hash, and starts the clearing. A second copy replaces the
    // first one (its clearing is cancelled, the new one starts).
    void copy(const Secret &value);
    // Called by a timer: clears when the time is over and the clipboard is still ours; true when it did.
    bool tick();
    // The vault locked, the app exits: clear at once, if still ours. Leaving the foreground does not clear: the value
    // has to be pasted in another app, so only the 20 s, the lock and the exit end it.
    void onLock() { clearNow(); }
    void onExit() { clearNow(); }

    bool armed() const { return armed_; }
    // Milliseconds until the clearing, or -1 when nothing is held.
    int64_t msLeft() const;

private:
    void clearNow();
    void forget();

    const Clock &clock_;
    ClipboardPort *port_;
    bool armed_;
    int64_t deadline_;
    Secret hash_;
};

}  // namespace core
}  // namespace keeboard

#endif
