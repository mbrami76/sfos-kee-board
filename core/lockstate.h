// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The lock state of the vault daemon (R-VLT-5 to R-VLT-8) as plain logic: no Qt, no D-Bus, a clock
// that tests can replace. It lives in the core so that it builds and runs in the host tests next to
// the other core tests; the daemon only wires it to the bus, the timer and `mce`.
#ifndef KEEBOARD_LOCKSTATE_H
#define KEEBOARD_LOCKSTATE_H

#include <stdint.h>
#include <functional>
#include <string>
#include <vector>

namespace keeboard {
namespace core {

class Clock {
public:
    virtual ~Clock() {}
    virtual int64_t nowMs() const = 0;     // monotonic milliseconds
};

class SystemClock : public Clock {
public:
    int64_t nowMs() const override;
};

enum LockState { StateLocked, StateUnlocking, StateUnlocked };
enum LockReason { ReasonTimeout, ReasonScreen, ReasonUser, ReasonRestart, ReasonError, ReasonKeyChanged };

const char *stateName(LockState s);
const char *reasonName(LockReason r);

class LockMachine {
public:
    typedef std::function<void()> Hook;
    typedef std::function<void(LockState, LockReason)> Listener;

    explicit LockMachine(const Clock &clock);

    LockState state() const { return state_; }
    LockReason reason() const { return reason_; }

    // Idle timeout in seconds; 0 means lock on screen lock only.
    int timeoutSeconds() const { return timeoutSeconds_; }
    void setTimeoutSeconds(int seconds);

    // Everything that must be forgotten on lock is registered here, in order, with a name. The
    // daemon registers the vault and the password buffer; the selection and the drafts
    // add theirs when they exist. Every hook runs on every lock, even when an earlier one throws.
    void addLockHook(const std::string &name, const Hook &hook);
    const std::vector<std::string> &lockHookNames() const { return hookNames_; }

    // Called after every state change, after the hooks.
    void setListener(const Listener &l) { listener_ = l; }

    // locked -> unlocking. False in any other state.
    bool beginUnlock();
    // unlocking -> unlocked; starts the idle timer. False in any other state.
    bool unlockSucceeded();
    // unlocking -> locked with reason error (any error opening the file, R-VLT-7).
    bool unlockFailed();
    // unlocking or unlocked -> locked. False when already locked (the first reason stays).
    bool lock(LockReason reason);

    // Restarts the idle timer. Only an unlocked vault has one.
    void touch();
    // Locks with reason timeout when the idle time is over. True when it locked.
    bool poll();
    // Milliseconds until the timeout, or -1 when no timer runs (locked, or timeout 0).
    int64_t msToTimeout() const;

private:
    void enter(LockState s, LockReason r);

    const Clock &clock_;
    LockState state_;
    LockReason reason_;
    int timeoutSeconds_;
    int64_t lastActivityMs_;
    std::vector<std::string> hookNames_;
    std::vector<Hook> hooks_;
    Listener listener_;
};

// Back-off after consecutive wrong passwords: 1 s, then doubling up to 30 s.
class Backoff {
public:
    explicit Backoff(const Clock &clock) : clock_(clock), failures_(0), until_(0) {}
    bool blocked() const;
    int64_t waitMs() const;
    void failure();
    void success() { failures_ = 0; until_ = 0; }
    // A new start of the daemon begins without a penalty.
    void onLocked(LockReason r) { if (r == ReasonRestart) success(); }
    int failures() const { return failures_; }

private:
    const Clock &clock_;
    int failures_;
    int64_t until_;
};

}  // namespace core
}  // namespace keeboard

#endif
