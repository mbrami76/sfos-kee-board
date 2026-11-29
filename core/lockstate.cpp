// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "lockstate.h"

#include <time.h>

namespace keeboard {
namespace core {

int64_t SystemClock::nowMs() const
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return int64_t(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

const char *stateName(LockState s)
{
    switch (s) {
    case StateLocked: return "locked";
    case StateUnlocking: return "unlocking";
    case StateUnlocked: return "unlocked";
    }
    return "locked";
}

const char *reasonName(LockReason r)
{
    switch (r) {
    case ReasonTimeout: return "timeout";
    case ReasonScreen: return "screen";
    case ReasonUser: return "user";
    case ReasonRestart: return "restart";
    case ReasonError: return "error";
    case ReasonKeyChanged: return "key-changed";
    }
    return "error";
}

LockMachine::LockMachine(const Clock &clock)
    : clock_(clock), state_(StateLocked), reason_(ReasonRestart), timeoutSeconds_(60), lastActivityMs_(0)
{
}

void LockMachine::setTimeoutSeconds(int seconds)
{
    timeoutSeconds_ = seconds < 0 ? 0 : seconds;
    touch();
}

void LockMachine::addLockHook(const std::string &name, const Hook &hook)
{
    hookNames_.push_back(name);
    hooks_.push_back(hook);
}

void LockMachine::enter(LockState s, LockReason r)
{
    state_ = s;
    reason_ = r;
    if (listener_)
        listener_(s, r);
}

bool LockMachine::beginUnlock()
{
    if (state_ != StateLocked)
        return false;
    enter(StateUnlocking, reason_);
    return true;
}

bool LockMachine::unlockSucceeded()
{
    if (state_ != StateUnlocking)
        return false;
    lastActivityMs_ = clock_.nowMs();
    enter(StateUnlocked, reason_);
    return true;
}

bool LockMachine::unlockFailed()
{
    if (state_ != StateUnlocking)
        return false;
    return lock(ReasonError);
}

bool LockMachine::lock(LockReason reason)
{
    if (state_ == StateLocked)
        return false;
    // Forget first, announce afterwards: nobody sees "locked" while a secret is still held.
    for (size_t i = 0; i < hooks_.size(); ++i) {
        try {
            hooks_[i]();
        } catch (...) {
        }
    }
    enter(StateLocked, reason);
    return true;
}

void LockMachine::touch()
{
    if (state_ == StateUnlocked)
        lastActivityMs_ = clock_.nowMs();
}

int64_t LockMachine::msToTimeout() const
{
    if (state_ != StateUnlocked || timeoutSeconds_ <= 0)
        return -1;
    int64_t left = lastActivityMs_ + int64_t(timeoutSeconds_) * 1000 - clock_.nowMs();
    return left < 0 ? 0 : left;
}

bool LockMachine::poll()
{
    if (msToTimeout() == 0)
        return lock(ReasonTimeout);
    return false;
}

int64_t Backoff::waitMs() const
{
    int64_t left = until_ - clock_.nowMs();
    return left > 0 ? left : 0;
}

bool Backoff::blocked() const
{
    return waitMs() > 0;
}

void Backoff::failure()
{
    ++failures_;
    int64_t seconds = 1;
    for (int i = 1; i < failures_ && seconds < 30; ++i)
        seconds *= 2;
    if (seconds > 30)
        seconds = 30;
    until_ = clock_.nowMs() + seconds * 1000;
}

}  // namespace core
}  // namespace keeboard
