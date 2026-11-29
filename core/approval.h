// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The request of an app connection to be approved on the keyboard (R-SEC-12). At most one is pending. It is
// answered by the keyboard, or ends after kApprovalSeconds, when its connection closes, when the vault locks,
// or when a second request arrives: then neither is approved, and no new request is taken for
// kApprovalPauseSeconds, so that a program that keeps asking cannot follow up at once with a code of its own. Plain C++ with an injectable clock and random
// source, so every transition runs in the host tests. The connection is an opaque number of the caller.
#ifndef KEEBOARD_APPROVAL_H
#define KEEBOARD_APPROVAL_H

#include "keegen.h"
#include "lockstate.h"

#include <stdint.h>
#include <string>

namespace keeboard {
namespace core {

// One constant, not a setting.
const int kApprovalSeconds = 30;
// The pause after two requests arrived at once. A request refused during it does not extend it.
const int kApprovalPauseSeconds = 10;

// Six digits, every value equally likely. `random` null uses the system's source (osRandom). Throws ErrIo.
std::string approvalCode(RandomFn random = 0);

class ApprovalSlot {
public:
    explicit ApprovalSlot(const Clock &clock, RandomFn random = 0)
        : clock_(clock), random_(random), pending_(false), requester_(0), serial_(0), deadlineMs_(0),
          pausedUntilMs_(0) {}

    enum Asked {
        Started,        // the request is pending now: serial() and code() describe it
        Collision,      // one was pending: it is gone (its requester was `*other`), and this one is refused
        Paused          // too soon after a collision: refused, nothing changes
    };
    // A new request of `requester`. A pending request whose time is over is not a collision. *serial is the
    // number of the new request, or of the one that was cancelled (0 for Paused). Throws ErrIo without a random source.
    Asked request(uint64_t requester, uint32_t *serial, uint64_t *other);

    // The keyboard's answer for the request `serial`. False when that request is not pending any more (answered,
    // cancelled, expired or another one): nothing changes then. On true the slot is empty and *requester is set.
    bool answer(uint32_t serial, uint64_t *requester);
    // Ends the request when its time is over. True once, with its serial and requester.
    bool expire(uint32_t *serial, uint64_t *requester);
    // Ends the request of this connection (it closed). True when it had one, with its serial.
    bool drop(uint64_t requester, uint32_t *serial);
    // Ends whatever is pending (lock). True when something was, with its serial and requester.
    bool cancel(uint32_t *serial, uint64_t *requester);

    bool pending() const { return pending_ && msLeft() > 0; }
    uint32_t serial() const { return pending_ ? serial_ : 0; }
    // Empty when nothing is pending.
    const std::string &code() const { return code_; }
    int64_t msLeft() const;
    // Whole seconds left, rounded up.
    uint32_t secondsLeft() const { return uint32_t((msLeft() + 999) / 1000); }

private:
    void clear();

    const Clock &clock_;
    RandomFn random_;
    bool pending_;
    uint64_t requester_;
    uint32_t serial_;
    int64_t deadlineMs_;
    int64_t pausedUntilMs_;
    std::string code_;
};

}  // namespace core
}  // namespace keeboard

#endif
