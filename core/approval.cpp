// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "approval.h"

namespace keeboard {
namespace core {

std::string approvalCode(RandomFn random)
{
    if (!random)
        random = osRandom;
    // Rejection sampling: the values above the last whole multiple of a million are drawn again.
    const uint32_t range = 1000000;
    const uint32_t limit = uint32_t(0x100000000ULL / range * range);
    uint32_t v = 0;
    do {
        uint8_t b[4];
        random(b, sizeof b);
        v = (uint32_t(b[0]) << 24) | (uint32_t(b[1]) << 16) | (uint32_t(b[2]) << 8) | uint32_t(b[3]);
    } while (v >= limit);
    v %= range;
    std::string code(6, '0');
    for (int i = 5; i >= 0; --i, v /= 10)
        code[size_t(i)] = char('0' + v % 10);
    return code;
}

int64_t ApprovalSlot::msLeft() const
{
    if (!pending_)
        return 0;
    const int64_t left = deadlineMs_ - clock_.nowMs();
    return left > 0 ? left : 0;
}

void ApprovalSlot::clear()
{
    pending_ = false;
    requester_ = 0;
    deadlineMs_ = 0;
    code_.clear();
}

ApprovalSlot::Asked ApprovalSlot::request(uint64_t requester, uint32_t *serial, uint64_t *other)
{
    if (pending()) {
        *serial = serial_;
        *other = requester_;
        clear();
        pausedUntilMs_ = clock_.nowMs() + int64_t(kApprovalPauseSeconds) * 1000;
        return Collision;
    }
    if (clock_.nowMs() < pausedUntilMs_) {
        *serial = 0;
        *other = 0;
        return Paused;
    }
    const std::string code = approvalCode(random_);
    code_ = code;
    pending_ = true;
    requester_ = requester;
    // Never 0: the wire uses it for "no request".
    if (++serial_ == 0)
        ++serial_;
    deadlineMs_ = clock_.nowMs() + int64_t(kApprovalSeconds) * 1000;
    *serial = serial_;
    *other = 0;
    return Started;
}

bool ApprovalSlot::answer(uint32_t serial, uint64_t *requester)
{
    if (!pending() || serial != serial_)
        return false;
    *requester = requester_;
    clear();
    return true;
}

bool ApprovalSlot::expire(uint32_t *serial, uint64_t *requester)
{
    if (!pending_ || msLeft() > 0)
        return false;
    *serial = serial_;
    *requester = requester_;
    clear();
    return true;
}

bool ApprovalSlot::drop(uint64_t requester, uint32_t *serial)
{
    if (!pending_ || requester != requester_)
        return false;
    *serial = serial_;
    clear();
    return true;
}

bool ApprovalSlot::cancel(uint32_t *serial, uint64_t *requester)
{
    if (!pending_)
        return false;
    *serial = serial_;
    *requester = requester_;
    clear();
    return true;
}

}  // namespace core
}  // namespace keeboard
