// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Lock state machine and back-off with a fake clock (R-VLT-5 to R-VLT-8).
#include "lockstate.h"
#include "secret.h"
#include "mini.h"

#include <stdexcept>
#include <vector>

using namespace keeboard::core;

struct FakeClock : Clock {
    int64_t t;
    FakeClock() : t(1000) {}
    int64_t nowMs() const override { return t; }
};

struct Events {
    std::vector<std::string> list;
    void attach(LockMachine &m) {
        m.setListener([this](LockState s, LockReason r) {
            list.push_back(std::string(stateName(s)) + "/" + reasonName(r));
        });
    }
};

static void unlocked(LockMachine &m)
{
    m.beginUnlock();
    m.unlockSucceeded();
}

static void testStart()
{
    FakeClock c;
    LockMachine m(c);
    CHECK(m.state() == StateLocked);
    CHECK(m.reason() == ReasonRestart);
    CHECK(m.msToTimeout() == -1);
}

static void testTransitions()
{
    FakeClock c;
    LockMachine m(c);
    Events e;
    e.attach(m);
    // from locked only beginUnlock moves
    CHECK(!m.unlockSucceeded());
    CHECK(!m.unlockFailed());
    CHECK(!m.lock(ReasonUser));
    CHECK(e.list.empty());
    CHECK(m.beginUnlock());
    CHECK(m.state() == StateUnlocking);
    CHECK(!m.beginUnlock());
    CHECK(m.unlockSucceeded());
    CHECK(m.state() == StateUnlocked);
    CHECK(!m.beginUnlock());
    CHECK(!m.unlockSucceeded());
    CHECK(m.lock(ReasonUser));
    CHECK(m.state() == StateLocked && m.reason() == ReasonUser);
    CHECK(!m.lock(ReasonScreen));
    CHECK(m.reason() == ReasonUser);
    CHECK(e.list.size() == 3);
    CHECK(e.list[0] == "unlocking/restart" && e.list[1] == "unlocked/restart");
    CHECK(e.list[2] == "locked/user");
}

static void testEveryReason()
{
    LockReason rs[] = {ReasonTimeout, ReasonScreen, ReasonUser, ReasonError};
    for (size_t i = 0; i < 4; ++i) {
        FakeClock c;
        LockMachine m(c);
        unlocked(m);
        CHECK(m.lock(rs[i]));
        CHECK(m.state() == StateLocked && m.reason() == rs[i]);
    }
    CHECK(std::string(reasonName(ReasonRestart)) == "restart");
    CHECK(std::string(stateName(StateUnlocking)) == "unlocking");
}

static void testLockDuringUnlock()
{
    FakeClock c;
    LockMachine m(c);
    m.beginUnlock();
    CHECK(m.lock(ReasonScreen));
    CHECK(m.state() == StateLocked && m.reason() == ReasonScreen);
    CHECK(!m.unlockSucceeded());
}

static void testLockedAfterError()
{
    FakeClock c;
    LockMachine m(c);
    m.beginUnlock();
    CHECK(m.unlockFailed());
    CHECK(m.state() == StateLocked && m.reason() == ReasonError);
    // and another try is possible
    CHECK(m.beginUnlock());
}

static void testTimeout()
{
    FakeClock c;
    LockMachine m(c);
    m.setTimeoutSeconds(5);
    unlocked(m);
    CHECK(m.msToTimeout() == 5000);
    c.t += 4999;
    CHECK(!m.poll());
    CHECK(m.msToTimeout() == 1);
    c.t += 1;
    CHECK(m.poll());
    CHECK(m.state() == StateLocked && m.reason() == ReasonTimeout);
    CHECK(m.msToTimeout() == -1);
    CHECK(!m.poll());
}

static void testTouchRestartsTimer()
{
    FakeClock c;
    LockMachine m(c);
    m.setTimeoutSeconds(5);
    unlocked(m);
    c.t += 4000;
    m.touch();
    c.t += 4000;
    CHECK(!m.poll());
    CHECK(m.msToTimeout() == 1000);
    c.t += 1000;
    CHECK(m.poll());
    // touch while locked does nothing
    m.touch();
    CHECK(m.state() == StateLocked);
}

static void testTimeoutZero()
{
    FakeClock c;
    LockMachine m(c);
    m.setTimeoutSeconds(0);
    unlocked(m);
    c.t += 10000000;
    CHECK(m.msToTimeout() == -1);
    CHECK(!m.poll());
    CHECK(m.state() == StateUnlocked);
    // a later timeout counts from the last action
    m.setTimeoutSeconds(3);
    CHECK(m.msToTimeout() == 3000);
    m.setTimeoutSeconds(-4);
    CHECK(m.timeoutSeconds() == 0);
}

static void testHooks()
{
    FakeClock c;
    LockMachine m(c);
    std::vector<int> ran;
    std::vector<LockState> seenState;
    m.addLockHook("vault", [&] { ran.push_back(1); seenState.push_back(m.state()); });
    m.addLockHook("password", [&] { ran.push_back(2); throw std::runtime_error("boom"); });
    m.addLockHook("selection", [&] { ran.push_back(3); });
    m.addLockHook("drafts", [&] { ran.push_back(4); });
    CHECK(m.lockHookNames().size() == 4);
    CHECK(m.lockHookNames()[0] == "vault" && m.lockHookNames()[3] == "drafts");
    // no hook runs for a lock that changes nothing
    m.lock(ReasonUser);
    CHECK(ran.empty());
    // every registered hook runs on every kind of lock, a throwing hook does not stop the rest
    for (int i = 0; i < 3; ++i) {
        ran.clear();
        unlocked(m);
        if (i == 0) m.lock(ReasonScreen);
        if (i == 1) m.lock(ReasonUser);
        if (i == 2) { m.setTimeoutSeconds(1); m.touch(); c.t += 1000; m.poll(); }
        CHECK(ran.size() == 4 && ran[0] == 1 && ran[3] == 4);
    }
    // also when the lock interrupts an unlock, and after an error
    ran.clear();
    m.beginUnlock();
    m.unlockFailed();
    CHECK(ran.size() == 4);
    // hooks see the state before the change: nobody is told "locked" while data is held
    CHECK(seenState[0] != StateLocked);
}

static void testBackoff()
{
    FakeClock c;
    Backoff b(c);
    CHECK(!b.blocked());
    int expect[] = {1, 2, 4, 8, 16, 30, 30, 30};
    for (int i = 0; i < 8; ++i) {
        b.failure();
        CHECK(b.blocked());
        CHECK(b.waitMs() == expect[i] * 1000);
        c.t += expect[i] * 1000 - 1;
        CHECK(b.blocked());
        c.t += 1;
        CHECK(!b.blocked());
    }
    CHECK(b.failures() == 8);
    b.failure();
    b.success();
    CHECK(!b.blocked() && b.failures() == 0);
    b.failure();
    CHECK(b.waitMs() == 1000);
    // lock reasons other than restart keep the penalty, restart clears it
    b.failure();
    b.onLocked(ReasonScreen);
    CHECK(b.blocked());
    b.onLocked(ReasonRestart);
    CHECK(!b.blocked() && b.failures() == 0);
}

static void testSecretAllocator()
{
    size_t before = lockStats().locked + lockStats().failed;
    {
        Secret s(32, 7);
        CHECK(s.size() == 32);
    }
    CHECK(lockStats().locked + lockStats().failed > before);
    SystemClock sc;
    CHECK(sc.nowMs() > 0);
}

int main()
{
    testStart();
    testTransitions();
    testEveryReason();
    testLockDuringUnlock();
    testLockedAfterError();
    testTimeout();
    testTouchRestartsTimer();
    testTimeoutZero();
    testHooks();
    testBackoff();
    testSecretAllocator();
    return mini::finish();
}
