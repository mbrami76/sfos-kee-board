// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The clipboard guard (R-SEC-10): the copy, the clearing after about 20 s, at background, lock and exit, and the
// rule that something the user copied afterwards is never cleared.
#include "clipguard.h"
#include "mini.h"

#include <string>

using namespace keeboard::core;

struct FakeClock : Clock {
    int64_t t;
    FakeClock() : t(1000) {}
    int64_t nowMs() const override { return t; }
};

// A clipboard of one text and a flag that says whether it carries the app's marker.
struct FakeClipboard : ClipboardPort {
    std::string text;
    bool marked;
    int puts, clears;
    FakeClipboard() : marked(false), puts(0), clears(0) {}
    void put(const Secret &v) override { text.assign(v.begin(), v.end()); marked = true; ++puts; }
    bool holdsOurs(const Secret &hash) override
    {
        if (!marked)
            return false;
        return clipHash(reinterpret_cast<const uint8_t *>(text.data()), text.size()) == hash;
    }
    void clear() override { text.clear(); marked = false; ++clears; }
    // Another program or the user copies something.
    void userCopies(const std::string &t) { text = t; marked = false; }
};

static Secret S(const char *s) { return Secret(s, s + std::string(s).size()); }

static void testClearAfterTime()
{
    FakeClock c;
    FakeClipboard cb;
    ClipGuard g(c, &cb);
    CHECK(kClipClearMs == 20000 && !g.armed() && g.msLeft() == -1);
    g.copy(S("fake-clip-value"));
    CHECK(g.armed() && cb.text == "fake-clip-value" && cb.marked && cb.puts == 1 && g.msLeft() == 20000);
    c.t += 19999;
    CHECK(!g.tick() && cb.text == "fake-clip-value" && g.msLeft() == 1);
    c.t += 1;
    CHECK(g.tick() && cb.text.empty() && cb.clears == 1 && !g.armed() && g.msLeft() == -1);
    CHECK(!g.tick() && cb.clears == 1);                       // once
}

// Late: the timer fires well after the deadline, and the clipboard is still ours.
static void testLateClear()
{
    FakeClock c;
    FakeClipboard cb;
    ClipGuard g(c, &cb);
    g.copy(S("fake-clip-value"));
    c.t += 600000;                                            // the process was suspended for ten minutes
    CHECK(g.tick() && cb.text.empty() && cb.clears == 1);
}

// The user copied something else in between: the app's clipboard guard leaves it alone.
static void testChangedClipboard()
{
    FakeClock c;
    FakeClipboard cb;
    ClipGuard g(c, &cb);
    g.copy(S("fake-clip-value"));
    cb.userCopies("something the user copied");
    c.t += 20000;
    CHECK(g.tick() && cb.text == "something the user copied" && cb.clears == 0 && !g.armed());
    // the same text copied by the user, without the marker: not ours either
    g.copy(S("fake-clip-value"));
    cb.userCopies("fake-clip-value");
    g.onLock();
    CHECK(cb.text == "fake-clip-value" && cb.clears == 0 && !g.armed());
    // marked and then changed to other marked text (a second app copy, made outside the guard): not the same hash
    g.copy(S("fake-clip-value"));
    cb.text = "other";
    cb.marked = true;
    g.onLock();
    CHECK(cb.text == "other" && cb.clears == 0);
}

static void testEvents()
{
    FakeClock c;
    FakeClipboard cb;
    ClipGuard g(c, &cb);
    g.copy(S("fake-clip-value"));
    g.onLock();
    CHECK(cb.text.empty() && cb.clears == 1 && !g.armed());
    g.copy(S("fake-clip-value"));
    g.onExit();
    CHECK(cb.text.empty() && cb.clears == 2 && !g.armed());
    // nothing held: the events do nothing
    g.onLock();
    g.onExit();
    CHECK(cb.clears == 2);
    // the destructor forgets the hash; it does not touch the clipboard
    {
        FakeClipboard c2;
        ClipGuard g2(c, &c2);
        g2.copy(S("x-value-1"));
    }
}

// A second copy replaces the first: one clearing, from the second moment.
static void testSecondCopy()
{
    FakeClock c;
    FakeClipboard cb;
    ClipGuard g(c, &cb);
    g.copy(S("first-value-1"));
    c.t += 15000;
    g.copy(S("second-value-2"));
    CHECK(cb.text == "second-value-2" && g.msLeft() == 20000);
    c.t += 6000;
    CHECK(!g.tick() && cb.text == "second-value-2");          // the first deadline passed, the second has not
    c.t += 14000;
    CHECK(g.tick() && cb.text.empty() && cb.clears == 1);
}

int main()
{
    testClearAfterTime();
    testLateClear();
    testChangedClipboard();
    testEvents();
    testSecondCopy();
    return mini::finish();
}
