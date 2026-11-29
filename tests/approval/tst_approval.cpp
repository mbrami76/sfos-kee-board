// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The approval request (R-SEC-12) with a fake clock and a fake random source, and the comparison of a proof
// (R-SEC-11).
#include "approval.h"
#include "crypto.h"
#include "mini.h"

#include <fstream>
#include <set>
#include <sstream>
#include <string>

using namespace keeboard::core;

namespace {

struct FakeClock : Clock {
    int64_t now;
    FakeClock() : now(1000) {}
    int64_t nowMs() const override { return now; }
};

// A source that hands out the queued 32-bit values.
std::string g_feed;
size_t g_draws;
void fed(uint8_t *out, size_t n)
{
    ++g_draws;
    for (size_t i = 0; i < n; ++i)
        out[i] = uint8_t(g_feed.empty() ? 0 : g_feed[i % g_feed.size()]);
    if (g_feed.size() > n)
        g_feed.erase(0, n);
}

std::string be(uint32_t v)
{
    std::string s;
    for (int i = 24; i >= 0; i -= 8)
        s += char((v >> i) & 0xff);
    return s;
}

void testCode()
{
    g_feed = be(42);
    CHECK(approvalCode(fed) == "000042");
    g_feed = be(1000000 + 987654);
    CHECK(approvalCode(fed) == "987654");
    // The top of the 32-bit range would favour the low codes: it is drawn again.
    g_feed = be(0xffffffffu) + be(4294000000u) + be(7);
    g_draws = 0;
    CHECK(approvalCode(fed) == "000007" && g_draws == 3);
    g_feed = be(4293999999u);
    g_draws = 0;
    CHECK(approvalCode(fed) == "999999" && g_draws == 1);
    // The system source: six digits, not a constant.
    std::set<std::string> seen;
    for (int i = 0; i < 50; ++i) {
        const std::string c = approvalCode();
        CHECK(c.size() == 6 && c.find_first_not_of("0123456789") == std::string::npos);
        seen.insert(c);
    }
    CHECK(seen.size() > 40);
}

void testSlot()
{
    CHECK(kApprovalSeconds == 30);
    FakeClock t;
    ApprovalSlot s(t);
    uint32_t serial = 0, x = 0;
    uint64_t other = 99, who = 0;
    CHECK(!s.pending() && s.code().empty() && s.serial() == 0 && s.secondsLeft() == 0);
    CHECK(!s.answer(1, &who) && !s.expire(&x, &who) && !s.drop(1, &x) && !s.cancel(&x, &who));

    // Started, answered once.
    CHECK(s.request(7, &serial, &other) == ApprovalSlot::Started && serial != 0 && other == 0);
    CHECK(s.pending() && s.code().size() == 6 && s.serial() == serial && s.secondsLeft() == 30);
    CHECK(!s.answer(serial + 1, &who) && !s.answer(0, &who) && s.pending());
    CHECK(s.answer(serial, &who) && who == 7 && !s.pending() && s.code().empty());
    CHECK(!s.answer(serial, &who));

    // The time: pending to the last millisecond, over at 30 s, reported once.
    uint32_t second = 0;
    CHECK(s.request(8, &second, &other) == ApprovalSlot::Started && second != serial);
    t.now += 29999;
    CHECK(s.pending() && s.secondsLeft() == 1 && !s.expire(&x, &who));
    t.now += 1;
    CHECK(!s.pending() && s.secondsLeft() == 0);
    CHECK(!s.answer(second, &who));
    CHECK(s.expire(&x, &who) && x == second && who == 8);
    CHECK(!s.expire(&x, &who) && s.code().empty());

    // An expired request that nobody collected is not a collision.
    CHECK(s.request(1, &serial, &other) == ApprovalSlot::Started);
    t.now += 30000;
    CHECK(s.request(2, &second, &other) == ApprovalSlot::Started && second != serial);

    // A second request, from another connection or the same one, cancels both.
    CHECK(s.request(3, &x, &other) == ApprovalSlot::Collision && x == second && other == 2);
    CHECK(!s.pending() && !s.answer(second, &who) && s.code().empty());
    // then a pause: nothing is taken, and asking during it does not make it longer
    CHECK(kApprovalPauseSeconds == 10);
    x = 77;
    other = 77;
    CHECK(s.request(4, &x, &other) == ApprovalSlot::Paused && x == 0 && other == 0 && !s.pending() && s.code().empty());
    t.now += 9999;
    CHECK(s.request(3, &x, &other) == ApprovalSlot::Paused && !s.pending());
    t.now += 1;
    CHECK(s.request(4, &serial, &other) == ApprovalSlot::Started);
    CHECK(s.request(4, &x, &other) == ApprovalSlot::Collision && other == 4 && !s.pending());

    // The requester leaves; another connection leaving changes nothing.
    t.now += 10000;
    CHECK(s.request(5, &serial, &other) == ApprovalSlot::Started);
    CHECK(!s.drop(6, &x) && s.pending());
    CHECK(s.drop(5, &x) && x == serial && !s.pending() && !s.answer(serial, &who));

    // Lock.
    CHECK(s.request(9, &serial, &other) == ApprovalSlot::Started);
    CHECK(s.cancel(&x, &who) && x == serial && who == 9 && !s.pending() && !s.cancel(&x, &who));
}

std::string readFile(const std::string &path)
{
    std::ifstream f(path.c_str(), std::ios::binary);
    std::ostringstream o;
    o << f.rdbuf();
    return o.str();
}

// The text of a function body: from its head to the next line that closes it at the same depth.
std::string body(const std::string &source, const std::string &head)
{
    size_t i = source.find(head);
    if (i == std::string::npos)
        return std::string();
    i = source.find('{', i);
    int depth = 0;
    for (size_t k = i; k < source.size(); ++k) {
        depth += source[k] == '{' ? 1 : source[k] == '}' ? -1 : 0;
        if (depth == 0)
            return source.substr(i, k - i + 1);
    }
    return std::string();
}

View view(const std::string &s) { return View(reinterpret_cast<const uint8_t *>(s.data()), s.size()); }

void testCompare()
{
    const std::string a = "0123456789abcdef", b = "0123456789abcdeF", c = "x123456789abcdef";
    CHECK(constantTimeEqual(view(a), view(a)));
    CHECK(!constantTimeEqual(view(a), view(b)) && !constantTimeEqual(view(a), view(c)));
    CHECK(!constantTimeEqual(view(a), view(a.substr(0, 15))));
    CHECK(constantTimeEqual(view(std::string()), view(std::string())));
    // The timing cannot be asserted in a test; what is checked is that the proof of the product's backends goes
    // through this function, and that the function uses the library's constant-time comparison.
    const std::string root = SRCROOT;
    const std::string cmp = body(readFile(root + "/core/crypto.cpp"), "bool constantTimeEqual(");
    CHECK(cmp.find("CRYPTO_memcmp") != std::string::npos);
    const std::string proof = body(readFile(root + "/core/formats/keepass/keepassvault.cpp"), "bool matchesPassword(");
    CHECK(proof.find("constantTimeEqual(") != std::string::npos);
    CHECK(proof.find("memcmp") == std::string::npos && proof.find("==") == std::string::npos);
}

}  // namespace

int main()
{
    testCode();
    testSlot();
    testCompare();
    return mini::finish();
}
