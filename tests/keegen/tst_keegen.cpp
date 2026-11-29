// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// KeeGen (R-PWD-1 to R-PWD-3) and the username count.
#include "keegen.h"
#include "mini.h"

#include <cstring>
#include <map>

using namespace keeboard::core;

namespace {

// A repeatable random source for tests: a counter-based sequence.
uint32_t g_state = 12345;
void fakeRandom(uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        g_state = g_state * 1664525u + 1013904223u;
        out[i] = uint8_t(g_state >> 24);
    }
}

// Always returns 255: rejection sampling must skip it for alphabets that do not divide 256.
size_t g_calls = 0;
void biasedRandom(uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        out[i] = (++g_calls % 5 == 0) ? uint8_t(i + g_calls) : 255;
}

bool has(const Secret &s, const char *set)
{
    for (size_t i = 0; i < s.size(); ++i)
        if (strchr(set, (char)s[i]))
            return true;
    return false;
}

} // namespace

int main()
{
    KeeGenOptions o;
    Secret p = generatePassword(o);
    CHECK(p.size() == 20);
    CHECK(has(p, "abcdefghijklmnopqrstuvwxyz") && has(p, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
    CHECK(has(p, "0123456789") && has(p, "!#$%&()*+-./:;<=>?@[]^_{|}~"));
    CHECK(generatePassword(o) != p);                                  // the OS source gives different values

    for (int len = 8; len <= 64; len += 8) {
        o.length = len;
        CHECK((int)generatePassword(o, fakeRandom).size() == len);
    }
    o.length = 7;  THROWS(generatePassword(o), ErrUsage);
    o.length = 65; THROWS(generatePassword(o), ErrUsage);
    o.length = 20;
    o.lower = o.upper = o.digits = o.symbols = false;
    THROWS(generatePassword(o), ErrUsage);

    // one class only
    o.digits = true;
    Secret d = generatePassword(o, fakeRandom);
    CHECK(d.size() == 20 && !has(d, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!#$%&()*+-./:;<=>?@[]^_{|}~"));

    // no look-alike characters, over many draws
    KeeGenOptions n;
    n.noLookAlike = true;
    bool bad = false;
    for (int i = 0; i < 200; ++i)
        if (has(generatePassword(n, fakeRandom), "0Oo1lI|"))
            bad = true;
    CHECK(!bad);

    // rejection sampling: a source that favours 255 still reaches every character of a class
    KeeGenOptions l;
    l.upper = l.digits = l.symbols = false;
    l.length = 64;
    std::map<char, int> seen;
    for (int i = 0; i < 300; ++i) {
        Secret s = generatePassword(l, fakeRandom);
        for (size_t k = 0; k < s.size(); ++k) ++seen[(char)s[k]];
    }
    CHECK(seen.size() == 26);
    int lo = 1 << 30, hi = 0;
    for (std::map<char, int>::const_iterator it = seen.begin(); it != seen.end(); ++it) {
        if (it->second < lo) lo = it->second;
        if (it->second > hi) hi = it->second;
    }
    CHECK(hi < 2 * lo);                                               // no character is favoured by a factor of two
    Secret b = generatePassword(l, biasedRandom);                     // terminates and stays in the class
    CHECK(b.size() == 64 && !has(b, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"));

    // entropy: 20 characters from 26 + 26 + 10 + 27 symbols
    KeeGenOptions e;
    double bits = entropyBits(e);
    CHECK(bits > 120 && bits < 135);

    // the options of a socket request (T9): the limits are the generator's own, and nothing outside them is
    // accepted, whatever the bits say
    KeeGenOptions w;
    CHECK(keeGenOptionsFromWire(20, 15, &w) && w.length == 20 && w.lower && w.upper && w.digits && w.symbols && !w.noLookAlike);
    CHECK(keeGenOptionsFromWire(8, 1 | 16, &w) && w.length == 8 && w.lower && !w.upper && !w.digits && !w.symbols && w.noLookAlike);
    CHECK(keeGenOptionsFromWire(64, 8, &w) && w.length == 64 && w.symbols && !w.lower);
    CHECK(keeGenFlags(w) == 8);
    KeeGenOptions keep;
    keep.length = 33;
    const uint32_t badLen[] = {0, 1, 7, 65, 100, 0xFFFFFFFFu};
    for (size_t i = 0; i < sizeof badLen / sizeof badLen[0]; ++i)
        CHECK(!keeGenOptionsFromWire(badLen[i], 15, &keep) && keep.length == 33);          // nothing is set on refusal
    CHECK(!keeGenOptionsFromWire(20, 0, &keep));                    // no class
    CHECK(!keeGenOptionsFromWire(20, 16, &keep));                   // only "no look-alikes": still no class
    CHECK(!keeGenOptionsFromWire(20, 32 | 15, &keep) && !keeGenOptionsFromWire(20, 0x80000000u | 15, &keep));   // unknown bits
    for (uint32_t len = 8; len <= 64; ++len) {
        KeeGenOptions q;
        CHECK(keeGenOptionsFromWire(len, 31, &q) && generatePassword(q).size() == len);
    }
    return mini::finish();
}
