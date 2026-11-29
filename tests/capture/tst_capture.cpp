// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The capture rules (R-NEW-1 to R-NEW-5, R-NEW-10): what a value may be, what happens when it meets the
// stored one, the user name count, and the value that is held for a while (R-PWD-5). Fake data only.
#include "capture.h"
#include "keegen.h"
#include "memvault.h"
#include "mini.h"

#include <cstdlib>
#include <string>

using namespace keeboard::core;

namespace {

Secret S(const std::string &s) { return Secret(s.begin(), s.end()); }
std::string str(const Secret &s) { return std::string(s.begin(), s.end()); }

const char *kLink = "otpauth://totp/KeeBoard?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&algorithm=SHA1";

struct PrepCase {
    int part;
    std::string in;
    Prepared expect;
    const char *out;      // the prepared value, when the case is ok
};

void testPrepare()
{
    const std::string big(600, 'a');
    const PrepCase cases[] = {
        // user names
        {CapUsername, "alex", PrepOk, "alex"},
        {CapUsername, "  alex \n", PrepOk, "alex"},
        {CapUsername, "alex\r\n", PrepOk, "alex"},
        {CapUsername, "\t\v\f alex", PrepOk, "alex"},
        {CapUsername, "alex smith", PrepOk, "alex smith"},
        {CapUsername, "", PrepEmpty, ""},
        {CapUsername, " \t\r\n ", PrepEmpty, ""},
        {CapUsername, "al\nex", PrepBadValue, ""},
        {CapUsername, std::string("a\x01" "b"), PrepBadValue, ""},
        {CapUsername, std::string("a\x7f"), PrepBadValue, ""},
        {CapUsername, "\xff\xfe", PrepBadValue, ""},
        {CapUsername, "caf\xc3\xa9", PrepOk, "caf\xc3\xa9"},
        {CapUsername, std::string(512, 'u'), PrepOk, nullptr},
        {CapUsername, std::string(513, 'u'), PrepTooLarge, ""},
        {CapUsername, " " + std::string(512, 'u'), PrepTooLarge, ""},       // the limit is on what was sent
        // passwords
        {CapPassword, "pw-fake-1\n", PrepOk, "pw-fake-1"},
        {CapPassword, "my pass word", PrepOk, "my pass word"},
        {CapPassword, "a\nb", PrepBadValue, ""},
        {CapPassword, "", PrepEmpty, ""},
        {CapPassword, "   ", PrepEmpty, ""},
        // Surrounding whitespace is never part of a captured password (a rule, not an accident): a password that
        // begins or ends with a space cannot be captured; spaces inside are kept.
        {CapPassword, "  lead-fake", PrepOk, "lead-fake"},
        {CapPassword, "trail-fake \t", PrepOk, "trail-fake"},
        {CapPassword, " \t both fake \r\n", PrepOk, "both fake"},
        {CapPassword, std::string(1024, 'p'), PrepOk, nullptr},
        {CapPassword, std::string(1025, 'p'), PrepTooLarge, ""},
        {CapPassword, big, PrepOk, nullptr},
        // TOTP: a Base32 secret or a link; a short number is a one-time code
        {CapTotp, "JBSWY3DPEHPK3PXP", PrepOk, kLink},
        {CapTotp, "  JBSWY3DPEHPK3PXP\n", PrepOk, kLink},
        {CapTotp, "jbsw y3dp ehpk 3pxp", PrepOk, kLink},
        {CapTotp, "JBSW-Y3DP-EHPK-3PXP", PrepOk, kLink},
        {CapTotp, "JBSWY3DPEHPK3PXP====", PrepOk, kLink},
        {CapTotp, "otpauth://totp/Mail:alex?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8\n", PrepOk,
         "otpauth://totp/Mail:alex?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"},
        {CapTotp, "123456", PrepOneTimeCode, ""},
        {CapTotp, "12345678", PrepOneTimeCode, ""},
        {CapTotp, "123 456", PrepOneTimeCode, ""},
        {CapTotp, "0000000000", PrepOneTimeCode, ""},
        {CapTotp, "234567", PrepOneTimeCode, ""},                      // valid Base32 characters, still a number
        {CapTotp, "12345678901", PrepBadTotp, ""},                     // too long for a code, not Base32
        {CapTotp, "JBSWY3DP", PrepBadTotp, ""},                        // a secret under 10 bytes
        {CapTotp, "hello world!", PrepBadTotp, ""},
        {CapTotp, "http://example.org", PrepBadTotp, ""},
        {CapTotp, "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", PrepBadTotp, ""},
        {CapTotp, "otpauth://totp/x", PrepBadTotp, ""},
        {CapTotp, "otpauth://totp/x?secret=JBSWY3DP", PrepBadTotp, ""},
        {CapTotp, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9", PrepBadTotp, ""},
        {CapTotp, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5", PrepBadTotp, ""},
        {CapTotp, "", PrepEmpty, ""},
        {CapTotp, std::string(2049, 'A'), PrepTooLarge, ""},
        {0, "x", PrepBadValue, ""},
        {4, "x", PrepBadValue, ""},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        Secret v = S(cases[i].in);
        const Prepared p = prepareValue(cases[i].part, &v);
        CHECK(p == cases[i].expect);
        if (p != cases[i].expect)
            printf("  case %u: part %d got %d\n", unsigned(i), cases[i].part, int(p));
        if (p == PrepOk && cases[i].out)
            CHECK(str(v) == cases[i].out);
    }
    // the limit is judged on the bytes that were sent, before anything is trimmed away
    CHECK(captureLimit(CapUsername) == 512 && captureLimit(CapPassword) == 1024 && captureLimit(CapTotp) == 2048 &&
          captureLimit(0) == 0);
}

struct Rig {
    char dir[32];
    std::string path;
    Registry reg;
    std::unique_ptr<Vault> v;
    EntryId mail, bank, empty;
    Rig()
    {
        strcpy(dir, "/tmp/kb-capture-XXXXXX");
        if (!mkdtemp(dir))
            abort();
        reg.add(memvault::makeBackend());
        std::vector<memvault::Item> items(3);
        items[0].title = "Mail"; items[0].username = "alex"; items[0].password = "pw-mail-1";
        items[0].totp = "otpauth://totp/Mail:alex?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6";
        items[1].title = "Bank"; items[1].username = "alex"; items[1].password = "pw-bank";
        items[2].title = "Blank";
        path = std::string(dir) + "/v.mem";
        memvault::writeFile(path, "fake-master", items);
        v = reg.open(path, Credentials::password("fake-master"));
        mail = "m1"; bank = "m2"; empty = "m3";
    }
    ~Rig()
    {
        std::string c = std::string("rm -rf ") + dir;
        if (system(c.c_str())) {}
    }
};

void testEvaluate()
{
    Rig r;
    Vault &v = *r.v;
    CaptureEval e;

    // user name: same, different, with and without confirmation
    e = evaluateCapture(v, r.mail, CapUsername, S("alex"), false);
    CHECK(e.outcome == OutcomeSame && e.value.empty());
    e = evaluateCapture(v, r.mail, CapUsername, S("  alex\r\n"), true);
    CHECK(e.outcome == OutcomeSame);                                      // nothing to confirm when it is the same
    e = evaluateCapture(v, r.mail, CapUsername, S("alex2"), false);
    CHECK(e.outcome == OutcomeDiffers && e.oldText == "alex" && e.newText == "alex2" && e.value.empty());
    e = evaluateCapture(v, r.mail, CapUsername, S("alex2"), true);
    CHECK(e.outcome == OutcomeStored && str(e.value) == "alex2" && e.oldText.empty());
    CHECK(v.info(r.mail).username == "alex");                             // evaluating never changes the vault

    // a stored value that is empty: stored at once, no confirmation
    e = evaluateCapture(v, r.empty, CapUsername, S("new"), false);
    CHECK(e.outcome == OutcomeStored && str(e.value) == "new");
    e = evaluateCapture(v, r.empty, CapPassword, S("pw"), false);
    CHECK(e.outcome == OutcomeStored);
    e = evaluateCapture(v, r.empty, CapTotp, S("JBSWY3DPEHPK3PXP"), false);
    CHECK(e.outcome == OutcomeStored && str(e.value) == kLink);
    // an entry that does not exist yet (a draft): nothing is stored
    e = evaluateCapture(v, EntryId(), CapPassword, S("pw"), false);
    CHECK(e.outcome == OutcomeStored);

    // passwords: lengths only, in characters
    e = evaluateCapture(v, r.mail, CapPassword, S("pw-mail-1"), false);
    CHECK(e.outcome == OutcomeSame);
    // surrounding whitespace never counts (passwords with leading or trailing spaces are not supported)
    e = evaluateCapture(v, r.mail, CapPassword, S("  pw-mail-1 \t\n"), false);
    CHECK(e.outcome == OutcomeSame && e.value.empty());
    e = evaluateCapture(v, r.mail, CapPassword, S("  pw-mail-2 "), true);
    CHECK(e.outcome == OutcomeStored && str(e.value) == "pw-mail-2");
    e = evaluateCapture(v, r.mail, CapPassword, S("p\xc3\xa4-other-22\n"), false);
    CHECK(e.outcome == OutcomeDiffers && e.oldLen == 9 && e.newLen == 11 && e.oldText.empty() && e.newText.empty() &&
          e.value.empty());
    e = evaluateCapture(v, r.mail, CapPassword, S("p\xc3\xa4-other-22"), true);
    CHECK(e.outcome == OutcomeStored && e.newLen == 11 && str(e.value) == "p\xc3\xa4-other-22");

    // TOTP: the same secret in another spelling is the same; another one differs, with lengths in bytes
    e = evaluateCapture(v, r.mail, CapTotp, S("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), false);
    CHECK(e.outcome == OutcomeSame);
    e = evaluateCapture(v, r.mail, CapTotp, S("otpauth://totp/Other?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30"), false);
    CHECK(e.outcome == OutcomeSame);
    e = evaluateCapture(v, r.mail, CapTotp, S("otpauth://totp/Other?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"), false);
    CHECK(e.outcome == OutcomeDiffers);                                  // another number of digits is another value
    e = evaluateCapture(v, r.mail, CapTotp, S("JBSWY3DPEHPK3PXP"), false);
    CHECK(e.outcome == OutcomeDiffers && e.oldLen == 20 && e.newLen == 10 && e.value.empty());
    e = evaluateCapture(v, r.mail, CapTotp, S("JBSWY3DPEHPK3PXP"), true);
    CHECK(e.outcome == OutcomeStored && str(e.value) == kLink);
    e = evaluateCapture(v, r.bank, CapTotp, S("JBSWY3DPEHPK3PXP"), false);
    CHECK(e.outcome == OutcomeStored);                                    // Bank has none

    // refusals come before any comparison
    e = evaluateCapture(v, r.mail, CapUsername, S(""), true);
    CHECK(e.outcome == OutcomeEmpty);
    e = evaluateCapture(v, r.mail, CapPassword, S("  \n"), true);
    CHECK(e.outcome == OutcomeEmpty);
    e = evaluateCapture(v, r.mail, CapTotp, S("123456"), true);
    CHECK(e.outcome == OutcomeOneTimeCode && e.value.empty());
    e = evaluateCapture(v, r.mail, CapTotp, S("not a secret"), true);
    CHECK(e.outcome == OutcomeBadTotp);
    e = evaluateCapture(v, r.mail, CapUsername, S("a\nb"), true);
    CHECK(e.outcome == OutcomeBadValue);
    e = evaluateCapture(v, r.mail, 7, S("x"), true);
    CHECK(e.outcome == OutcomeBadValue);
    THROWS(evaluateCapture(v, "no-such-id", CapUsername, S("x"), false), ErrNotFound);

    // storing: apply, then the same value is "same"
    e = evaluateCapture(v, r.empty, CapUsername, S("new"), false);
    applyCapture(v, r.empty, CapUsername, e.value);
    CHECK(v.info(r.empty).username == "new" && evaluateCapture(v, r.empty, CapUsername, S("new"), false).outcome == OutcomeSame);
    e = evaluateCapture(v, r.bank, CapTotp, S("JBSWY3DPEHPK3PXP"), false);
    applyCapture(v, r.bank, CapTotp, e.value);
    CHECK(v.info(r.bank).hasTotp && evaluateCapture(v, r.bank, CapTotp, S("jbsw y3dp ehpk 3pxp"), false).outcome == OutcomeSame);
    e = evaluateCapture(v, r.bank, CapPassword, S("pw-new"), true);
    applyCapture(v, r.bank, CapPassword, e.value);
    CHECK(str(v.password(r.bank)) == "pw-new");
    THROWS(applyCapture(v, r.bank, 9, S("x")), ErrUsage);
}

void testFingerprint()
{
    Rig r;
    Vault &v = *r.v;
    CHECK(str(partFingerprint(v, r.mail, PartTitle)) == "Mail" && str(partFingerprint(v, r.mail, PartUsername)) == "alex");
    CHECK(str(partFingerprint(v, r.mail, PartPassword)) == "pw-mail-1");
    CHECK(partFingerprint(v, r.bank, PartTotp).empty());
    const Secret t = partFingerprint(v, r.mail, PartTotp);
    CHECK(!t.empty() && str(t).find("|SHA1|6|30") != std::string::npos);
    v.setPart(r.mail, PartTotp, S("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"));
    CHECK(partFingerprint(v, r.mail, PartTotp) != t);
    CHECK(partFingerprint(v, r.mail, PartUrl).empty());
}

struct FakeClock : Clock {
    int64_t t;
    FakeClock() : t(1000) {}
    int64_t nowMs() const override { return t; }
};

void testHeld()
{
    FakeClock c;
    HeldSecret h(c, 120000);
    Secret out;
    CHECK(!h.held() && !h.get(&out) && h.msLeft() == -1 && !h.expireIfDue());
    h.set(S("keegen-result-1"));
    CHECK(h.held() && h.get(&out) && str(out) == "keegen-result-1" && h.msLeft() == 120000);
    c.t += 119999;
    CHECK(h.get(&out) && h.msLeft() == 1 && !h.expireIfDue());
    c.t += 1;
    CHECK(h.msLeft() == 0 && h.expireIfDue() && !h.held());
    out.clear();
    CHECK(!h.get(&out) && out.empty());
    // a new value starts a new period; get() itself drops a value whose time is over
    h.set(S("two"));
    c.t += 60000;
    h.set(S("three"));
    c.t += 119999;
    CHECK(h.get(&out) && str(out) == "three");
    c.t += 1;
    CHECK(!h.get(&out) && !h.held());
    h.set(S("four"));
    h.clear();
    CHECK(!h.held() && !h.get(&out) && h.msLeft() == -1);
}

void testTopUsernames()
{
    char dir[] = "/tmp/kb-top-XXXXXX";
    if (!mkdtemp(dir)) { CHECK(false); return; }
    std::vector<memvault::Item> items;
    const char *const names[] = {"bob", "alex", "alex", "bob", "carol", "alex", "bob", "carol", "dave", "", "zed", "zed", "zed",
                                 "zed", "zed"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i) {
        memvault::Item m;
        m.title = "E" + std::to_string(i);
        m.username = names[i];
        m.password = "p";
        m.trash = std::string(names[i]) == "zed";       // the recycle bin does not count
        items.push_back(m);
    }
    const std::string path = std::string(dir) + "/t.mem";
    memvault::writeFile(path, "fake-master", items);
    Registry reg;
    reg.add(memvault::makeBackend());
    std::unique_ptr<Vault> v = reg.open(path, Credentials::password("fake-master"));
    // alex 3, bob 3, carol 2, dave 1: equal counts in alphabetical order, no empty name, nothing from the bin
    std::vector<std::string> t = topUsernames(*v, 3);
    CHECK(t.size() == 3 && t[0] == "alex" && t[1] == "bob" && t[2] == "carol");
    CHECK(topUsernames(*v, 1).size() == 1 && topUsernames(*v, 10).size() == 4 && topUsernames(*v, 0).empty());
    std::string c = std::string("rm -rf ") + dir;
    if (system(c.c_str())) {}
}

}  // namespace

int main()
{
    testPrepare();
    testEvaluate();
    testFingerprint();
    testHeld();
    testTopUsernames();
    return mini::finish();
}
