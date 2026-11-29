// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// RFC 6238 vectors and parsing of the otpauth link (R-TOT-1).
#include "totp.h"
#include "mini.h"

using namespace keeboard::core;

static Secret S(const std::string &s) { return Secret(s.begin(), s.end()); }

static void testRfc6238() {
    struct V { const char *alg; const char *key; int64_t t; const char *code; };
    const char *k1 = "12345678901234567890";
    const char *k256 = "12345678901234567890123456789012";
    const char *k512 = "1234567890123456789012345678901234567890123456789012345678901234";
    static const V v[] = {
        {"SHA1", k1, 59, "94287082"}, {"SHA1", k1, 1111111109, "07081804"}, {"SHA1", k1, 1111111111, "14050471"},
        {"SHA1", k1, 1234567890, "89005924"}, {"SHA1", k1, 2000000000, "69279037"}, {"SHA1", k1, 20000000000LL, "65353130"},
        {"SHA256", k256, 59, "46119246"}, {"SHA256", k256, 1111111109, "68084774"}, {"SHA256", k256, 1111111111, "67062674"},
        {"SHA256", k256, 1234567890, "91819424"}, {"SHA256", k256, 2000000000, "90698825"}, {"SHA256", k256, 20000000000LL, "77737706"},
        {"SHA512", k512, 59, "90693936"}, {"SHA512", k512, 1111111109, "25091201"}, {"SHA512", k512, 1111111111, "99943326"},
        {"SHA512", k512, 1234567890, "93441116"}, {"SHA512", k512, 2000000000, "38618901"}, {"SHA512", k512, 20000000000LL, "47863826"}};
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
        TotpParams p;
        p.secret = S(v[i].key);
        p.algorithm = v[i].alg;
        p.digits = 8;
        CHECK(totpCode(p, v[i].t) == v[i].code);
    }
    // 6 digits are the last six of the 8 digit value for the same counter
    TotpParams p; p.secret = S(k1); p.digits = 6;
    CHECK(totpCode(p, 59) == "287082");
    // other period: counter = t / 60
    p.period = 60;
    CHECK(totpCode(p, 59) == hotp(p.secret, "SHA1", 0, 6));
    CHECK(totpCode(p, 120) == hotp(p.secret, "SHA1", 2, 6));
}

static void testOtpParsing() {
    // Base32 of "12345678901234567890"
    const char *b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    TotpParams p = parseOtpValue(std::string("otpauth://totp/Alex:alex%40example.invalid?secret=") + b32 +
                                 "&issuer=Alex&algorithm=SHA256&digits=8&period=45");
    CHECK(p.algorithm == "SHA256" && p.digits == 8 && p.period == 45 && p.secret.size() == 20);
    TotpParams d = parseOtpValue(b32);
    CHECK(d.algorithm == "SHA1" && d.digits == 6 && d.period == 30);
    TotpParams l = parseOtpValue(std::string("otpauth://totp/x?secret=") + b32 + "&algorithm=HMAC-SHA-512&digits=8&period=60");
    CHECK(l.algorithm == "SHA512" && l.digits == 8 && l.period == 60);
    bool threw = false;
    try { parseOtpValue("123456"); } catch (const Error &) { threw = true; }   // numeric code is not a secret (R-NEW-3)
    CHECK(threw);
    threw = false;
    try { parseOtpValue("otpauth://hotp/x?secret=GEZDGNBV"); } catch (const Error &) { threw = true; }
    CHECK(threw);
}

int main()
{
    testRfc6238();
    testOtpParsing();
    return mini::finish();
}
