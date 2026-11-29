// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "totp.h"
#include "crypto.h"
#include <cstdlib>
#include <openssl/evp.h>
#include <openssl/hmac.h>

namespace keeboard {
namespace core {

Bytes base32Decode(const std::string &s) {
    Bytes o;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c == '=' || c == ' ' || c == '-' || c == '\n') continue;
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a';
        else if (c >= '2' && c <= '7') v = c - '2' + 26;
        else throw Error(ErrFormat, "not a Base32 secret");
        acc = (acc << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) { bits -= 8; o.push_back((acc >> bits) & 0xff); }
    }
    if (o.empty()) throw Error(ErrFormat, "empty secret");
    return o;
}

static std::string pctDecode(const std::string &s) {
    std::string o;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%' && i + 2 < s.size() + 0 && isxdigit((unsigned char)s[i + 1]) && isxdigit((unsigned char)s[i + 2])) {
            o += (char)strtol(s.substr(i + 1, 2).c_str(), 0, 16);
            i += 2;
        } else if (s[i] == '+') o += ' ';
        else o += s[i];
    }
    return o;
}

static std::string upper(std::string s) {
    for (size_t i = 0; i < s.size(); i++) s[i] = (char)toupper((unsigned char)s[i]);
    return s;
}

static std::string normAlg(const std::string &a) {
    std::string u = upper(a);
    if (u == "SHA1" || u == "HMAC-SHA-1" || u == "HMAC-SHA1") return "SHA1";
    if (u == "SHA256" || u == "HMAC-SHA-256" || u == "HMAC-SHA256") return "SHA256";
    if (u == "SHA512" || u == "HMAC-SHA-512" || u == "HMAC-SHA512") return "SHA512";
    throw Error(ErrFormat, "unknown OTP algorithm");
}

static int intIn(const std::string &s, int lo, int hi, const char *what) {
    char *end = 0;
    long v = strtol(s.c_str(), &end, 10);
    if (s.empty() || *end || v < lo || v > hi) throw Error(ErrFormat, std::string("bad OTP ") + what);
    return (int)v;
}

TotpParams parseOtpValue(const std::string &value) {
    TotpParams p;
    if (value.compare(0, 10, "otpauth://") != 0) {
        Bytes b = base32Decode(value);
        p.secret.assign(b.begin(), b.end());
        return p;
    }
    if (value.compare(10, 5, "totp/") != 0) throw Error(ErrUnsupported, "only totp links are supported");
    size_t q = value.find('?');
    if (q == std::string::npos) throw Error(ErrFormat, "otpauth link without parameters");
    std::string qs = value.substr(q + 1);
    bool haveSecret = false;
    size_t pos = 0;
    while (pos <= qs.size()) {
        size_t amp = qs.find('&', pos);
        std::string kv = qs.substr(pos, amp == std::string::npos ? std::string::npos : amp - pos);
        size_t eq = kv.find('=');
        if (eq != std::string::npos) {
            std::string k = upper(kv.substr(0, eq)), v = pctDecode(kv.substr(eq + 1));
            if (k == "SECRET") { Bytes b = base32Decode(v); p.secret.assign(b.begin(), b.end()); haveSecret = true; }
            else if (k == "ALGORITHM") p.algorithm = normAlg(v);
            else if (k == "DIGITS") p.digits = intIn(v, 6, 8, "digits");
            else if (k == "PERIOD") p.period = intIn(v, 1, 86400, "period");
        }
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    if (!haveSecret) throw Error(ErrFormat, "otpauth link without secret");
    return p;
}

std::string hotp(const Secret &key, const std::string &alg, uint64_t counter, int digits) {
    const EVP_MD *md = alg == "SHA256" ? EVP_sha256() : alg == "SHA512" ? EVP_sha512() : EVP_sha1();
    uint8_t msg[8];
    for (int i = 7; i >= 0; i--) { msg[i] = counter & 0xff; counter >>= 8; }
    uint8_t mac[64];
    unsigned len = 0;
    HMAC(md, key.data(), (int)key.size(), msg, 8, mac, &len);
    int off = mac[len - 1] & 0xf;
    uint32_t bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
    uint32_t mod = 1;
    for (int i = 0; i < digits; i++) mod *= 10;
    char buf[16];
    snprintf(buf, sizeof buf, "%0*u", digits, bin % mod);
    OPENSSL_cleanse(mac, sizeof mac);
    return buf;
}

std::string totpCode(const TotpParams &p, int64_t t) {
    if (t < 0 || p.period <= 0) throw Error(ErrUsage, "bad time or period");
    return hotp(p.secret, p.algorithm, (uint64_t)(t / p.period), p.digits);
}

}  // namespace core
}  // namespace keeboard
