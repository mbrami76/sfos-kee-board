// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Tier 2 of the model (R-FMT-13): the one-time password as a structured value, and RFC 6238 codes
// (R-TOT-1) computed from it.
#ifndef KEEBOARD_TOTP_H
#define KEEBOARD_TOTP_H

#include <string>
#include "secret.h"

namespace keeboard {
namespace core {

struct TotpParams {
    Secret secret;
    std::string algorithm;  // SHA1, SHA256 or SHA512
    int digits;
    int period;
    TotpParams() : algorithm("SHA1"), digits(6), period(30) {}
};

Bytes base32Decode(const std::string &s);
// Accepts otpauth://totp/...?secret=...&algorithm=...&digits=...&period=... or a bare Base32 secret.
TotpParams parseOtpValue(const std::string &value);
std::string totpCode(const TotpParams &p, int64_t unixTime);
std::string hotp(const Secret &key, const std::string &algorithm, uint64_t counter, int digits);

}  // namespace core
}  // namespace keeboard
#endif
